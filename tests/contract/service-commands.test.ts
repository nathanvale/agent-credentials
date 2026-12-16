import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { recordLaunch } from "../../src/service/launch-ledger.ts";
import {
  servicePlistFileMarker,
  serviceTextFileMarker,
  serviceUserMarker,
} from "../../src/service/service-marker.ts";
import {
  logRotationPolicy,
  planService,
} from "../../src/service/service-plan.ts";
import {
  readServiceReadinessSummary,
  writeServiceReadinessSummary,
} from "../../src/service/readiness-summary.ts";
import { verifySystemdServiceUnit } from "../../src/service/systemd-unit.ts";
import {
  readSecretLabel,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import { writePolicyFile } from "../support/credentials-fixtures.ts";
import { scanForSecret } from "../support/secret-scan.ts";
import {
  buildServiceCommandFixture,
  makeRuleFixture,
} from "../support/service-command-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const cleanupRoots: string[] = [];

function makeFixture(
  options: Omit<Parameters<typeof buildServiceCommandFixture>[0], "root">,
) {
  const root = testFolder("ac104-op-");
  cleanupRoots.push(root);
  return buildServiceCommandFixture({ ...options, root });
}

afterEach(() => {
  while (cleanupRoots.length > 0) {
    const root = cleanupRoots.pop();
    if (root !== undefined) {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

describe("Spec 8 T5: planService pure cross-platform planner", () => {
  test.each([
    ["darwin", "world-library"],
    ["darwin", "a"],
    ["darwin", "service-name-with-28-charsss"],
    ["linux", "world-library"],
    ["linux", "a"],
    ["linux", "service-name-with-28-charsss"],
  ] as const)(
    "property: planService is deterministic and emits valid %s markers, core-dump suppression, and bounded 0640 log rotation for label %s",
    (platform, labelText) => {
      const rule = makeRuleFixture(labelText);
      const first = planService({ rule, host: { platform } });
      const second = planService({ rule, host: { platform } });
      expect(first).toEqual(second);
      expect(first.ok).toBe(true);
      if (!first.ok) return;

      const { plan } = first;
      expect(plan.serviceUser.value).toBe(`_ac-${labelText}`);
      expect(plan.serviceUser.value.length).toBeLessThanOrEqual(32);

      const unitStep = plan.steps.find((s) => s.kind === "service-unit");
      const rotationStep = plan.steps.find((s) => s.kind === "log-rotation");
      if (
        unitStep?.kind !== "service-unit" ||
        rotationStep?.kind !== "log-rotation"
      ) {
        throw new Error("Expected unit and log-rotation steps");
      }

      if (platform === "darwin") {
        expect(unitStep.format).toBe("launchd");
        expect(unitStep.content).toContain(servicePlistFileMarker(rule.label));
        expect(unitStep.content).toContain(
          "<key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>",
        );
        expect(unitStep.content).toContain(
          "<key>HardResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>",
        );
        expect(unitStep.content).not.toContain("<key>UserName</key>");
        expect(unitStep.content).not.toContain("<key>GroupName</key>");
        expect(rotationStep.format).toBe("newsyslog");
        expect(rotationStep.content).toContain(
          serviceTextFileMarker(rule.label),
        );
        expect(rotationStep.content).toContain(
          `root:_ac-${labelText} 640 ${String(logRotationPolicy.maxCompressedArchives)} ${String(logRotationPolicy.maxFileSizeKilobytes)} * Z `,
        );
        expect(rotationStep.content).not.toContain(" U ");
      } else {
        expect(unitStep.format).toBe("systemd");
        expect(unitStep.content).toContain(serviceTextFileMarker(rule.label));
        expect(unitStep.content).toContain("LimitCORE=0");
        expect(verifySystemdServiceUnit(unitStep.content)).toEqual({
          ok: true,
        });
        expect(rotationStep.format).toBe("logrotate");
        expect(rotationStep.content).toContain(
          serviceTextFileMarker(rule.label),
        );
        expect(rotationStep.content).toContain("size 10M");
        expect(rotationStep.content).toContain("rotate 5");
        expect(rotationStep.content).toContain("compress");
        expect(rotationStep.content).toContain(
          `create 0640 root _ac-${labelText}`,
        );
        expect(rotationStep.content).toContain("systemctl kill");
      }
    },
  );
});

describe("Spec 8 T5: service operator CLI commands", () => {
  test("AC1 & AC6: non-root service plan exits cleanly, stays <10 lines by default vs --verbose, reports needs-root and exact sudo argv without running op", async () => {
    const fx = makeFixture({ platform: "darwin", uid: 501 });
    const concise = await fx.runCli(["service", "plan", "--label", fx.label]);
    expect(concise.kind).toBe("envelope");
    if (concise.kind !== "envelope") return;
    expect(concise.exitCode).toBe(0);
    expect(concise.envelope.message.split("\n").length).toBeLessThan(10);
    expect(concise.envelope.message).toContain("needs-root");
    expect(concise.envelope.result.data).toMatchObject({
      label: fx.label,
      needsRoot: true,
      readiness: "needs-root",
      sudoArgv: [
        "sudo",
        join("/", "usr", "local", "bin", "credentials"),
        "service",
        "install",
        "--label",
        fx.label,
      ],
    });
    expect(fx.probeCount()).toBe(0);
    expect(
      scanForSecret(fx.canarySecret, [
        {
          kind: "text",
          name: "plan output",
          text: JSON.stringify(concise.envelope),
        },
      ]),
    ).toEqual([]);
    expect(JSON.stringify(concise.envelope)).not.toContain(fx.fakeOpId);

    const verbose = await fx.runCli([
      "service",
      "plan",
      "--label",
      fx.label,
      "--verbose",
    ]);
    expect(verbose.kind).toBe("envelope");
    if (verbose.kind !== "envelope") return;
    expect(verbose.envelope.message.split("\n").length).toBeGreaterThanOrEqual(
      10,
    );
    expect(verbose.envelope.message).toContain("WORLD_API_KEY");
    expect(verbose.envelope.message).toContain("WORLD_MCP_KEY");
  });

  test("AC2 [negative control]: service install refuses when any key is missing and creates no user, unit, or log rotation config", async () => {
    const fx = makeFixture({
      platform: "linux",
      uid: 0,
      keyReadiness: "missing",
    });
    const ran = await fx.runCli(["service", "install", "--label", fx.label]);
    expect(ran.kind).toBe("envelope");
    if (ran.kind !== "envelope") return;
    expect(ran.exitCode).toBe(3);
    expect(ran.envelope.result.causeCode).toBe("DOMAIN_CREDENTIALS_MISSING");
    expect(fx.osState.accounts.size).toBe(0);
    expect(
      existsSync(
        join(
          fx.serviceFolders.units?.value ?? "",
          `agent-credentials-${fx.label}.service`,
        ),
      ),
    ).toBe(false);
    expect(
      existsSync(
        join(
          fx.serviceFolders.logRotation?.value ?? "",
          `agent-credentials-${fx.label}`,
        ),
      ),
    ).toBe(false);
  });

  test("AC3: service install is idempotent on re-run, writes 0640 log file, markers, core-dump suppression, and world-readable status summary", async () => {
    const fx = makeFixture({ platform: "linux", uid: 0 });
    const first = await fx.runCli(["service", "install", "--label", fx.label]);
    expect(first.kind).toBe("envelope");
    if (first.kind !== "envelope") return;
    expect(first.exitCode).toBe(0);

    const second = await fx.runCli(["service", "install", "--label", fx.label]);
    expect(second.kind).toBe("envelope");
    if (second.kind !== "envelope") return;
    expect(second.exitCode).toBe(0);

    const logFile = join(fx.serviceFolders.log.value, `${fx.label}.log`);
    expect(statSync(logFile).mode & 0o777).toBe(0o640);
    const unitFile = join(
      fx.serviceFolders.units?.value ?? "",
      `agent-credentials-${fx.label}.service`,
    );
    expect(readFileSync(unitFile, "utf8")).toContain("LimitCORE=0");
    expect(readFileSync(unitFile, "utf8")).toContain(
      `# agent-credentials-managed: service=${fx.label}`,
    );

    const statusFile = requireAbsolutePath(
      join(fx.serviceFolders.readiness?.value ?? "", `${fx.label}.json`),
      "statusFile",
    );
    const label = readSecretLabel(fx.label);
    if (label !== undefined) {
      expect(readServiceReadinessSummary(statusFile, label)).toMatchObject({
        managedBy: "agent-credentials",
        label: fx.label,
        installed: true,
        running: true,
        keysReadiness: "ready",
      });
    }
  });

  test("AC4 [negative control]: unmarked existing account _ac-www is refused by both install and uninstall", async () => {
    const fx = makeFixture({ platform: "linux", uid: 0, label: "www" });
    fx.osState.accounts.set("_ac-www", {
      uid: 33,
      gid: 33,
      marker: "System Web Account",
    });

    const installed = await fx.runCli(["service", "install", "--label", "www"]);
    expect(installed.kind).toBe("envelope");
    if (installed.kind !== "envelope") return;
    expect(installed.exitCode).toBe(3);
    expect(installed.envelope.result.causeCode).toBe(
      "DOMAIN_CREDENTIALS_POLICY_INVALID",
    );
    expect(installed.envelope.message).toContain("management marker");

    const uninstalled = await fx.runCli([
      "service",
      "uninstall",
      "--label",
      "www",
    ]);
    expect(uninstalled.kind).toBe("envelope");
    if (uninstalled.kind !== "envelope") return;
    expect(uninstalled.exitCode).toBe(3);
    expect(uninstalled.envelope.result.causeCode).toBe(
      "DOMAIN_CREDENTIALS_POLICY_INVALID",
    );
    expect(fx.osState.accounts.has("_ac-www")).toBe(true);
  });

  test.each([
    ["../escape"],
    ["foo/bar"],
    [".."],
    ["a..b"],
    ["a\u0000b"],
    ["UPPER"],
    ["label-that-is-way-too-long-over-28-chars"],
  ] as const)(
    "AC5 [negative control]: uninstall rejects path-traversal and invalid label %s",
    async (badLabel) => {
      const fx = makeFixture({ platform: "linux", uid: 0 });
      const ran = await fx.runCli([
        "service",
        "uninstall",
        "--label",
        badLabel,
      ]);
      expect(ran.kind).toBe("envelope");
      if (ran.kind !== "envelope") return;
      expect(ran.exitCode).toBe(2);
      expect(ran.envelope.result.causeCode).toBe(
        "USAGE_CREDENTIALS_INVALID_LABEL",
      );
    },
  );

  test("AC5 [negative control]: uninstall refuses to delete files lacking management markers", async () => {
    const fx = makeFixture({ platform: "linux", uid: 0 });
    const unitFile = join(
      fx.serviceFolders.units?.value ?? "",
      `agent-credentials-${fx.label}.service`,
    );
    writeFileSync(unitFile, "[Unit]\nDescription=Hand-written unit\n", {
      mode: 0o644,
    });

    const ran = await fx.runCli(["service", "uninstall", "--label", fx.label]);
    expect(ran.kind).toBe("envelope");
    if (ran.kind !== "envelope") return;
    expect(ran.exitCode).toBe(3);
    expect(ran.envelope.result.causeCode).toBe(
      "DOMAIN_CREDENTIALS_POLICY_INVALID",
    );
    expect(existsSync(unitFile)).toBe(true);
  });

  test("AC6: non-root service status reads world-readable summary safely, shows refusedCause when present, reports needs-root and exact sudo argv, stays <10 lines, and leaks zero secrets or 1Password IDs", async () => {
    const fx = makeFixture({ platform: "darwin", uid: 0 });
    await fx.runCli(["service", "install", "--label", fx.label]);

    const statusFile = requireAbsolutePath(
      join(fx.serviceFolders.readiness?.value ?? "", `${fx.label}.json`),
      "statusFile",
    );
    writeServiceReadinessSummary(statusFile, {
      managedBy: "agent-credentials",
      version: 1,
      label: fx.label,
      updatedAtSeconds: 1_700_000_005,
      refusedCause: "crash-loop",
      lastStartOutcome: "refused",
      lastStartAtSeconds: 1_700_000_005,
      keysReadiness: "ready",
      installed: true,
      running: false,
    });

    const nonRoot = await fx.runCli(
      ["service", "status", "--label", fx.label],
      501,
    );
    expect(nonRoot.kind).toBe("envelope");
    if (nonRoot.kind !== "envelope") return;
    expect(nonRoot.exitCode).toBe(0);
    expect(nonRoot.envelope.message.split("\n").length).toBeLessThan(10);
    expect(nonRoot.envelope.message).toContain("crash-loop");
    expect(nonRoot.envelope.result.data).toMatchObject({
      needsRoot: true,
      sudoArgv: [
        "sudo",
        join("/", "usr", "local", "bin", "credentials"),
        "service",
        "status",
        "--label",
        fx.label,
      ],
    });
    expect(JSON.stringify(nonRoot.envelope)).not.toContain(fx.canarySecret);
    expect(JSON.stringify(nonRoot.envelope)).not.toContain(fx.fakeOpId);

    rmSync(statusFile.value, { force: true });
    const withoutSummary = await fx.runCli(
      ["service", "status", "--label", fx.label],
      501,
    );
    expect(withoutSummary.kind).toBe("envelope");
    if (withoutSummary.kind !== "envelope") return;
    expect(withoutSummary.envelope.message).toContain("needs-root");
  });

  test("AC7: service restart clears Refused marker, resets crash-loop ledger, and runs systemctl reset-failed + restart on Linux", async () => {
    const fx = makeFixture({ platform: "linux", uid: 0 });
    await fx.runCli(["service", "install", "--label", fx.label]);

    const label = readSecretLabel(fx.label);
    if (label === undefined) return;
    const refusedFile = join(
      fx.serviceFolders.state.value,
      "refused",
      fx.label,
    );
    writeFileSync(refusedFile, "crash-loop\n", { mode: 0o600 });
    recordLaunch({
      state: fx.serviceFolders.state,
      label,
      atSeconds: 1_700_000_000,
    });

    const restarted = await fx.runCli([
      "service",
      "restart",
      "--label",
      fx.label,
    ]);
    expect(restarted.kind).toBe("envelope");
    if (restarted.kind !== "envelope") return;
    expect(restarted.exitCode).toBe(0);
    expect(existsSync(refusedFile)).toBe(false);
    expect(
      readFileSync(
        join(fx.serviceFolders.state.value, "ledger", fx.label),
        "utf8",
      ),
    ).toBe("restart 1700000000\n");

    const systemctlCalls = fx.osState.commands
      .filter((cmd) => cmd.executable.endsWith("/systemctl"))
      .map((cmd) => cmd.args.join(" "));
    expect(systemctlCalls).toContain(
      `reset-failed agent-credentials-${fx.label}.service`,
    );
    expect(systemctlCalls).toContain(
      `restart agent-credentials-${fx.label}.service`,
    );
  });

  test("AC8: service uninstall cleans managed files and user, preserves Working folder by default, removes it with --remove-data, and works after rule is deleted from policy.json", async () => {
    const fx = makeFixture({ platform: "linux", uid: 0 });
    await fx.runCli(["service", "install", "--label", fx.label]);

    chmodSync(
      writePolicyFile(join(fx.root, "policy"), "policy.json", {
        scopes: { "service-scope": { adapter: "in-memory-test" } },
        rules: [],
        serviceRules: [],
      }),
      0o640,
    );

    const uninstalled = await fx.runCli([
      "service",
      "uninstall",
      "--label",
      fx.label,
    ]);
    expect(uninstalled.kind).toBe("envelope");
    if (uninstalled.kind !== "envelope") return;
    expect(uninstalled.exitCode).toBe(0);
    expect(fx.osState.accounts.has(`_ac-${fx.label}`)).toBe(false);
    expect(
      existsSync(
        join(
          fx.serviceFolders.units?.value ?? "",
          `agent-credentials-${fx.label}.service`,
        ),
      ),
    ).toBe(false);
    expect(existsSync(fx.workingFolder)).toBe(true);

    const secondUninstall = await fx.runCli([
      "service",
      "uninstall",
      "--label",
      fx.label,
    ]);
    expect(secondUninstall.kind).toBe("envelope");
    if (secondUninstall.kind !== "envelope") return;
    expect(secondUninstall.exitCode).toBe(0);

    const fxRemove = makeFixture({ platform: "darwin", uid: 0 });
    await fxRemove.runCli(["service", "install", "--label", fxRemove.label]);
    const label = readSecretLabel(fxRemove.label);
    if (label !== undefined) {
      expect(
        fxRemove.osState.accounts.get(`_ac-${fxRemove.label}`)?.marker,
      ).toBe(serviceUserMarker(label));
    }
    const removed = await fxRemove.runCli([
      "service",
      "uninstall",
      "--label",
      fxRemove.label,
      "--remove-data",
    ]);
    expect(removed.kind).toBe("envelope");
    if (removed.kind !== "envelope") return;
    expect(removed.exitCode).toBe(0);
    expect(existsSync(fxRemove.workingFolder)).toBe(false);
  });
});
