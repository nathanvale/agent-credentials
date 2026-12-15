import { describe, expect, test } from "bun:test";
import { existsSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import { rootChainHostForPolicy } from "../support/credentials-fixtures.ts";
import { createTransactionRefusalExecRunner } from "../support/exec-refusal-fixtures.ts";
import { createNoopInMemoryWorkspace } from "../support/pending-case-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repositoryRoot = resolve(import.meta.dir, "..", "..");
const tscBinary = join(repositoryRoot, "node_modules", ".bin", "tsc");
const credentialCausesModule = join(
  repositoryRoot,
  "src",
  "shared",
  "credential-causes.ts",
);

function runTscOnSnippet(root: string, fileName: string, source: string) {
  const nodeModulesLink = join(root, "node_modules");
  if (!existsSync(nodeModulesLink)) {
    symlinkSync(join(repositoryRoot, "node_modules"), nodeModulesLink);
  }
  const snippetPath = join(root, fileName);
  const tsconfigPath = join(root, `${fileName}.tsconfig.json`);
  writeFileSync(snippetPath, source, "utf8");
  writeFileSync(
    tsconfigPath,
    JSON.stringify({
      extends: join(repositoryRoot, "tsconfig.base.json"),
      compilerOptions: { noEmit: true },
      files: [snippetPath],
    }),
    "utf8",
  );
  return Bun.spawnSync([tscBinary, "--noEmit", "-p", tsconfigPath], {
    cwd: repositoryRoot,
    stdout: "pipe",
    stderr: "pipe",
  });
}

function readDiscoveredStations(data: unknown, identity: string): unknown[] {
  if (typeof data !== "object" || data === null) {
    throw new Error(`Discovery data for ${identity} is not an object.`);
  }
  const stations: unknown = Reflect.get(data, "stations");
  if (!Array.isArray(stations)) {
    throw new Error(`Discovery data for ${identity} lacks stations.`);
  }
  return stations;
}

function countConcreteNonSuccessRepairActions(
  stations: readonly unknown[],
): number {
  let count = 0;
  for (const entry of stations) {
    if (typeof entry !== "object" || entry === null) continue;
    if (Reflect.get(entry, "outcome") === "success") continue;
    const repairAction: unknown = Reflect.get(entry, "repairAction");
    expect(typeof repairAction).toBe("string");
    const normalized =
      typeof repairAction === "string" ? repairAction.trim().toLowerCase() : "";
    expect(normalized.length).toBeGreaterThan(0);
    expect(normalized).not.toBe("none");
    count += 1;
  }
  return count;
}

describe("typed repairAction and cause cleanups", () => {
  test("negative control: credentialStation rejects repairAction 'none' at compile time and accepts concrete repair actions", () => {
    const root = testFolder("ac105-tsc-");
    try {
      const positiveSource = [
        'import { stationDefaults } from "agent-cli-kernel";',
        `import { credentialStation, execCommandName } from ${JSON.stringify(credentialCausesModule)};`,
        "export const validStation = credentialStation({",
        "  ...stationDefaults,",
        "  commandIdentity: execCommandName,",
        '  causeCode: "DOMAIN_CREDENTIALS_HELD",',
        '  trigger: "Held.",',
        "  guidance: {",
        "    handoff: {",
        '      owner: "operator",',
        '      reason: "Held.",',
        '      inspect: [{ kind: "instruction", text: "Run credentials pending." }],',
        "    },",
        "  },",
        '  repairAction: "wait-for-lock: wait for the active run to finish or run credentials pending.",',
        '  independentObservable: "credentials.exec:held",',
        "});",
      ].join("\n");

      const positiveRun = runTscOnSnippet(
        root,
        "positive-station.ts",
        positiveSource,
      );
      expect(positiveRun.exitCode).toBe(0);

      for (const forbidden of [
        '"none"',
        '"None"',
        '"NONE"',
        '" none "',
        '"   "',
        '""',
      ]) {
        const negativeSource = positiveSource.replace(
          '"wait-for-lock: wait for the active run to finish or run credentials pending."',
          forbidden,
        );
        const tag = forbidden.replaceAll('"', "").trim() || "blank";
        const negativeRun = runTscOnSnippet(
          root,
          `negative-station-${tag}-${String(forbidden.length)}.ts`,
          negativeSource,
        );
        expect(negativeRun.exitCode).not.toBe(0);
        const output =
          negativeRun.stdout.toString() + negativeRun.stderr.toString();
        expect(output).toContain("TS2322");
        expect(output).toContain("(15,");
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 20_000);

  test("negative control: every declared refusal and failure station across all commands emits concrete non-'none' repairAction", async () => {
    const root = testFolder("ac105-stations-");
    try {
      const workspace = createNoopInMemoryWorkspace(root, {
        label: "station-audit",
        name: "Station audit",
        key: "audit",
      });
      const built = testBuild({
        policyPath: workspace.policyPath,
        stateRoot: join(root, "state"),
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome: workspace.userHome,
        ...rootChainHostForPolicy(workspace.policyPath),
        callerFolder: () => workspace.callerFolder,
      });

      const commandIdentities = [
        "credentials.check",
        "credentials.exec",
        "credentials.pending",
        "credentials.ssh",
      ] as const;
      let checkedCount = 0;

      for (const identity of commandIdentities) {
        const discovery = await runInProcess(
          built.contract,
          built.setup,
        )(["--discover-command", identity, "--json"]);
        expect(discovery).toMatchObject({ kind: "envelope", exitCode: 0 });
        if (discovery.kind !== "envelope") {
          throw new Error(`Expected envelope, got ${discovery.kind}.`);
        }
        const stations = readDiscoveredStations(
          discovery.envelope.result.data,
          identity,
        );
        const commandChecked = countConcreteNonSuccessRepairActions(stations);
        expect(commandChecked).toBeGreaterThan(0);
        checkedCount += commandChecked;
      }
      expect(checkedCount).toBeGreaterThan(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("negative control: denied, approval-lost, and approval-unavailable emit DOMAIN_CREDENTIALS_APPROVAL_DENIED instead of DOMAIN_CREDENTIALS_UNAVAILABLE", async () => {
    const root = testFolder("ac105-approval-");
    try {
      const workspace = createNoopInMemoryWorkspace(root, {
        label: "approval-rule",
        name: "Approval rule",
        key: "approval",
      });
      let readCalls = 0;
      const approvalCases = [
        { refusal: { kind: "denied" as const }, expectedTerm: "denied" },
        { refusal: { kind: "approval-lost" as const }, expectedTerm: "lost" },
        {
          refusal: { kind: "approval-unavailable" as const },
          expectedTerm: "unavailable",
        },
      ];

      for (const { refusal, expectedTerm } of approvalCases) {
        const run = createTransactionRefusalExecRunner({
          policyPath: workspace.policyPath,
          stateRoot: join(root, `state-${refusal.kind}`),
          userHome: workspace.userHome,
          callerFolder: workspace.callerFolder,
          reference: workspace.reference,
          refusal,
          onRead: () => {
            readCalls += 1;
          },
        });
        const result = await run([
          "exec",
          "--label",
          "approval-rule",
          "--program",
          workspace.childPath,
          "--json",
        ]);
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: {
              commandIdentity: "credentials.exec",
              causeCode: "DOMAIN_CREDENTIALS_APPROVAL_DENIED",
            },
          },
        });
        if (result.kind === "envelope") {
          expect(result.envelope.result.causeCode).not.toBe(
            "DOMAIN_CREDENTIALS_UNAVAILABLE",
          );
          expect(result.envelope.result.repairAction).not.toBeNull();
          expect(result.envelope.result.repairAction).not.toBe("none");
          expect(result.envelope.message.toLowerCase()).toContain(expectedTerm);
          expect(result.envelope.message).toContain("Repair:");
        }
      }
      expect(readCalls).toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("property-style: malformed --label values return USAGE_CREDENTIALS_INVALID_LABEL (exit 2) with repairAction across check, exec, and ssh before policy lookup", async () => {
    const root = testFolder("ac105-malformed-labels-");
    try {
      const workspace = createNoopInMemoryWorkspace(root, {
        label: "valid-label",
        name: "Valid label",
        key: "valid",
      });
      let inMemoryReads = 0;
      const built = testBuild({
        policyPath: join(root, "nonexistent-policy.json"),
        stateRoot: join(root, "state"),
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome: workspace.userHome,
        ...rootChainHostForPolicy(workspace.policyPath),
        callerFolder: () => workspace.callerFolder,
        inMemorySecrets: new Map([[workspace.reference, "never-read"]]),
        onInMemoryRead: () => {
          inMemoryReads += 1;
        },
      });
      const run = runInProcess(built.contract, built.setup);

      const malformedLabels: readonly string[] = [
        "UpperCase",
        "Mixed-Case-1",
        "has space",
        "bad/slash",
        "bad\\backslash",
        "../traversal",
        "bad_underscore",
        "bad.dot",
        "bad:colon",
        "bad\x01ctrl",
        "bad\nnewline",
        "a".repeat(65),
        "op://fixture/item/field",
        "keychain://service/account",
        "-leading-hyphen",
      ];

      for (const badLabel of malformedLabels) {
        const invocations: readonly {
          readonly identity: string;
          readonly argv: readonly string[];
        }[] = [
          {
            identity: "credentials.check",
            argv: ["check", `--label=${badLabel}`, "--json"],
          },
          {
            identity: "credentials.exec",
            argv: [
              "exec",
              `--label=${badLabel}`,
              "--program",
              workspace.childPath,
              "--json",
            ],
          },
          {
            identity: "credentials.ssh",
            argv: ["ssh", `--label=${badLabel}`, "--", "echo", "hi"],
          },
        ];

        for (const invocation of invocations) {
          const result = await run(invocation.argv);
          expect(result).toMatchObject({
            kind: "envelope",
            exitCode: 2,
            envelope: {
              result: {
                commandIdentity: invocation.identity,
                causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
              },
            },
          });
          if (result.kind === "envelope") {
            expect(result.envelope.result.repairAction).not.toBeNull();
            expect(result.envelope.result.repairAction).not.toBe("none");
          }
        }
      }
      expect(inMemoryReads).toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
