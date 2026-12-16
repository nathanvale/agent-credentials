import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import {
  formatSystemdServiceUnit,
  restartSystemdService,
  systemdRestartPolicy,
  systemdUnitName,
  systemdUnitPath,
  verifySystemdServiceUnit,
} from "../../src/service/systemd-unit.ts";
import {
  readSecretLabel,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";

function mustLabel(raw: string) {
  const parsed = readSecretLabel(raw);
  if (parsed === undefined) {
    throw new Error(`Invalid test label: ${raw}`);
  }
  return parsed;
}

describe("Spec 8 T4: systemd unit contract and systemctl reset-failed restart", () => {
  test("systemdRestartPolicy pins Restart=always, RestartSec=10, StartLimitIntervalSec=0, and LimitCORE=0", () => {
    expect(systemdRestartPolicy).toEqual({
      restart: "always",
      restartSeconds: 10,
      startLimitIntervalSeconds: 0,
      limitCore: 0,
    });
  });

  test("generated systemd unit contains Restart=always, RestartSec=10, StartLimitIntervalSec=0, LimitCORE=0, and no User/Group across generated labels", () => {
    const frontPath = requireAbsolutePath(
      join("/", "usr", "local", "bin", "credentials"),
      "frontPath",
    );
    const labels = [
      "world-library",
      "books-web",
      "a",
      "svc-01-alpha-beta",
      "x".repeat(28),
    ] as const;

    for (const raw of labels) {
      const label = mustLabel(raw);
      expect(systemdUnitName(label)).toBe(`agent-credentials-${raw}.service`);
      expect(systemdUnitPath(label).value).toBe(
        join(
          "/",
          "etc",
          "systemd",
          "system",
          `agent-credentials-${raw}.service`,
        ),
      );
      const rendered = formatSystemdServiceUnit({
        label,
        description: `Agent credentials service ${raw}`,
        frontPath,
      });
      expect(rendered).toContain("Restart=always");
      expect(rendered).toContain("RestartSec=10");
      expect(rendered).toContain("StartLimitIntervalSec=0");
      expect(rendered).toContain("LimitCORE=0");
      expect(rendered).toContain(
        `ExecStart=${frontPath.value} service launch --label ${raw}`,
      );
      expect(rendered).not.toMatch(/^\s*User=/m);
      expect(rendered).not.toMatch(/^\s*Group=/m);
      expect(verifySystemdServiceUnit(rendered)).toEqual({ ok: true });
    }
  });

  test("negative control: removing RestartSec, Restart, StartLimitIntervalSec, LimitCORE, or adding User= fails unit contract verification", () => {
    const label = mustLabel("world-library");
    const frontPath = requireAbsolutePath(
      join("/", "usr", "local", "bin", "credentials"),
      "frontPath",
    );
    const valid = formatSystemdServiceUnit({
      label,
      description: "World Library",
      frontPath,
    });
    expect(verifySystemdServiceUnit(valid)).toEqual({ ok: true });

    const droppedRestartSec = valid.replace("RestartSec=10\n", "");
    expect(droppedRestartSec).not.toBe(valid);
    expect(verifySystemdServiceUnit(droppedRestartSec)).toEqual({
      ok: false,
      problems: ["Service.RestartSec=10"],
    });

    const droppedRestart = valid.replace("Restart=always\n", "");
    expect(verifySystemdServiceUnit(droppedRestart)).toEqual({
      ok: false,
      problems: ["Service.Restart=always"],
    });

    const droppedStartLimit = valid.replace("StartLimitIntervalSec=0\n", "");
    expect(verifySystemdServiceUnit(droppedStartLimit)).toEqual({
      ok: false,
      problems: ["Unit.StartLimitIntervalSec=0"],
    });

    const droppedLimitCore = valid.replace("LimitCORE=0\n", "");
    expect(verifySystemdServiceUnit(droppedLimitCore)).toEqual({
      ok: false,
      problems: ["Service.LimitCORE=0"],
    });

    const addedUser = valid.replace(
      "[Service]\n",
      "[Service]\nUser=_ac-world-library\n",
    );
    expect(verifySystemdServiceUnit(addedUser)).toEqual({
      ok: false,
      problems: ["Service.User-forbidden"],
    });
  });

  test("simulated systemd start-limit state clears cleanly when systemctl reset-failed runs before restart", async () => {
    const label = mustLabel("world-library");
    const expectedUnit = systemdUnitName(label);
    let startLimitHit = true;
    const calls: (readonly string[])[] = [];

    const runSystemctl = (args: readonly string[]) => {
      calls.push(args);
      const [action, unit] = args;
      if (action === "reset-failed" && unit === expectedUnit) {
        startLimitHit = false;
        return Promise.resolve({ exitCode: 0, stderr: "" });
      }
      if (action === "restart" && unit === expectedUnit) {
        if (startLimitHit) {
          return Promise.resolve({
            exitCode: 1,
            stderr: `Job for ${expectedUnit} failed because start of the service was attempted too often.\n`,
          });
        }
        return Promise.resolve({ exitCode: 0, stderr: "" });
      }
      return Promise.resolve({
        exitCode: 1,
        stderr: "unexpected systemctl call",
      });
    };

    const withoutReset = await runSystemctl(["restart", expectedUnit]);
    expect(withoutReset.exitCode).toBe(1);
    expect(withoutReset.stderr).toContain("attempted too often");
    calls.length = 0;

    const restarted = await restartSystemdService({
      label,
      runSystemctl,
    });
    expect(restarted).toEqual({ ok: true, unitName: expectedUnit });
    expect(calls).toEqual([
      ["reset-failed", expectedUnit],
      ["restart", expectedUnit],
    ]);
  });

  test("restartSystemdService reports reset-failed failure without running restart", async () => {
    const label = mustLabel("world-library");
    const expectedUnit = systemdUnitName(label);
    const calls: (readonly string[])[] = [];

    const restarted = await restartSystemdService({
      label,
      runSystemctl: (args) => {
        calls.push(args);
        return Promise.resolve({ exitCode: 1, stderr: "permission denied" });
      },
    });
    expect(restarted.ok).toBe(false);
    if (restarted.ok) return;
    expect(restarted.stage).toBe("reset-failed");
    expect(restarted.message).toContain("Repair:");
    expect(calls).toEqual([["reset-failed", expectedUnit]]);
  });
});
