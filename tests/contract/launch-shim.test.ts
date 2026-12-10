import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { buildCodesignVerifier } from "../../src/adapters/one-password-cli.ts";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import { readAbsolutePath } from "../../src/shared/secret-references.ts";
import { readOpRecords } from "../support/credentials-fixtures.ts";
import {
  compileTestBinary,
  createCheck5Workspace,
} from "../support/launch-shim-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const envBinary = join("/", "usr", "bin", "env");
const dashBinary = join("/", "usr", "bin", "dash");
const homebrewOpPath = join("/", "opt", "homebrew", "bin", "op");

function assertNoPlantedMarkers(
  ws: ReturnType<typeof createCheck5Workspace>,
): void {
  expect(existsSync(ws.fakeHomePolicyPath)).toBe(true);
  expect(existsSync(ws.fakeXdgPolicyPath)).toBe(true);
  expect(existsSync(ws.fakeDotfilesBinOpPath)).toBe(true);
  expect(existsSync(ws.fakeDotfilesOpPath)).toBe(true);
  expect(existsSync(ws.markers.bunfig)).toBe(false);
  expect(existsSync(ws.markers.ps4)).toBe(false);
  expect(existsSync(ws.markers.zdotdir)).toBe(false);
  expect(existsSync(ws.markers.bunOptions)).toBe(false);
  expect(existsSync(ws.markers.fakeOp)).toBe(false);
  expect(existsSync(ws.markers.callerHook)).toBe(false);
  expect(existsSync(ws.markers.workingHook)).toBe(true);
}

describe("spec check 5: launch shim and caller folder isolation", () => {
  test("portable: compiled binary under /usr/bin/env -i ignores all planted caller files and env vars", () => {
    const ws = createCheck5Workspace("ac5-portable-");
    try {
      const binaryPath = join(ws.root, "credentials-test");
      const compiled = compileTestBinary({
        cwd: ws.root,
        outfile: binaryPath,
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opPath,
        opSha256: ws.opSha256,
      });
      expect(compiled.exitCode).toBe(0);

      const ran = Bun.spawnSync(
        [
          envBinary,
          "-i",
          "--",
          binaryPath,
          "exec",
          "--label",
          "check5-rule",
          "--program",
          ws.childPath,
          "--json",
        ],
        {
          cwd: ws.callerFolder,
          env: ws.plantedEnv,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 20_000,
          killSignal: "SIGKILL",
        },
      );
      expect(ran.exitCode).toBe(0);
      expect(ran.stdout.toString()).toContain("SUCCESS_COMPLETED");
      assertNoPlantedMarkers(ws);

      const records = readOpRecords(ws.recordFile);
      expect(records).toHaveLength(1);
      expect(records[0]?.env.OP_SERVICE_ACCOUNT_TOKEN).toBe(ws.tokenValue);
    } finally {
      rmSync(ws.root, { recursive: true, force: true });
    }
  });

  test.skipIf(!existsSync(dashBinary))(
    "Linux / dash: built #!/usr/bin/dash launch shim ignores all planted caller files and env vars",
    () => {
      const ws = createCheck5Workspace("ac5-dash-shim-");
      try {
        const binaryPath = join(ws.root, "credentials-test");
        const compiled = compileTestBinary({
          cwd: ws.root,
          outfile: binaryPath,
          policyPath: ws.policyPath,
          stateRoot: ws.stateRoot,
          opPath: ws.opPath,
          opSha256: ws.opSha256,
        });
        expect(compiled.exitCode).toBe(0);

        const absoluteBinary = readAbsolutePath(binaryPath);
        expect(absoluteBinary).toBeDefined();
        if (absoluteBinary === undefined) return;

        const shimPath = join(ws.root, "credentials");
        writeFileSync(shimPath, buildLaunchShim(absoluteBinary), {
          mode: 0o700,
        });
        chmodSync(shimPath, 0o700);

        const ran = Bun.spawnSync(
          [
            shimPath,
            "exec",
            "--label",
            "check5-rule",
            "--program",
            ws.childPath,
            "--json",
          ],
          {
            cwd: ws.callerFolder,
            env: ws.plantedEnv,
            stdout: "pipe",
            stderr: "pipe",
            timeout: 20_000,
            killSignal: "SIGKILL",
          },
        );
        expect(ran.exitCode).toBe(0);
        expect(ran.stdout.toString()).toContain("SUCCESS_COMPLETED");
        assertNoPlantedMarkers(ws);

        const records = readOpRecords(ws.recordFile);
        expect(records).toHaveLength(1);
        expect(records[0]?.env.OP_SERVICE_ACCOUNT_TOKEN).toBe(ws.tokenValue);
      } finally {
        rmSync(ws.root, { recursive: true, force: true });
      }
    },
  );

  test("missing token never falls back to caller .env OP_SERVICE_ACCOUNT_TOKEN and makes zero op calls", () => {
    const ws = createCheck5Workspace("ac5-missing-token-", {
      missingToken: true,
    });
    try {
      const binaryPath = join(ws.root, "credentials-test");
      const compiled = compileTestBinary({
        cwd: ws.root,
        outfile: binaryPath,
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opPath,
        opSha256: ws.opSha256,
      });
      expect(compiled.exitCode).toBe(0);

      const ran = Bun.spawnSync(
        [
          envBinary,
          "-i",
          "--",
          binaryPath,
          "exec",
          "--label",
          "check5-rule",
          "--program",
          ws.childPath,
          "--json",
        ],
        {
          cwd: ws.callerFolder,
          env: ws.plantedEnv,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 20_000,
          killSignal: "SIGKILL",
        },
      );
      expect(ran.exitCode).toBe(3);
      expect(ran.stdout.toString()).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");
      expect(readOpRecords(ws.recordFile)).toHaveLength(0);
    } finally {
      rmSync(ws.root, { recursive: true, force: true });
    }
  });

  test("compiled binary started directly with one env var set exits 3 with flushed DOMAIN_CREDENTIALS_UNAVAILABLE", () => {
    const ws = createCheck5Workspace("ac5-direct-env-");
    try {
      const binaryPath = join(ws.root, "credentials-test");
      const compiled = compileTestBinary({
        cwd: ws.root,
        outfile: binaryPath,
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opPath,
        opSha256: ws.opSha256,
      });
      expect(compiled.exitCode).toBe(0);

      const ran = Bun.spawnSync([binaryPath, "pending", "--json"], {
        cwd: ws.callerFolder,
        env: { SINGLE_VAR: "1" },
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
        killSignal: "SIGKILL",
      });
      expect(ran.exitCode).toBe(3);
      const stdout = ran.stdout.toString();
      expect(stdout).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");
      const parsed: unknown = JSON.parse(stdout);
      expect(parsed).toMatchObject({
        result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
      });
    } finally {
      rmSync(ws.root, { recursive: true, force: true });
    }
  });

  test.skipIf(process.platform !== "darwin" || !existsSync(homebrewOpPath))(
    "macOS: buildCodesignVerifier refuses ad-hoc signed op copy and accepts /opt/homebrew/bin/op",
    async () => {
      const root = testFolder("ac5-codesign-");
      try {
        const adHocCopy = join(root, "op-adhoc");
        copyFileSync(homebrewOpPath, adHocCopy);
        chmodSync(adHocCopy, 0o700);
        const resigned = Bun.spawnSync(
          [
            join("/", "usr", "bin", "codesign"),
            "--force",
            "--sign",
            "-",
            adHocCopy,
          ],
          { stdout: "pipe", stderr: "pipe", timeout: 15_000 },
        );
        expect(resigned.exitCode).toBe(0);

        const adHocPath = readAbsolutePath(adHocCopy);
        const vendorPath = readAbsolutePath(homebrewOpPath);
        expect(adHocPath).toBeDefined();
        expect(vendorPath).toBeDefined();
        if (adHocPath === undefined || vendorPath === undefined) return;

        const controller = new AbortController();
        const attached = programsAddon().attach({
          runId: "codesign-adhoc-test",
          commandIdentity: "credentials.exec",
          summary: "macOS ad-hoc codesign verification",
          signal: controller.signal,
          now: () => Date.now(),
        });
        try {
          const verifier = buildCodesignVerifier();
          expect(await verifier(adHocPath, attached.capability)).toEqual({
            ok: false,
            reason: "codesign-failed",
          });
          expect(await verifier(vendorPath, attached.capability)).toEqual({
            ok: true,
          });
        } finally {
          await attached.settle();
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
  );
});
