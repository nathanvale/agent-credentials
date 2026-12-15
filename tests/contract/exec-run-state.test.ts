import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import {
  rootChainHostForPolicy,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { readPendingCases } from "../support/pending-case-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

function writeScriptProgram(
  root: string,
  fileName: string,
  body: string,
): string {
  const scriptPath = join(root, fileName);
  writeFileSync(scriptPath, `#!${process.execPath}\n${body}\n`, {
    mode: 0o700,
  });
  chmodSync(scriptPath, 0o700);
  return scriptPath;
}

describe("exec-run tagged run state transitions", () => {
  test("handles exited-with-code, killed-by-signal, and pre-spawn failure cleanly", async () => {
    const root = testFolder("ac105-exec-state-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const callerFolder = join(root, "caller");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
      mkdirSync(callerFolder, { recursive: true, mode: 0o700 });

      const exitZeroPath = writeScriptProgram(
        root,
        "exit-zero.ts",
        "process.exit(0);",
      );
      const exitNonZeroPath = writeScriptProgram(
        root,
        "exit-42.ts",
        "process.exit(42);",
      );
      const killedBySignalPath = writeScriptProgram(
        root,
        "killed-signal.ts",
        'process.kill(process.pid, "SIGKILL");',
      );
      const nonExecutableProgramPath = join(root, "non-executable-program");
      writeFileSync(nonExecutableProgramPath, "#!/usr/bin/env bun\n", {
        mode: 0o600,
      });
      chmodSync(nonExecutableProgramPath, 0o600);

      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          rules: [
            {
              label: "exit-zero",
              name: "Exit zero",
              program: exitZeroPath,
              args: [],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/present" },
              ],
            },
            {
              label: "exit-nonzero",
              name: "Exit nonzero",
              program: exitNonZeroPath,
              args: [],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/present" },
              ],
            },
            {
              label: "killed-signal",
              name: "Killed by signal",
              program: killedBySignalPath,
              args: [],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/present" },
              ],
            },
            {
              label: "missing-secret",
              name: "Missing secret",
              program: exitZeroPath,
              args: [],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/absent" },
              ],
            },
            {
              label: "missing-program",
              name: "Missing program",
              program: nonExecutableProgramPath,
              args: [],
              cwd: workingFolder,
              secrets: [
                { scope: "mem-scope", reference: "memory://mem-scope/present" },
              ],
            },
          ],
        },
      );

      const built = testBuild({
        policyPath,
        stateRoot,
        opPath: join(root, "unused-op"),
        opSha256: "0".repeat(64),
        userHome,
        ...rootChainHostForPolicy(policyPath),
        callerFolder: () => callerFolder,
        inMemorySecrets: new Map([
          ["memory://mem-scope/present", "secret-val"],
        ]),
      });
      const run = runInProcess(built.contract, built.setup);

      const okResult = await run([
        "exec",
        "--label",
        "exit-zero",
        "--program",
        exitZeroPath,
        "--json",
      ]);
      expect(okResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            causeCode: "SUCCESS_COMPLETED",
            data: { exitCode: 0, label: "exit-zero" },
          },
        },
      });

      const nonZeroResult = await run([
        "exec",
        "--label",
        "exit-nonzero",
        "--program",
        exitNonZeroPath,
        "--json",
      ]);
      expect(nonZeroResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_CHILD_FAILED" },
        },
      });
      if (nonZeroResult.kind === "envelope") {
        expect(nonZeroResult.envelope.message).toContain("42");
        expect(nonZeroResult.envelope.result.repairAction).not.toBe("none");
      }

      const signalResult = await run([
        "exec",
        "--label",
        "killed-signal",
        "--program",
        killedBySignalPath,
        "--json",
      ]);
      expect(signalResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_CHILD_FAILED" },
        },
      });
      if (signalResult.kind === "envelope") {
        expect(signalResult.envelope.message).toContain("SIGKILL");
        expect(signalResult.envelope.result.repairAction).not.toBe("none");
      }

      const missingSecretResult = await run([
        "exec",
        "--label",
        "missing-secret",
        "--program",
        exitZeroPath,
        "--json",
      ]);
      expect(missingSecretResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_MISSING" },
        },
      });

      const missingProgramResult = await run([
        "exec",
        "--label",
        "missing-program",
        "--program",
        nonExecutableProgramPath,
        "--json",
      ]);
      expect(missingProgramResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });

      const pendingResult = await run(["pending", "--json"]);
      expect(pendingResult).toMatchObject({ kind: "envelope", exitCode: 0 });
      if (pendingResult.kind === "envelope") {
        expect(readPendingCases(pendingResult.envelope.result.data)).toEqual(
          [],
        );
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 15_000);
});
