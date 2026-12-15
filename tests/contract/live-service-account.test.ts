import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";
import { sha256Hex } from "../support/credentials-fixtures.ts";
import {
  compileLiveBuildWithShim,
  inspectProcessEnv,
  minimalPath,
  playgroundAccount,
  playgroundKey,
  readJsonId,
  readPlaygroundToken,
  runPlaygroundOp,
  waitForFile,
  waitForStopSnippet,
  withPlaygroundRateLimitCheck,
  writeLiveChildScript,
} from "../support/live-playground-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

function writeNegativeControlScript(
  root: string,
  readyFile: string,
  stopFile: string,
): string {
  const scriptPath = join(root, "negative-control-child.ts");
  const code = `#!${process.execPath}
import { existsSync, renameSync, watch, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";

${waitForStopSnippet(readyFile, stopFile)}
`;
  writeFileSync(scriptPath, code, { mode: 0o700 });
  chmodSync(scriptPath, 0o700);
  return scriptPath;
}

const isLiveServiceAccount =
  process.env.AGENT_CREDENTIALS_LIVE === "service-account";

describe("spec check 10: live service-account Playground contract", () => {
  test.skipIf(!isLiveServiceAccount)(
    "AGENT_CREDENTIALS_LIVE=service-account: reads throwaway Playground item on stdin without ps eww or op item get leak, refuses absent keychain service, and proves env negative control",
    async () => {
      const userHome = userInfo().homedir;
      const token = readPlaygroundToken(userHome);
      await withPlaygroundRateLimitCheck(
        {
          userHome,
          token,
          rawReserve: process.env.AGENT_CREDENTIALS_LIVE_RATE_LIMIT_RESERVE,
          expectedReads: 10,
          expectedWrites: 2,
        },
        async () => {
          const root = testFolder("ac3-live-sa-");
          let vaultId: string | undefined;
          let itemId: string | undefined;

          try {
            const vaultResult = runPlaygroundOp(
              ["vault", "get", playgroundKey, "--format", "json"],
              userHome,
              token,
            );
            expect(vaultResult.exitCode).toBe(0);
            vaultId = readJsonId(vaultResult.stdout);
            expect(vaultId).toBeDefined();
            if (vaultId === undefined) return;

            const secretValue = randomBytes(24).toString("hex");
            const itemTitle = `ac3-live-check-${randomBytes(6).toString("hex")}`;
            const createResult = runPlaygroundOp(
              [
                "item",
                "create",
                "--category",
                "API Credential",
                "--vault",
                vaultId,
                "--title",
                itemTitle,
                `credential=${secretValue}`,
                "--format",
                "json",
              ],
              userHome,
              token,
            );
            expect(createResult.exitCode).toBe(0);
            itemId = readJsonId(createResult.stdout);
            expect(itemId).toBeDefined();
            if (itemId === undefined) return;

            const policyFolder = join(root, "policy-dir");
            const workingFolder = join(root, "work");
            const callerFolder = join(root, "caller");
            const syncFolder = join(root, "sync");
            const stateRoot = join(root, "state");
            for (const folder of [
              policyFolder,
              workingFolder,
              callerFolder,
              syncFolder,
            ]) {
              mkdirSync(folder, { recursive: true, mode: 0o700 });
              chmodSync(folder, 0o700);
            }

            const childReadyName = "child-ready";
            const childReadyFile = join(syncFolder, childReadyName);
            const childStopFile = join(syncFolder, "child-stop");
            const childPath = writeLiveChildScript(
              root,
              sha256Hex(secretValue),
              childReadyFile,
              childStopFile,
            );

            const secretReference = [
              "op:/",
              vaultId,
              itemId,
              "credential",
            ].join("/");
            const policyPath = join(policyFolder, "policy.json");
            writeFileSync(
              policyPath,
              JSON.stringify({
                scopes: {
                  [playgroundKey]: {
                    adapter: "service-account",
                    vaultId,
                    tokenSource: {
                      kind: "macos-keychain",
                      service: playgroundKey,
                      account: playgroundAccount,
                    },
                  },
                  "absent-keychain-scope": {
                    adapter: "service-account",
                    vaultId,
                    tokenSource: {
                      kind: "macos-keychain",
                      service: "agent-credentials-absent-service-fixture",
                      account: playgroundAccount,
                    },
                  },
                },
                rules: [
                  {
                    label: "playground-live",
                    name: "Playground live stdin rule",
                    program: childPath,
                    args: [],
                    cwd: workingFolder,
                    timeoutMs: 30_000,
                    secrets: [
                      {
                        scope: playgroundKey,
                        reference: secretReference,
                        delivery: { kind: "stdin" },
                      },
                    ],
                  },
                  {
                    label: "playground-absent-token",
                    name: "Playground absent keychain service rule",
                    program: childPath,
                    args: [],
                    cwd: workingFolder,
                    timeoutMs: 15_000,
                    secrets: [
                      {
                        scope: "absent-keychain-scope",
                        reference: secretReference,
                        delivery: { kind: "stdin" },
                      },
                    ],
                  },
                ],
              }),
              { mode: 0o600 },
            );
            chmodSync(policyPath, 0o600);

            const shimPath = compileLiveBuildWithShim(
              root,
              policyPath,
              stateRoot,
            );

            const execProc = Bun.spawn(
              [
                shimPath,
                "exec",
                "--label",
                "playground-live",
                "--program",
                childPath,
                "--json",
              ],
              {
                cwd: callerFolder,
                stdout: "pipe",
                stderr: "pipe",
              },
            );
            let stdinPsOutput = "";
            try {
              await waitForFile(syncFolder, childReadyName, 20_000);
              const childPid = Number.parseInt(
                readFileSync(childReadyFile, "utf8").trim(),
                10,
              );
              expect(Number.isSafeInteger(childPid) && childPid > 0).toBe(true);
              stdinPsOutput = inspectProcessEnv(childPid);
            } finally {
              writeFileSync(childStopFile, "stop");
              const exited = await execProc.exited;
              if (exited === null) execProc.kill("SIGKILL");
            }
            const execStdout = await new Response(execProc.stdout).text();
            expect(execProc.exitCode).toBe(0);
            expect(execStdout).toContain("SUCCESS_COMPLETED");
            expect(stdinPsOutput.includes(secretValue)).toBe(false);

            const itemGetResult = runPlaygroundOp(
              ["item", "get", itemId, "--vault", vaultId],
              userHome,
              token,
            );
            expect(itemGetResult.exitCode).toBe(0);
            expect(itemGetResult.stdout.includes(secretValue)).toBe(false);
            expect(itemGetResult.stderr.includes(secretValue)).toBe(false);

            const absentResult = Bun.spawnSync(
              [
                shimPath,
                "exec",
                "--label",
                "playground-absent-token",
                "--program",
                childPath,
                "--json",
              ],
              {
                cwd: callerFolder,
                stdout: "pipe",
                stderr: "pipe",
                timeout: 30_000,
              },
            );
            expect(absentResult.exitCode).toBe(3);
            expect(absentResult.stdout.toString()).toContain(
              "DOMAIN_CREDENTIALS_UNAVAILABLE",
            );

            const ncReadyName = "nc-ready";
            const ncReadyFile = join(syncFolder, ncReadyName);
            const ncStopFile = join(syncFolder, "nc-stop");
            const ncScript = writeNegativeControlScript(
              root,
              ncReadyFile,
              ncStopFile,
            );
            const ncProc = Bun.spawn([process.execPath, ncScript], {
              cwd: callerFolder,
              env: {
                PATH: minimalPath,
                HOME: userHome,
                SECRET_NC_VAR: secretValue,
              },
              stdout: "pipe",
              stderr: "pipe",
            });
            let ncPsOutput = "";
            try {
              await waitForFile(syncFolder, ncReadyName, 10_000);
              ncPsOutput = inspectProcessEnv(ncProc.pid);
            } finally {
              writeFileSync(ncStopFile, "stop");
              await ncProc.exited;
            }
            expect(ncPsOutput.includes(secretValue)).toBe(true);
          } finally {
            if (vaultId !== undefined && itemId !== undefined) {
              const deleteResult = runPlaygroundOp(
                ["item", "delete", itemId, "--vault", vaultId],
                userHome,
                token,
              );
              expect(deleteResult.exitCode).toBe(0);
            }
            rmSync(root, { recursive: true, force: true });
          }
        },
      );
    },
    90_000,
  );
});
