import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";
import { boundary, runInProcess } from "agent-cli-kernel";
import { buildCodesignVerifier } from "../../src/adapters/one-password-cli.ts";
import { buildChildEnvironment } from "../../src/shared/host-seam.ts";
import { readAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  sha256Hex,
  testBuildWithRootChain,
} from "../support/credentials-fixtures.ts";
import {
  assertLiveLabelCheck,
  assertLiveScopeCheck,
  runLiveCheck,
} from "../support/live-desktop-app-fixtures.ts";
import {
  compileLiveBuildWithShim,
  createThrowawayPlaygroundItem,
  deleteThrowawayPlaygroundItem,
  homebrewOpExecutable,
  inspectProcessEnv,
  minimalPath,
  playgroundKey,
  readPlaygroundToken,
  stopSpawnedProcess,
  waitForFile,
  withPlaygroundRateLimitCheck,
  writeLiveChildScript,
} from "../support/live-playground-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

function discoverDesktopAccountUuid(userHome: string): string {
  const listed = Bun.spawnSync(
    [homebrewOpExecutable, "account", "list", "--format", "json"],
    {
      cwd: "/",
      env: { PATH: minimalPath, LANG: "C", HOME: userHome },
      stdout: "pipe",
      stderr: "pipe",
      timeout: 15_000,
    },
  );
  if (listed.exitedDueToTimeout) {
    throw new Error("Timed out listing desktop-app accounts.");
  }
  if (listed.exitCode !== 0) {
    throw new Error(
      `Failed to list desktop-app accounts (exit ${String(listed.exitCode)}).`,
    );
  }
  const parsed: unknown = JSON.parse(listed.stdout.toString());
  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new Error("No 1Password desktop-app account found.");
  }
  const entries: readonly unknown[] = parsed;
  for (const entry of entries) {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      continue;
    }
    const uuidEntry = Object.entries(entry).find(
      ([key]) => key === "account_uuid",
    );
    if (typeof uuidEntry?.[1] === "string" && uuidEntry[1].length > 0) {
      return uuidEntry[1];
    }
  }
  throw new Error("No account_uuid field found in op account list output.");
}

const isLiveDesktopApp = process.env.AGENT_CREDENTIALS_LIVE === "desktop-app";
const isLivePlantedItemCall =
  process.env.AGENT_CREDENTIALS_LIVE === "desktop-app-planted-item-call";

describe("spec 2 check 2: live desktop-app Playground contract", () => {
  test.skipIf(!isLiveDesktopApp)(
    "AGENT_CREDENTIALS_LIVE=desktop-app: check (0 prompts), check --label (0 prompts), and exec (1 Touch ID prompt) deliver throwaway Playground secret on stdin without ps eww leak",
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
          const accountUuid = discoverDesktopAccountUuid(userHome);
          const root = testFolder("ac9-live-desktop-");
          let vaultId: string | undefined;
          let itemId: string | undefined;

          try {
            const created = createThrowawayPlaygroundItem(
              userHome,
              token,
              "ac9-live-desktop",
            );
            vaultId = created.vaultId;
            itemId = created.itemId;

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
              sha256Hex(created.secretValue),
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
                    adapter: "desktop-app",
                    vaultId,
                    account: accountUuid,
                  },
                },
                rules: [
                  {
                    label: "playground-desktop-live",
                    name: "Playground desktop-app live stdin rule",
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

            process.stderr.write(
              "[CHECK 2 STEP 1/3] Running credentials check --json (expect 0 Touch ID prompts)\n",
            );
            assertLiveScopeCheck(
              runLiveCheck(shimPath, callerFolder, []),
              playgroundKey,
              ["ready"],
            );

            process.stderr.write(
              "[CHECK 2 STEP 2/3] Running credentials check --label playground-desktop-live --json (expect 0 Touch ID prompts)\n",
            );
            assertLiveLabelCheck(
              runLiveCheck(shimPath, callerFolder, [
                "--label",
                "playground-desktop-live",
              ]),
              "playground-desktop-live",
              playgroundKey,
              ["ready"],
            );

            process.stderr.write(
              "[CHECK 2 STEP 3/3] Running credentials exec --label playground-desktop-live --json (expect 1 Touch ID prompt when locked)\n",
            );
            const execProc = Bun.spawn(
              [
                shimPath,
                "exec",
                "--label",
                "playground-desktop-live",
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
            const execStdoutPromise = new Response(execProc.stdout).text();
            const execStderrPromise = new Response(execProc.stderr).text();
            let stdinPsOutput = "";
            try {
              await waitForFile(syncFolder, childReadyName, 30_000);
              const childPid = Number.parseInt(
                readFileSync(childReadyFile, "utf8").trim(),
                10,
              );
              expect(Number.isSafeInteger(childPid) && childPid > 0).toBe(true);
              stdinPsOutput = inspectProcessEnv(childPid);
            } finally {
              writeFileSync(childStopFile, "stop");
              await stopSpawnedProcess(execProc);
            }
            const [execStdout, execStderr] = await Promise.all([
              execStdoutPromise,
              execStderrPromise,
            ]);
            expect(execProc.exitCode).toBe(0);
            expect(execStdout).toContain("SUCCESS_COMPLETED");
            expect(stdinPsOutput.includes(created.secretValue)).toBe(false);
            expect(execStdout.includes(created.secretValue)).toBe(false);
            expect(execStderr.includes(created.secretValue)).toBe(false);

            process.stderr.write(
              "[CHECK 2 POST-UNLOCK] Re-running credentials check --json and --label after exec unlock (expect 0 prompts and readiness ready)\n",
            );
            assertLiveScopeCheck(
              runLiveCheck(shimPath, callerFolder, []),
              playgroundKey,
              ["ready"],
            );
            assertLiveLabelCheck(
              runLiveCheck(shimPath, callerFolder, [
                "--label",
                "playground-desktop-live",
              ]),
              "playground-desktop-live",
              playgroundKey,
              ["ready"],
            );

            const unapproved = Bun.spawnSync(
              [
                shimPath,
                "exec",
                "--label",
                "unapproved-live-label",
                "--program",
                childPath,
                "--json",
              ],
              {
                cwd: callerFolder,
                stdout: "pipe",
                stderr: "pipe",
                timeout: 15_000,
              },
            );
            expect(unapproved.exitedDueToTimeout).toBe(false);
            expect(unapproved.exitCode).toBe(3);
            expect(unapproved.stdout.toString()).toContain(
              "DOMAIN_CREDENTIALS_UNAPPROVED",
            );

            const pending = Bun.spawnSync([shimPath, "pending", "--json"], {
              cwd: callerFolder,
              stdout: "pipe",
              stderr: "pipe",
              timeout: 15_000,
            });
            expect(pending.exitedDueToTimeout).toBe(false);
            expect(pending.exitCode).toBe(0);
            expect(pending.stdout.toString()).toContain('"cases":[]');
          } finally {
            if (vaultId !== undefined && itemId !== undefined) {
              expect(
                deleteThrowawayPlaygroundItem(vaultId, itemId, userHome, token),
              ).toBe(true);
            }
            rmSync(root, { recursive: true, force: true });
          }
        },
      );
    },
    120_000,
  );

  test.skipIf(!isLivePlantedItemCall)(
    "AGENT_CREDENTIALS_LIVE=desktop-app-planted-item-call NC: planted checkReference calling op item get --account triggers a Touch ID prompt",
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
          const accountUuid = discoverDesktopAccountUuid(userHome);
          const root = testFolder("ac9-live-desktop-nc-");
          let vaultId: string | undefined;
          let itemId: string | undefined;

          try {
            const created = createThrowawayPlaygroundItem(
              userHome,
              token,
              "ac9-live-desktop",
            );
            vaultId = created.vaultId;
            itemId = created.itemId;

            const policyFolder = join(root, "policy-dir");
            const workingFolder = join(root, "work");
            const callerFolder = join(root, "caller");
            const stateRoot = join(root, "state");
            for (const folder of [policyFolder, workingFolder, callerFolder]) {
              mkdirSync(folder, { recursive: true, mode: 0o700 });
              chmodSync(folder, 0o700);
            }
            const childPath = join(root, "unused-child.ts");
            writeFileSync(
              childPath,
              `#!${process.execPath}\nprocess.exit(0);\n`,
              {
                mode: 0o700,
              },
            );
            chmodSync(childPath, 0o700);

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
                    adapter: "desktop-app",
                    vaultId,
                    account: accountUuid,
                  },
                },
                rules: [
                  {
                    label: "playground-desktop-nc",
                    name: "Planted item-get check rule",
                    program: childPath,
                    args: [],
                    cwd: workingFolder,
                    secrets: [
                      { scope: playgroundKey, reference: secretReference },
                    ],
                  },
                ],
              }),
              { mode: 0o600 },
            );
            chmodSync(policyPath, 0o600);
            const homePath = readAbsolutePath(userHome);
            const opPath = readAbsolutePath(homebrewOpExecutable);
            expect(homePath).toBeDefined();
            expect(opPath).toBeDefined();
            if (homePath === undefined || opPath === undefined) return;
            const codesignVerifier = buildCodesignVerifier();
            let plantedItemGetRan = false;
            const plantedBuilt = testBuildWithRootChain({
              policyPath,
              stateRoot,
              opPath: homebrewOpExecutable,
              opSha256: "0".repeat(64),
              userHome,
              callerFolder: () => callerFolder,
              overrideDesktopAppAdapter: (base) => ({
                ...base,
                verify: (programs) => codesignVerifier(opPath, programs),
                checkReference: async (
                  _reference,
                  _scopeSettings,
                  programs,
                ) => {
                  process.stderr.write(
                    "[CHECK 2 NC] Running planted checkReference with op item get --account (expect 1 Touch ID prompt)\n",
                  );
                  const ran = await programs.inspect({
                    executable: boundary.path(homebrewOpExecutable),
                    args: [
                      "item",
                      "get",
                      created.itemId,
                      "--vault",
                      created.vaultId,
                      "--account",
                      accountUuid,
                    ],
                    workingFolder: boundary.path("/"),
                    environment: buildChildEnvironment(homePath),
                    timeoutMilliseconds: 12_000,
                    outputLimitBytes: 65_536,
                    shutdownMilliseconds: 2_000,
                  });
                  plantedItemGetRan = true;
                  return ran.exitCode === 0
                    ? { kind: "ready" }
                    : {
                        kind: "unavailable",
                        reason: "planted-item-get-failed",
                      };
                },
              }),
            });

            const checked = await runInProcess(
              plantedBuilt.contract,
              plantedBuilt.setup,
            )(["check", "--label", "playground-desktop-nc", "--json"]);
            expect(plantedItemGetRan).toBe(true);
            expect(checked).toMatchObject({
              kind: "envelope",
              exitCode: 0,
              envelope: {
                result: {
                  causeCode: "SUCCESS_UNCHANGED",
                  data: {
                    label: "playground-desktop-nc",
                    scope: playgroundKey,
                    adapter: "desktop-app",
                    readiness: "ready",
                  },
                },
              },
            });
          } finally {
            if (vaultId !== undefined && itemId !== undefined) {
              expect(
                deleteThrowawayPlaygroundItem(vaultId, itemId, userHome, token),
              ).toBe(true);
            }
            rmSync(root, { recursive: true, force: true });
          }
        },
      );
    },
    120_000,
  );
});
