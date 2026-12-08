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
import { boundary, runInProcess } from "agent-cli-kernel";
import { buildCodesignVerifier } from "../../src/adapters/one-password-cli.ts";
import { testBuild } from "../../src/builds/test.ts";
import { buildChildEnvironment } from "../../src/shared/host-seam.ts";
import { readAbsolutePath } from "../../src/shared/secret-references.ts";
import { sha256Hex } from "../support/credentials-fixtures.ts";
import {
  compileLiveBuildWithShim,
  homebrewOpExecutable,
  inspectProcessEnv,
  minimalPath,
  playgroundKey,
  readJsonId,
  readPlaygroundToken,
  runPlaygroundOp,
  waitForFile,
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

function createThrowawayPlaygroundItem(
  userHome: string,
  token: string,
): {
  readonly vaultId: string;
  readonly itemId: string;
  readonly secretValue: string;
} {
  const vaultResult = runPlaygroundOp(
    ["vault", "get", playgroundKey, "--format", "json"],
    userHome,
    token,
  );
  expect(vaultResult.exitCode).toBe(0);
  const vaultId = readJsonId(vaultResult.stdout);
  if (vaultId === undefined) {
    throw new Error("Playground vault ID could not be read.");
  }
  const secretValue = randomBytes(24).toString("hex");
  const itemTitle = `ac9-live-desktop-${randomBytes(6).toString("hex")}`;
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
  const itemId = readJsonId(createResult.stdout);
  if (itemId === undefined) {
    throw new Error("Throwaway Playground item ID could not be read.");
  }
  return { vaultId, itemId, secretValue };
}

function deleteAndVerifyZeroThrowaway(
  vaultId: string,
  itemId: string,
  userHome: string,
  token: string,
): void {
  const deleteResult = runPlaygroundOp(
    ["item", "delete", itemId, "--vault", vaultId],
    userHome,
    token,
  );
  expect(deleteResult.exitCode).toBe(0);
  const listed = runPlaygroundOp(
    ["item", "list", "--vault", vaultId, "--format", "json"],
    userHome,
    token,
  );
  expect(listed.exitCode).toBe(0);
  expect(listed.stdout.includes(itemId)).toBe(false);
}

const isLiveDesktopApp = process.env.AGENT_CREDENTIALS_LIVE === "desktop-app";
const isLivePlantedItemCall =
  process.env.AGENT_CREDENTIALS_LIVE === "desktop-app-planted-item-call";

describe("spec 2 check 2: live desktop-app Playground contract", () => {
  test.skipIf(!isLiveDesktopApp)(
    "AGENT_CREDENTIALS_LIVE=desktop-app: check (0 prompts), check --label (0 prompts), and exec (1 Touch ID prompt) deliver throwaway Playground secret on stdin without ps eww leak",
    async () => {
      const root = testFolder("ac9-live-desktop-");
      const userHome = userInfo().homedir;
      const token = readPlaygroundToken(userHome);
      const accountUuid = discoverDesktopAccountUuid(userHome);
      let vaultId: string | undefined;
      let itemId: string | undefined;

      try {
        const created = createThrowawayPlaygroundItem(userHome, token);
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
        const secretReference = ["op:/", vaultId, itemId, "credential"].join(
          "/",
        );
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
                scope: playgroundKey,
                reference: secretReference,
                program: childPath,
                args: [],
                cwd: workingFolder,
                delivery: { kind: "stdin" },
                timeoutMs: 30_000,
              },
            ],
          }),
          { mode: 0o600 },
        );
        chmodSync(policyPath, 0o600);

        const shimPath = compileLiveBuildWithShim(root, policyPath, stateRoot);

        process.stderr.write(
          "[CHECK 2 STEP 1/3] Running credentials check --json (expect 0 Touch ID prompts)\n",
        );
        const scopeCheck = Bun.spawnSync([shimPath, "check", "--json"], {
          cwd: callerFolder,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 30_000,
        });
        expect(scopeCheck.exitCode).toBe(0);
        expect(scopeCheck.stdout.toString()).toContain("SUCCESS_UNCHANGED");

        process.stderr.write(
          "[CHECK 2 STEP 2/3] Running credentials check --label playground-desktop-live --json (expect 0 Touch ID prompts)\n",
        );
        const labelCheck = Bun.spawnSync(
          [shimPath, "check", "--label", "playground-desktop-live", "--json"],
          {
            cwd: callerFolder,
            stdout: "pipe",
            stderr: "pipe",
            timeout: 30_000,
          },
        );
        expect(labelCheck.exitCode).toBe(0);
        expect(labelCheck.stdout.toString()).toContain("SUCCESS_UNCHANGED");
        expect(labelCheck.stdout.toString()).not.toContain('"missing"');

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
          const exited = await execProc.exited;
          if (exited === null) execProc.kill("SIGKILL");
        }
        const execStdout = await new Response(execProc.stdout).text();
        expect(execProc.exitCode).toBe(0);
        expect(execStdout).toContain("SUCCESS_COMPLETED");
        expect(stdinPsOutput.includes(created.secretValue)).toBe(false);
        expect(execStdout.includes(created.secretValue)).toBe(false);
      } finally {
        if (vaultId !== undefined && itemId !== undefined) {
          deleteAndVerifyZeroThrowaway(vaultId, itemId, userHome, token);
        }
        rmSync(root, { recursive: true, force: true });
      }
    },
    120_000,
  );

  test.skipIf(!isLivePlantedItemCall)(
    "AGENT_CREDENTIALS_LIVE=desktop-app-planted-item-call NC: planted checkReference calling op item get --account triggers a Touch ID prompt",
    async () => {
      const root = testFolder("ac9-live-desktop-nc-");
      const userHome = userInfo().homedir;
      const token = readPlaygroundToken(userHome);
      const accountUuid = discoverDesktopAccountUuid(userHome);
      let vaultId: string | undefined;
      let itemId: string | undefined;

      try {
        const created = createThrowawayPlaygroundItem(userHome, token);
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
        writeFileSync(childPath, `#!${process.execPath}\nprocess.exit(0);\n`, {
          mode: 0o700,
        });
        chmodSync(childPath, 0o700);

        const secretReference = ["op:/", vaultId, itemId, "credential"].join(
          "/",
        );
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
                scope: playgroundKey,
                reference: secretReference,
                program: childPath,
                args: [],
                cwd: workingFolder,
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

        const plantedBuilt = testBuild({
          policyPath,
          stateRoot,
          opPath: homebrewOpExecutable,
          opSha256: "0".repeat(64),
          userHome,
          callerFolder: () => callerFolder,
          overrideDesktopAppAdapter: (base) => ({
            ...base,
            verify: (programs) => codesignVerifier(opPath, programs),
            checkReference: async (_reference, _scopeSettings, programs) => {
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
              return ran.exitCode === 0
                ? { kind: "ready" }
                : { kind: "unavailable", reason: "planted-item-get-failed" };
            },
          }),
        });

        const checked = await runInProcess(
          plantedBuilt.contract,
          plantedBuilt.setup,
        )(["check", "--label", "playground-desktop-nc", "--json"]);
        expect(checked).toMatchObject({ kind: "envelope", exitCode: 0 });
      } finally {
        if (vaultId !== undefined && itemId !== undefined) {
          deleteAndVerifyZeroThrowaway(vaultId, itemId, userHome, token);
        }
        rmSync(root, { recursive: true, force: true });
      }
    },
    120_000,
  );
});
