import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  watch,
  writeFileSync,
} from "node:fs";
import { userInfo } from "node:os";
import { join } from "node:path";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import { readAbsolutePath } from "../../src/shared/secret-references.ts";
import { sha256Hex } from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const playgroundKey = "agent-credentials-playground";
const playgroundAccount = "service-account";
const securityExecutable = join("/", "usr", "bin", "security");
const homebrewOpExecutable = join("/", "opt", "homebrew", "bin", "op");
const psExecutable = join("/", "bin", "ps");
const minimalPath = [join("/", "usr", "bin"), join("/", "bin")].join(":");

function waitForFile(
  folder: string,
  fileName: string,
  timeoutMilliseconds: number,
): Promise<void> {
  const target = join(folder, fileName);
  if (existsSync(target)) return Promise.resolve();
  return new Promise<void>((resolvePromise, rejectPromise) => {
    let settled = false;
    const finish = (error?: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      watcher.close();
      if (error !== undefined) rejectPromise(error);
      else resolvePromise();
    };
    const watcher = watch(folder, (_event, changedName) => {
      if (
        (changedName === null || changedName === fileName) &&
        existsSync(target)
      ) {
        finish();
      }
    });
    const timer = setTimeout(() => {
      finish(new Error(`Timed out waiting for ${fileName}`));
    }, timeoutMilliseconds);
    if (existsSync(target)) finish();
  });
}

function readJsonId(rawJson: string): string | undefined {
  const parsed: unknown = JSON.parse(rawJson);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return undefined;
  }
  const entry = Object.entries(parsed).find(([key]) => key === "id");
  return typeof entry?.[1] === "string" && entry[1].length > 0
    ? entry[1]
    : undefined;
}

function readPlaygroundToken(userHome: string): string {
  const result = Bun.spawnSync(
    [
      securityExecutable,
      "find-generic-password",
      "-w",
      "-s",
      playgroundKey,
      "-a",
      playgroundAccount,
    ],
    {
      cwd: "/",
      env: { PATH: minimalPath, LANG: "C", HOME: userHome },
      stdout: "pipe",
      stderr: "pipe",
      timeout: 15_000,
    },
  );
  if (result.exitCode !== 0) {
    throw new Error(
      `Failed to read Playground token from login Keychain (exit ${String(result.exitCode)}).`,
    );
  }
  const token = result.stdout.toString().replace(/\r?\n$/, "");
  if (token.length === 0) {
    throw new Error("Playground token from login Keychain was empty.");
  }
  return token;
}

function runOp(
  args: readonly string[],
  userHome: string,
  token: string,
): {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
} {
  const result = Bun.spawnSync([homebrewOpExecutable, ...args], {
    cwd: "/",
    env: {
      PATH: minimalPath,
      LANG: "C",
      HOME: userHome,
      OP_SERVICE_ACCOUNT_TOKEN: token,
    },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
  });
  return {
    exitCode: result.exitCode,
    stdout: result.stdout.toString(),
    stderr: result.stderr.toString(),
  };
}

function inspectProcessEnv(pid: number): string {
  const result = Bun.spawnSync([psExecutable, "eww", "-p", String(pid)], {
    cwd: "/",
    env: { PATH: minimalPath, LANG: "C" },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 10_000,
  });
  if (result.exitCode !== 0) {
    throw new Error(
      `ps eww -p ${String(pid)} failed with exit ${String(result.exitCode)}`,
    );
  }
  return result.stdout.toString();
}

function waitForStopSnippet(readyFile: string, stopFile: string): string {
  return `const readyPath = ${JSON.stringify(readyFile)};
const stopPath = ${JSON.stringify(stopFile)};
const readyTmp = readyPath + ".tmp";
writeFileSync(readyTmp, String(process.pid));
renameSync(readyTmp, readyPath);

if (!existsSync(stopPath)) {
  await new Promise<void>((resolvePromise) => {
    let done = false;
    const stopName = basename(stopPath);
    const finish = (): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      watcher.close();
      resolvePromise();
    };
    const watcher = watch(dirname(stopPath), (_event, changedName) => {
      if ((changedName === null || changedName === stopName) && existsSync(stopPath)) {
        finish();
      }
    });
    const timer = setTimeout(finish, 15_000);
    if (existsSync(stopPath)) finish();
  });
}

process.exit(0);`;
}

function writeLiveChildScript(
  root: string,
  expectedSha256: string,
  readyFile: string,
  stopFile: string,
): string {
  const scriptPath = join(root, "live-child.ts");
  const code = `#!${process.execPath}
import { createHash } from "node:crypto";
import { existsSync, renameSync, watch, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";

const stdinBytes = await new Response(Bun.stdin.stream()).bytes();
const actualSha = createHash("sha256").update(stdinBytes).digest("hex");
if (actualSha !== ${JSON.stringify(expectedSha256)}) process.exit(11);

${waitForStopSnippet(readyFile, stopFile)}
`;
  writeFileSync(scriptPath, code, { mode: 0o700 });
  chmodSync(scriptPath, 0o700);
  return scriptPath;
}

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

function compileLiveBuildWithShim(
  root: string,
  policyPath: string,
  stateRoot: string,
): string {
  const binaryPath = join(root, "credentials-live");
  const compile = Bun.spawnSync(
    [
      process.execPath,
      "build",
      "--compile",
      "--no-compile-autoload-bunfig",
      "--no-compile-autoload-dotenv",
      "--define",
      `BUILD_POLICY_PATH=${JSON.stringify(policyPath)}`,
      "--define",
      `BUILD_STATE_ROOT=${JSON.stringify(stateRoot)}`,
      join(repoRoot, "src/builds/live.ts"),
      "--outfile",
      binaryPath,
    ],
    { cwd: root, stdout: "pipe", stderr: "pipe", timeout: 60_000 },
  );
  if (compile.exitCode !== 0) {
    throw new Error(
      `Failed to compile live build (exit ${String(compile.exitCode)}): ${compile.stderr.toString()}`,
    );
  }
  const absoluteBinary = readAbsolutePath(binaryPath);
  if (absoluteBinary === undefined) {
    throw new Error("Compiled live binary path was not absolute.");
  }
  const shimPath = join(root, "credentials");
  writeFileSync(shimPath, buildLaunchShim(absoluteBinary), { mode: 0o700 });
  chmodSync(shimPath, 0o700);
  return shimPath;
}

const isLiveServiceAccount =
  process.env.AGENT_CREDENTIALS_LIVE === "service-account";

describe("spec check 10: live service-account Playground contract", () => {
  test.skipIf(!isLiveServiceAccount)(
    "AGENT_CREDENTIALS_LIVE=service-account: reads throwaway Playground item on stdin without ps eww or op item get leak, refuses absent keychain service, and proves env negative control",
    async () => {
      const root = testFolder("ac3-live-sa-");
      const userHome = userInfo().homedir;
      const token = readPlaygroundToken(userHome);
      let vaultId: string | undefined;
      let itemId: string | undefined;

      try {
        const vaultResult = runOp(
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
        const createResult = runOp(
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

        const secretReference = ["op:/", vaultId, itemId, "credential"].join(
          "/",
        );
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
                scope: playgroundKey,
                reference: secretReference,
                program: childPath,
                args: [],
                cwd: workingFolder,
                delivery: { kind: "stdin" },
                timeoutMs: 30_000,
              },
              {
                label: "playground-absent-token",
                name: "Playground absent keychain service rule",
                scope: "absent-keychain-scope",
                reference: secretReference,
                program: childPath,
                args: [],
                cwd: workingFolder,
                delivery: { kind: "stdin" },
                timeoutMs: 15_000,
              },
            ],
          }),
          { mode: 0o600 },
        );
        chmodSync(policyPath, 0o600);

        const shimPath = compileLiveBuildWithShim(root, policyPath, stateRoot);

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

        const itemGetResult = runOp(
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
          const deleteResult = runOp(
            ["item", "delete", itemId, "--vault", vaultId],
            userHome,
            token,
          );
          expect(deleteResult.exitCode).toBe(0);
        }
        rmSync(root, { recursive: true, force: true });
      }
    },
    90_000,
  );
});
