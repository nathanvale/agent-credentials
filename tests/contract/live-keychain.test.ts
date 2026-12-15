import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  compileLiveBuildWithShim,
  inspectProcessEnv,
  stopSpawnedProcess,
  waitForFile,
  writeLiveChildScript,
} from "../support/live-playground-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

function requireLiveEnv(name: string): string {
  const value = process.env[name];
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new Error(`Missing required environment variable ${name}.`);
  }
  return value.trim();
}

function readLiveKeychainInputs(): {
  readonly service: string;
  readonly account: string;
  readonly secretSha256: string;
} {
  return {
    service: requireLiveEnv("AGENT_CREDENTIALS_LIVE_KEYCHAIN_SERVICE"),
    account: requireLiveEnv("AGENT_CREDENTIALS_LIVE_KEYCHAIN_ACCOUNT"),
    secretSha256: requireLiveEnv("AGENT_CREDENTIALS_LIVE_KEYCHAIN_SHA256"),
  };
}

function readObjectField(value: unknown, field: string): unknown {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return undefined;
  }
  return Object.entries(value).find(([key]) => key === field)?.[1];
}

function writeLiveKeychainPolicy(input: {
  readonly policyFolder: string;
  readonly service: string;
  readonly account: string;
  readonly missingAccount: string;
  readonly childPath: string;
  readonly workingFolder: string;
}): string {
  const policyPath = join(input.policyFolder, "policy.json");
  writeFileSync(
    policyPath,
    JSON.stringify({
      scopes: {
        "live-keychain-scope": {
          adapter: "keychain",
          service: input.service,
        },
      },
      rules: [
        {
          label: "keychain-live",
          name: "Keychain live stdin rule",
          program: input.childPath,
          args: [],
          cwd: input.workingFolder,
          timeoutMs: 30_000,
          secrets: [
            {
              scope: "live-keychain-scope",
              reference: `keychain://${input.service}/${input.account}`,
              delivery: { kind: "stdin" },
            },
          ],
        },
        {
          label: "keychain-live-missing",
          name: "Keychain live missing item rule",
          program: input.childPath,
          args: [],
          cwd: input.workingFolder,
          timeoutMs: 30_000,
          secrets: [
            {
              scope: "live-keychain-scope",
              reference: `keychain://${input.service}/${input.missingAccount}`,
              delivery: { kind: "stdin" },
            },
          ],
        },
      ],
    }),
    { mode: 0o600 },
  );
  chmodSync(policyPath, 0o600);
  return policyPath;
}

async function runLiveExecWithPsCheck(input: {
  readonly shimPath: string;
  readonly callerFolder: string;
  readonly childPath: string;
  readonly syncFolder: string;
  readonly readyName: string;
  readonly readyFile: string;
  readonly stopFile: string;
}): Promise<{
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly psOutput: string;
}> {
  rmSync(input.readyFile, { force: true });
  rmSync(input.stopFile, { force: true });
  const execProc = Bun.spawn(
    [
      input.shimPath,
      "exec",
      "--label",
      "keychain-live",
      "--program",
      input.childPath,
      "--json",
    ],
    {
      cwd: input.callerFolder,
      stdout: "pipe",
      stderr: "pipe",
    },
  );
  const stdoutPromise = new Response(execProc.stdout).text();
  const stderrPromise = new Response(execProc.stderr).text();
  let psOutput: string | undefined;
  let stdout: string | undefined;
  let stderr: string | undefined;
  try {
    await waitForFile(input.syncFolder, input.readyName, 30_000);
    const childPid = Number.parseInt(
      readFileSync(input.readyFile, "utf8").trim(),
      10,
    );
    expect(Number.isSafeInteger(childPid) && childPid > 0).toBe(true);
    psOutput = inspectProcessEnv(childPid);
  } finally {
    writeFileSync(input.stopFile, "stop");
    await stopSpawnedProcess(execProc);
    const [outResult, errResult] = await Promise.allSettled([
      stdoutPromise,
      stderrPromise,
    ]);
    stdout = outResult.status === "fulfilled" ? outResult.value : "";
    stderr = errResult.status === "fulfilled" ? errResult.value : "";
  }
  return {
    exitCode: execProc.exitCode,
    stdout: stdout ?? "",
    stderr: stderr ?? "",
    psOutput: psOutput ?? "",
  };
}

function prepareLiveKeychainWorkspace(
  root: string,
  inputs: {
    readonly service: string;
    readonly account: string;
    readonly secretSha256: string;
  },
) {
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
  const readyName = "child-ready";
  const readyFile = join(syncFolder, readyName);
  const stopFile = join(syncFolder, "child-stop");
  const childPath = writeLiveChildScript(
    root,
    inputs.secretSha256,
    readyFile,
    stopFile,
  );
  const policyPath = writeLiveKeychainPolicy({
    policyFolder,
    service: inputs.service,
    account: inputs.account,
    missingAccount: `${inputs.account}-absent`,
    childPath,
    workingFolder,
  });
  const shimPath = compileLiveBuildWithShim(root, policyPath, stateRoot);
  return {
    callerFolder,
    syncFolder,
    readyName,
    readyFile,
    stopFile,
    childPath,
    shimPath,
  };
}

function deleteLiveKeychainItemAndVerifyAbsent(item: {
  readonly service: string;
  readonly account: string;
}): void {
  const securityPath = join("/", "usr", "bin", "security");
  const args = ["-s", item.service, "-a", item.account];
  const deleted = Bun.spawnSync(
    [securityPath, "delete-generic-password", ...args],
    { stdout: "pipe", stderr: "pipe", timeout: 10_000 },
  );
  expect([deleted.exitedDueToTimeout, deleted.exitCode]).toEqual([false, 0]);
  const probe = Bun.spawnSync(
    [securityPath, "find-generic-password", ...args],
    { stdout: "pipe", stderr: "pipe", timeout: 10_000 },
  );
  expect([probe.exitedDueToTimeout, probe.exitCode]).toEqual([false, 44]);
}

const isLiveKeychainGui = process.env.AGENT_CREDENTIALS_LIVE === "keychain";
const isLiveKeychainSsh = process.env.AGENT_CREDENTIALS_LIVE === "keychain-ssh";
const isLiveKeychainAnyAppNegativeControl =
  process.env.AGENT_CREDENTIALS_LIVE === "keychain-any-app-nc";

describe("spec 2 check 4: attended live keychain contract", () => {
  test.skipIf(!isLiveKeychainSsh)(
    "AGENT_CREDENTIALS_LIVE=keychain-ssh: exec over SSH or non-GUI session returns _UNAVAILABLE (repair-custody) within 15 s",
    () => {
      const root = testFolder("ac10-live-kc-ssh-");
      try {
        const inputs = readLiveKeychainInputs();
        const policyFolder = join(root, "policy-dir");
        const workingFolder = join(root, "work");
        const callerFolder = join(root, "caller");
        const stateRoot = join(root, "state");
        for (const folder of [policyFolder, workingFolder, callerFolder]) {
          mkdirSync(folder, { recursive: true, mode: 0o700 });
          chmodSync(folder, 0o700);
        }
        const childPath = join(root, "unused-ssh-child.ts");
        writeFileSync(childPath, `#!${process.execPath}\nprocess.exit(0);\n`, {
          mode: 0o700,
        });
        chmodSync(childPath, 0o700);
        const policyPath = writeLiveKeychainPolicy({
          policyFolder,
          service: inputs.service,
          account: inputs.account,
          missingAccount: `${inputs.account}-absent`,
          childPath,
          workingFolder,
        });
        const shimPath = compileLiveBuildWithShim(root, policyPath, stateRoot);

        const startedAt = performance.now();
        const ran = Bun.spawnSync(
          [
            shimPath,
            "exec",
            "--label",
            "keychain-live",
            "--program",
            childPath,
            "--json",
          ],
          {
            cwd: callerFolder,
            stdout: "pipe",
            stderr: "pipe",
            timeout: 20_000,
          },
        );
        const elapsedMs = performance.now() - startedAt;
        expect(ran.exitedDueToTimeout).toBe(false);
        expect(elapsedMs).toBeLessThanOrEqual(15_000);
        expect(ran.exitCode).toBe(3);
        const stdout = ran.stdout.toString();
        expect(stdout).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");
        expect(stdout).toContain("repair-custody");
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
    60_000,
  );

  test.skipIf(!isLiveKeychainGui)(
    "AGENT_CREDENTIALS_LIVE=keychain: check (0 prompts), check --label (0 prompts), first exec (1 prompt -> Always Allow), second exec (0 prompts), unapproved, pending, and missing",
    async () => {
      const root = testFolder("ac10-live-kc-gui-");
      let itemToDelete:
        | { readonly service: string; readonly account: string }
        | undefined;
      try {
        const inputs = readLiveKeychainInputs();
        itemToDelete = { service: inputs.service, account: inputs.account };
        const harness = prepareLiveKeychainWorkspace(root, inputs);
        const { callerFolder, childPath, shimPath } = harness;

        process.stderr.write(
          "[CHECK 4 STEP 1/5] Running credentials check --json (expect 0 prompts)\n",
        );
        const scopeCheck = Bun.spawnSync([shimPath, "check", "--json"], {
          cwd: callerFolder,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 30_000,
        });
        expect(scopeCheck.exitedDueToTimeout).toBe(false);
        expect(scopeCheck.exitCode).toBe(0);
        const scopeEnvelope: unknown = JSON.parse(scopeCheck.stdout.toString());
        const scopes = readObjectField(
          readObjectField(readObjectField(scopeEnvelope, "result"), "data"),
          "scopes",
        );
        expect(Array.isArray(scopes)).toBe(true);
        if (Array.isArray(scopes)) {
          const entries: readonly unknown[] = scopes;
          const matched: unknown = entries.find(
            (entry: unknown) =>
              readObjectField(entry, "scope") === "live-keychain-scope" &&
              readObjectField(entry, "adapter") === "keychain",
          );
          expect(readObjectField(matched, "readiness")).toBe("ready");
        }

        process.stderr.write(
          "[CHECK 4 STEP 2/5] Running credentials check --label keychain-live --json (expect 0 prompts)\n",
        );
        const labelCheck = Bun.spawnSync(
          [shimPath, "check", "--label", "keychain-live", "--json"],
          {
            cwd: callerFolder,
            stdout: "pipe",
            stderr: "pipe",
            timeout: 30_000,
          },
        );
        expect(labelCheck.exitedDueToTimeout).toBe(false);
        expect(labelCheck.exitCode).toBe(0);
        const labelEnvelope: unknown = JSON.parse(labelCheck.stdout.toString());
        const labelData = readObjectField(
          readObjectField(labelEnvelope, "result"),
          "data",
        );
        expect(readObjectField(labelData, "readiness")).toBe("ready");

        process.stderr.write(
          "[CHECK 4 STEP 3/5] First exec (expect 1 Keychain prompt -> click Always Allow)\n",
        );
        const firstExec = await runLiveExecWithPsCheck(harness);
        expect(firstExec.exitCode).toBe(0);
        expect(firstExec.stdout).toContain("SUCCESS_COMPLETED");
        expect(firstExec.psOutput.length).toBeGreaterThan(0);

        process.stderr.write(
          "[CHECK 4 STEP 4/5] Second exec (expect 0 prompts after Always Allow)\n",
        );
        const secondExec = await runLiveExecWithPsCheck(harness);
        expect(secondExec.exitCode).toBe(0);
        expect(secondExec.stdout).toContain("SUCCESS_COMPLETED");

        process.stderr.write(
          "[CHECK 4 STEP 5/5] Unapproved, pending, and missing item checks\n",
        );
        const unapproved = Bun.spawnSync(
          [
            shimPath,
            "exec",
            "--label",
            "unapproved-live-keychain",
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

        const missingExec = Bun.spawnSync(
          [
            shimPath,
            "exec",
            "--label",
            "keychain-live-missing",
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
        expect(missingExec.exitedDueToTimeout).toBe(false);
        expect(missingExec.exitCode).toBe(3);
        expect(missingExec.stdout.toString()).toContain(
          "DOMAIN_CREDENTIALS_MISSING",
        );
        expect(missingExec.stdout.toString()).toContain("provision-secret");
      } finally {
        try {
          if (itemToDelete !== undefined) {
            deleteLiveKeychainItemAndVerifyAbsent(itemToDelete);
          }
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }
    },
    120_000,
  );

  test.skipIf(!isLiveKeychainAnyAppNegativeControl)(
    "AGENT_CREDENTIALS_LIVE=keychain-any-app-nc: Check 4 -A negative control reads item with 0 GUI prompts and deletes it in finally",
    async () => {
      const root = testFolder("ac10-live-kc-nc-");
      let itemToDelete:
        | { readonly service: string; readonly account: string }
        | undefined;
      try {
        const inputs = readLiveKeychainInputs();
        itemToDelete = { service: inputs.service, account: inputs.account };
        const harness = prepareLiveKeychainWorkspace(root, inputs);

        process.stderr.write(
          "[CHECK 4 NC -A] Running exec against -A item (expect 0 GUI prompts, which proves -A fails the prompt count)\n",
        );
        const execResult = await runLiveExecWithPsCheck(harness);
        expect(execResult.exitCode).toBe(0);
        expect(execResult.stdout).toContain("SUCCESS_COMPLETED");
        expect(execResult.psOutput.length).toBeGreaterThan(0);
      } finally {
        try {
          if (itemToDelete !== undefined) {
            deleteLiveKeychainItemAndVerifyAbsent(itemToDelete);
          }
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }
    },
    60_000,
  );
});
