import { describe, expect, test } from "bun:test";
import { chmodSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { buildDesktopAppAdapter } from "../../src/adapters/desktop-app-adapter.ts";
import { buildInMemoryTestAdapter } from "../../src/adapters/in-memory-test-adapter.ts";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import {
  readAbsolutePath,
  readMilliseconds,
} from "../../src/shared/secret-references.ts";
import {
  readOpRecords,
  testBuildWithRootChain,
} from "../support/credentials-fixtures.ts";
import {
  assertDesktopCheckRecord,
  assertDesktopReadRecord,
  createDesktopAppWorkspace,
} from "../support/desktop-app-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("spec 2 check 1: desktop-app adapter core contracts", () => {
  test("adapter capability declares reportsMissingOnCheck false for desktop-app and true for service-account and in-memory-test", () => {
    const opPath = readAbsolutePath(join("/", "bin", "false"));
    const userHome = readAbsolutePath(join("/", "tmp"));
    expect(opPath).toBeDefined();
    expect(userHome).toBeDefined();
    if (opPath === undefined || userHome === undefined) return;
    const noopVerifier = () => Promise.resolve({ ok: true as const });
    const desktop = buildDesktopAppAdapter({
      opPath,
      opVerifier: noopVerifier,
      userHome,
    });
    const service = buildServiceAccountAdapter({
      opPath,
      opVerifier: noopVerifier,
      userHome,
      host: {
        uid: 501,
        ownerUidForPath: (_path: string, statUid: number): number => statUid,
      },
    });
    const memory = buildInMemoryTestAdapter(new Map());
    expect(desktop.reportsMissingOnCheck).toBe(false);
    expect(service.reportsMissingOnCheck).toBe(true);
    expect(memory.reportsMissingOnCheck).toBe(true);
  });

  test("check and check --label invoke only op account list --format json while exec invokes op read --account from '/' in minimal base env", async () => {
    const root = testFolder("ac9-desktop-happy-");
    try {
      const ws = createDesktopAppWorkspace(root);
      const built = testBuildWithRootChain({
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opDouble.path,
        opSha256: ws.opDouble.sha256,
        userHome: ws.userHome,
        callerFolder: () => ws.callerFolder,
        environment: {
          OP_SERVICE_ACCOUNT_TOKEN: "ops_polluted_caller_token",
          OP_CONNECT_HOST: "https://polluted.example",
          OP_CONNECT_TOKEN: "connect_polluted_token",
        },
      });

      const scopeCheck = await runInProcess(
        built.contract,
        built.setup,
      )(["check", "--json"]);
      expect(scopeCheck).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            causeCode: "SUCCESS_UNCHANGED",
            data: {
              scopes: [
                {
                  scope: "desktop-scope",
                  adapter: "desktop-app",
                  readiness: "ready",
                },
              ],
            },
          },
        },
      });
      const scopeRecords = readOpRecords(ws.recordFile);
      expect(scopeRecords).toHaveLength(1);
      if (scopeRecords[0] !== undefined) {
        assertDesktopCheckRecord(scopeRecords[0], ws.userHome);
      }

      rmSync(ws.recordFile, { force: true });
      const labelCheck = await runInProcess(
        built.contract,
        built.setup,
      )(["check", "--label", "desktop-secret", "--json"]);
      expect(labelCheck).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            causeCode: "SUCCESS_UNCHANGED",
            data: {
              label: "desktop-secret",
              scope: "desktop-scope",
              adapter: "desktop-app",
              readiness: "ready",
            },
          },
        },
      });
      const labelRecords = readOpRecords(ws.recordFile);
      expect(labelRecords).toHaveLength(1);
      if (labelRecords[0] !== undefined) {
        assertDesktopCheckRecord(labelRecords[0], ws.userHome);
      }

      rmSync(ws.recordFile, { force: true });
      const execResult = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "desktop-secret",
        "--program",
        ws.childPath,
        "--json",
      ]);
      expect(execResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            causeCode: "SUCCESS_COMPLETED",
            data: { exitCode: 0, label: "desktop-secret" },
          },
        },
      });
      const execRecords = readOpRecords(ws.recordFile);
      expect(execRecords).toHaveLength(1);
      if (execRecords[0] !== undefined) {
        assertDesktopReadRecord(
          execRecords[0],
          ws.account,
          ws.opRef,
          ws.userHome,
        );
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("locked and stalled op doubles return _UNAVAILABLE (repair-custody) within 15 s with zero raw stderr leaked", async () => {
    const root = testFolder("ac9-desktop-unavail-");
    try {
      const lockedWs = createDesktopAppWorkspace(join(root, "locked"), {
        opMode: "locked",
      });
      const lockedBuilt = testBuildWithRootChain({
        policyPath: lockedWs.policyPath,
        stateRoot: lockedWs.stateRoot,
        opPath: lockedWs.opDouble.path,
        opSha256: lockedWs.opDouble.sha256,
        userHome: lockedWs.userHome,
        callerFolder: () => lockedWs.callerFolder,
      });
      const lockedExec = await runInProcess(
        lockedBuilt.contract,
        lockedBuilt.setup,
      )([
        "exec",
        "--label",
        "desktop-secret",
        "--program",
        lockedWs.childPath,
        "--json",
      ]);
      expect(lockedExec).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });
      expect(JSON.stringify(lockedExec)).toContain("repair-custody");
      expect(JSON.stringify(lockedExec)).not.toContain(
        "SENSITIVE-STDERR-MARKER",
      );

      const lockedScopeCheck = await runInProcess(
        lockedBuilt.contract,
        lockedBuilt.setup,
      )(["check", "--json"]);
      expect(lockedScopeCheck).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: {
              scopes: [
                {
                  scope: "desktop-scope",
                  adapter: "desktop-app",
                  readiness: "unavailable",
                },
              ],
            },
          },
        },
      });
      expect(JSON.stringify(lockedScopeCheck)).not.toContain(
        "SENSITIVE-STDERR-MARKER",
      );

      const lockedCheck = await runInProcess(
        lockedBuilt.contract,
        lockedBuilt.setup,
      )(["check", "--label", "desktop-secret", "--json"]);
      expect(lockedCheck).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { data: { readiness: "unavailable" } } },
      });
      expect(JSON.stringify(lockedCheck)).not.toContain(
        "SENSITIVE-STDERR-MARKER",
      );

      const stallWs = createDesktopAppWorkspace(join(root, "stall"), {
        opMode: "stall",
      });
      const fastTimeout = readMilliseconds(300);
      expect(fastTimeout).toBeDefined();
      if (fastTimeout === undefined) return;
      const stallBuilt = testBuildWithRootChain({
        policyPath: stallWs.policyPath,
        stateRoot: stallWs.stateRoot,
        opPath: stallWs.opDouble.path,
        opSha256: stallWs.opDouble.sha256,
        userHome: stallWs.userHome,
        callerFolder: () => stallWs.callerFolder,
        desktopAppHelperTimeoutMs: fastTimeout,
      });
      const startedAt = performance.now();
      const stallExec = await runInProcess(
        stallBuilt.contract,
        stallBuilt.setup,
      )([
        "exec",
        "--label",
        "desktop-secret",
        "--program",
        stallWs.childPath,
        "--json",
      ]);
      expect(performance.now() - startedAt).toBeLessThan(15_000);
      expect(stallExec).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });
      expect(JSON.stringify(stallExec)).toContain("repair-custody");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("absent item returns _MISSING (provision-secret) on exec while check --label stays ready, and tampered op double fails SHA-256 verifier with zero calls", async () => {
    const root = testFolder("ac9-desktop-missing-tamper-");
    try {
      const ws = createDesktopAppWorkspace(root, { opMode: "missing" });
      const built = testBuildWithRootChain({
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opDouble.path,
        opSha256: ws.opDouble.sha256,
        userHome: ws.userHome,
        callerFolder: () => ws.callerFolder,
        environment: {
          OP_SERVICE_ACCOUNT_TOKEN: "ops_polluted_caller_token",
          OP_CONNECT_HOST: "https://polluted.example",
          OP_CONNECT_TOKEN: "connect_polluted_token",
        },
      });
      const checkLabel = await runInProcess(
        built.contract,
        built.setup,
      )(["check", "--label", "desktop-secret", "--json"]);
      expect(checkLabel).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: { data: { label: "desktop-secret", readiness: "ready" } },
        },
      });
      const execMissing = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "desktop-secret",
        "--program",
        ws.childPath,
        "--json",
      ]);
      expect(execMissing).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_MISSING" } },
      });
      expect(JSON.stringify(execMissing)).toContain("provision-secret");

      rmSync(ws.recordFile, { force: true });
      writeFileSync(ws.opDouble.path, "#!/bin/sh\necho tampered\n", {
        mode: 0o700,
      });
      chmodSync(ws.opDouble.path, 0o700);
      const tamperedResult = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "desktop-secret",
        "--program",
        ws.childPath,
        "--json",
      ]);
      expect(tamperedResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" } },
      });
      expect(readOpRecords(ws.recordFile)).toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("check and check --label return unavailable when op account list returns empty array, mismatched account, or malformed JSON", async () => {
    const root = testFolder("ac9-desktop-list-faults-");
    try {
      const faultModes = [
        "empty-accounts",
        "mismatched-account",
        "malformed-json",
      ] as const;
      for (const opMode of faultModes) {
        const ws = createDesktopAppWorkspace(join(root, opMode), { opMode });
        const built = testBuildWithRootChain({
          policyPath: ws.policyPath,
          stateRoot: ws.stateRoot,
          opPath: ws.opDouble.path,
          opSha256: ws.opDouble.sha256,
          userHome: ws.userHome,
          callerFolder: () => ws.callerFolder,
        });
        const scopeCheck = await runInProcess(
          built.contract,
          built.setup,
        )(["check", "--json"]);
        expect(scopeCheck).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: {
              causeCode: "SUCCESS_UNCHANGED",
              data: {
                scopes: [
                  {
                    scope: "desktop-scope",
                    adapter: "desktop-app",
                    readiness: "unavailable",
                  },
                ],
              },
            },
          },
        });
        const labelCheck = await runInProcess(
          built.contract,
          built.setup,
        )(["check", "--label", "desktop-secret", "--json"]);
        expect(labelCheck).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: {
              causeCode: "SUCCESS_UNCHANGED",
              data: {
                label: "desktop-secret",
                scope: "desktop-scope",
                adapter: "desktop-app",
                readiness: "unavailable",
              },
            },
          },
        });
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("property check: check and check --label match account against account_uuid, user_uuid, shorthand, url, or email and reject unrelated fields", async () => {
    const root = testFolder("ac9-desktop-account-fields-");
    try {
      const matchedFields = [
        "account_uuid",
        "user_uuid",
        "shorthand",
        "url",
        "email",
      ] as const;
      for (const field of matchedFields) {
        const accountValue = `match-${field}-value`;
        const ws = createDesktopAppWorkspace(join(root, field), {
          account: accountValue,
          accountEntries: [{ [field]: accountValue }],
        });
        const built = testBuildWithRootChain({
          policyPath: ws.policyPath,
          stateRoot: ws.stateRoot,
          opPath: ws.opDouble.path,
          opSha256: ws.opDouble.sha256,
          userHome: ws.userHome,
          callerFolder: () => ws.callerFolder,
        });
        const scopeCheck = await runInProcess(
          built.contract,
          built.setup,
        )(["check", "--json"]);
        expect(scopeCheck).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: {
              data: {
                scopes: [{ scope: "desktop-scope", readiness: "ready" }],
              },
            },
          },
        });
        const labelCheck = await runInProcess(
          built.contract,
          built.setup,
        )(["check", "--label", "desktop-secret", "--json"]);
        expect(labelCheck).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: { data: { label: "desktop-secret", readiness: "ready" } },
          },
        });
      }

      const unrelatedWs = createDesktopAppWorkspace(join(root, "unrelated"), {
        account: "acct-only-in-unrelated-field",
        accountEntries: [
          {
            unrelated_field: "acct-only-in-unrelated-field",
            account_uuid: "other-uuid",
          },
        ],
      });
      const unrelatedBuilt = testBuildWithRootChain({
        policyPath: unrelatedWs.policyPath,
        stateRoot: unrelatedWs.stateRoot,
        opPath: unrelatedWs.opDouble.path,
        opSha256: unrelatedWs.opDouble.sha256,
        userHome: unrelatedWs.userHome,
        callerFolder: () => unrelatedWs.callerFolder,
      });
      const unrelatedCheck = await runInProcess(
        unrelatedBuilt.contract,
        unrelatedBuilt.setup,
      )(["check", "--label", "desktop-secret", "--json"]);
      expect(unrelatedCheck).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: { label: "desktop-secret", readiness: "unavailable" },
          },
        },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
