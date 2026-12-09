import { describe, expect, test } from "bun:test";
import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { inspect } from "node:util";
import { type ProgramsCapability, runInProcess } from "agent-cli-kernel";
import {
  buildKeychainAdapter,
  readKeychainMilliseconds,
} from "../../src/adapters/keychain-adapter.ts";
import { testBuild } from "../../src/builds/test.ts";
import {
  readAbsolutePath,
  readKeychainSecretReference,
  readKeychainService,
  readMilliseconds,
  readSecretScope,
} from "../../src/shared/secret-references.ts";
import {
  rootChainHostForPolicy,
  sha256Hex,
} from "../support/credentials-fixtures.ts";
import {
  assertSecurityCheckReferenceRecord,
  assertSecurityCheckScopeRecord,
  createKeychainWorkspace,
  type KeychainSecretCall,
  makeFixtureKeychainReference,
  makeRandomFixtureKeychainAccount,
  makeRandomFixtureService,
  readSecurityRecords,
  scanKeychainAdapterSource,
} from "../support/keychain-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");

describe("spec 2 check 3: keychain adapter core contracts", () => {
  test("adapter declares reportsMissingOnCheck true, readSecret returns ReadOnceSecret matching double SHA-256, and stall budget caps at 15_000 ms", async () => {
    const securityPath = readAbsolutePath(join("/", "usr", "bin", "security"));
    const userHome = readAbsolutePath(join("/", "Users", "fixture-user"));
    const scope = readSecretScope("keychain-scope");
    const serviceName = makeRandomFixtureService();
    const accountName = makeRandomFixtureKeychainAccount();
    const service = readKeychainService(serviceName);
    const parsedRef = readKeychainSecretReference(
      makeFixtureKeychainReference(serviceName, accountName),
    );
    expect(securityPath).toBeDefined();
    expect(userHome).toBeDefined();
    expect(scope).toBeDefined();
    expect(service).toBeDefined();
    expect(parsedRef).toBeDefined();
    if (
      securityPath === undefined ||
      userHome === undefined ||
      scope === undefined ||
      service === undefined ||
      parsedRef === undefined
    )
      return;

    const secretValue = `keychain-read-once-${makeRandomFixtureKeychainAccount()}`;
    const calls: KeychainSecretCall[] = [];
    const adapter = buildKeychainAdapter({
      securityPath,
      userHome,
      readKeychainSecret: ({ service: svc, account: acct }) => {
        calls.push({ service: svc.value, account: acct.value });
        return Promise.resolve(secretValue);
      },
    });
    expect(adapter.name).toBe("keychain");
    expect(adapter.reportsMissingOnCheck).toBe(true);

    const unusedPrograms: ProgramsCapability = {
      inspect: () =>
        Promise.reject(new Error("inspect not used in readSecret")),
      supplied: () => Promise.reject(new Error("supplied not used")),
      domain: () => {
        throw new Error("domain not used");
      },
    };
    const read = await adapter.readSecret(
      parsedRef.reference,
      { scope, adapter: "keychain", service },
      unusedPrograms,
    );
    expect(read.kind).toBe("secret");
    if (read.kind !== "secret") return;

    expect(String(read.secret)).not.toContain(secretValue);
    expect(JSON.stringify(read.secret)).not.toContain(secretValue);
    expect(inspect(read.secret)).not.toContain(secretValue);
    const consumed = read.secret.consume();
    expect(sha256Hex(consumed)).toBe(sha256Hex(secretValue));
    expect(() => read.secret.consume()).toThrow("READ_ONCE_SECRET_CONSUMED");
    expect(calls).toEqual([{ service: serviceName, account: accountName }]);

    const huge = readMilliseconds(60_000);
    expect(huge).toBeDefined();
    if (huge === undefined) return;
    const clamped = readKeychainMilliseconds(huge);
    expect(clamped.totalMilliseconds).toBeLessThanOrEqual(15_000);
    expect(clamped.readTimeoutMilliseconds).toBeLessThanOrEqual(15_000);
    const defaults = readKeychainMilliseconds();
    expect(defaults.totalMilliseconds).toBeLessThanOrEqual(15_000);
    expect(defaults.readTimeoutMilliseconds).toBeLessThanOrEqual(15_000);
  });

  test("check and check --label invoke only exact security argv with zero Bun.secrets calls while exec reaches readKeychainSecret once", async () => {
    const root = testFolder("ac10-keychain-happy-");
    try {
      const ws = createKeychainWorkspace(root);
      const secretCalls: KeychainSecretCall[] = [];
      const built = testBuild({
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        securityPath: ws.securityDouble.path,
        ...rootChainHostForPolicy(ws.policyPath),
        readKeychainSecret: ({ service, account }) => {
          secretCalls.push({ service: service.value, account: account.value });
          return Promise.resolve(ws.secretValue);
        },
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
                  scope: "keychain-scope",
                  adapter: "keychain",
                  readiness: "ready",
                },
              ],
            },
          },
        },
      });
      expect(secretCalls).toEqual([]);
      const scopeRecords = readSecurityRecords(ws.recordFile);
      expect(scopeRecords).toHaveLength(1);
      if (scopeRecords[0] !== undefined) {
        assertSecurityCheckScopeRecord(
          scopeRecords[0],
          ws.service,
          ws.userHome,
        );
      }

      rmSync(ws.recordFile, { force: true });
      const labelCheck = await runInProcess(
        built.contract,
        built.setup,
      )(["check", "--label", "keychain-secret", "--json"]);
      expect(labelCheck).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            causeCode: "SUCCESS_UNCHANGED",
            data: {
              label: "keychain-secret",
              scope: "keychain-scope",
              adapter: "keychain",
              readiness: "ready",
            },
          },
        },
      });
      expect(secretCalls).toEqual([]);
      const labelRecords = readSecurityRecords(ws.recordFile);
      expect(labelRecords).toHaveLength(1);
      if (labelRecords[0] !== undefined) {
        assertSecurityCheckReferenceRecord(
          labelRecords[0],
          ws.service,
          ws.account,
          ws.userHome,
        );
      }

      rmSync(ws.recordFile, { force: true });
      const execResult = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "keychain-secret",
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
            data: { exitCode: 0, label: "keychain-secret" },
          },
        },
      });
      expect(JSON.stringify(execResult)).not.toContain(ws.secretValue);
      expect(readSecurityRecords(ws.recordFile)).toEqual([]);
      expect(secretCalls).toEqual([
        { service: ws.service, account: ws.account },
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("empty scope (exit 44 on -s) is ready, while missing item (exit 44 on -a or null read) is missing / _MISSING with provision-secret", async () => {
    const root = testFolder("ac10-keychain-missing-");
    try {
      const emptyScopeWs = createKeychainWorkspace(join(root, "empty-scope"), {
        securityMode: "empty-scope",
      });
      const emptyScopeCalls: KeychainSecretCall[] = [];
      const emptyScopeBuilt = testBuild({
        policyPath: emptyScopeWs.policyPath,
        stateRoot: emptyScopeWs.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        securityPath: emptyScopeWs.securityDouble.path,
        ...rootChainHostForPolicy(emptyScopeWs.policyPath),
        readKeychainSecret: ({ service, account }) => {
          emptyScopeCalls.push({
            service: service.value,
            account: account.value,
          });
          return Promise.resolve(null);
        },
        userHome: emptyScopeWs.userHome,
        callerFolder: () => emptyScopeWs.callerFolder,
      });

      const scopeResult = await runInProcess(
        emptyScopeBuilt.contract,
        emptyScopeBuilt.setup,
      )(["check", "--json"]);
      expect(scopeResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: {
              scopes: [
                {
                  scope: "keychain-scope",
                  adapter: "keychain",
                  readiness: "ready",
                },
              ],
            },
          },
        },
      });
      expect(emptyScopeCalls).toEqual([]);

      const labelResult = await runInProcess(
        emptyScopeBuilt.contract,
        emptyScopeBuilt.setup,
      )(["check", "--label", "keychain-secret", "--json"]);
      expect(labelResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: {
              label: "keychain-secret",
              scope: "keychain-scope",
              adapter: "keychain",
              readiness: "missing",
            },
          },
        },
      });
      expect(emptyScopeCalls).toEqual([]);

      const execMissing = await runInProcess(
        emptyScopeBuilt.contract,
        emptyScopeBuilt.setup,
      )([
        "exec",
        "--label",
        "keychain-secret",
        "--program",
        emptyScopeWs.childPath,
        "--json",
      ]);
      expect(execMissing).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_MISSING" },
        },
      });
      expect(JSON.stringify(execMissing)).toContain("provision-secret");
      expect(emptyScopeCalls).toEqual([
        { service: emptyScopeWs.service, account: emptyScopeWs.account },
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("ERR_SECRETS_INTERACTION_NOT_ALLOWED, security errors, and 15 s stall return _UNAVAILABLE (repair-custody) with zero raw error leaked", async () => {
    const root = testFolder("ac10-keychain-unavail-");
    try {
      const errWs = createKeychainWorkspace(join(root, "interaction"), {
        securityMode: "unavailable",
      });
      const interactionError = new Error(
        "ERR_SECRETS_INTERACTION_NOT_ALLOWED SENSITIVE-RAW-ERROR",
      );
      Reflect.set(
        interactionError,
        "code",
        "ERR_SECRETS_INTERACTION_NOT_ALLOWED",
      );
      const errBuilt = testBuild({
        policyPath: errWs.policyPath,
        stateRoot: errWs.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        securityPath: errWs.securityDouble.path,
        ...rootChainHostForPolicy(errWs.policyPath),
        readKeychainSecret: () => Promise.reject(interactionError),
        userHome: errWs.userHome,
        callerFolder: () => errWs.callerFolder,
      });

      const execUnavailable = await runInProcess(
        errBuilt.contract,
        errBuilt.setup,
      )([
        "exec",
        "--label",
        "keychain-secret",
        "--program",
        errWs.childPath,
        "--json",
      ]);
      expect(execUnavailable).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });
      expect(JSON.stringify(execUnavailable)).toContain("repair-custody");
      expect(JSON.stringify(execUnavailable)).not.toContain(
        "SENSITIVE-RAW-ERROR",
      );

      const checkScopeUnavailable = await runInProcess(
        errBuilt.contract,
        errBuilt.setup,
      )(["check", "--json"]);
      expect(checkScopeUnavailable).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: {
              scopes: [
                {
                  scope: "keychain-scope",
                  adapter: "keychain",
                  readiness: "unavailable",
                },
              ],
            },
          },
        },
      });
      expect(JSON.stringify(checkScopeUnavailable)).not.toContain(
        "SENSITIVE-SECURITY-STDERR-MARKER",
      );

      const checkLabelUnavailable = await runInProcess(
        errBuilt.contract,
        errBuilt.setup,
      )(["check", "--label", "keychain-secret", "--json"]);
      expect(checkLabelUnavailable).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: { label: "keychain-secret", readiness: "unavailable" },
          },
        },
      });
      expect(JSON.stringify(checkLabelUnavailable)).not.toContain(
        "SENSITIVE-SECURITY-STDERR-MARKER",
      );

      const stallWs = createKeychainWorkspace(join(root, "stall"), {
        securityMode: "stall",
      });
      const fastTimeout = readMilliseconds(250);
      expect(fastTimeout).toBeDefined();
      if (fastTimeout === undefined) return;
      const stallBuilt = testBuild({
        policyPath: stallWs.policyPath,
        stateRoot: stallWs.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        securityPath: stallWs.securityDouble.path,
        ...rootChainHostForPolicy(stallWs.policyPath),
        readKeychainSecret: () =>
          new Promise<string | null>((_resolve, reject) => {
            const late = setTimeout(() => {
              reject(new Error("LATE-REJECTION-MUST-NOT-CRASH"));
            }, 400);
            late.unref();
          }),
        keychainHelperTimeoutMs: fastTimeout,
        userHome: stallWs.userHome,
        callerFolder: () => stallWs.callerFolder,
      });

      const startedAt = performance.now();
      const stallExec = await runInProcess(
        stallBuilt.contract,
        stallBuilt.setup,
      )([
        "exec",
        "--label",
        "keychain-secret",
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

  test("source scan of src/adapters/keychain-adapter.ts finds zero write, delete, password-dump, or access-list tokens", () => {
    const adapterSource = readFileSync(
      join(repoRoot, "src/adapters/keychain-adapter.ts"),
      "utf8",
    );
    expect(scanKeychainAdapterSource(adapterSource)).toEqual({
      clean: true,
      hits: [],
    });
  });
});
