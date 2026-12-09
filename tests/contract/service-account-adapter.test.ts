import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  type ProgramRequest,
  type ProgramResult,
  type ProgramsCapability,
  runInProcess,
} from "agent-cli-kernel";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { buildCodesignVerifier } from "../../src/adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import { liveBuild } from "../../src/builds/live.ts";
import { testBuild } from "../../src/builds/test.ts";
import { buildHostSeam } from "../../src/shared/host-seam.ts";
import {
  readAbsolutePath,
  readOnePasswordId,
  readOnePasswordSecretReference,
  readSecretScope,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import { readTokenSecretFile } from "../../src/shared/token-secret-file.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  rootChainHostForPolicy,
} from "../support/credentials-fixtures.ts";
import {
  createCheck4TokenFixture,
  createCrAndEmptyServiceAccountFixtures,
} from "../support/root-chain-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const expectedRequirement =
  '=identifier "com.1password.op" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "2BUA8C4S2C"';

const codesignExecutable = join("/", "usr", "bin", "codesign");
const securityExecutable = join("/", "usr", "bin", "security");
const homebrewOpExecutable = join("/", "opt", "homebrew", "bin", "op");
const systemLsExecutable = join("/", "bin", "ls");

function buildRecordingPrograms(
  responder: (request: ProgramRequest) => ProgramResult,
): {
  readonly requests: ProgramRequest[];
  readonly capability: ProgramsCapability;
} {
  const requests: ProgramRequest[] = [];
  const capability: ProgramsCapability = {
    inspect: (request: ProgramRequest): Promise<ProgramResult> => {
      requests.push(request);
      return Promise.resolve(responder(request));
    },
    supplied: () => Promise.reject(new Error("supplied not used")),
    domain: () => {
      throw new Error("domain not used");
    },
  };
  return { requests, capability };
}

describe("service-account adapter contracts", () => {
  test("buildCodesignVerifier passes exact --test-requirement args to /usr/bin/codesign and handles exit codes", async () => {
    const opPath = readAbsolutePath(homebrewOpExecutable);
    expect(opPath).toBeDefined();
    if (opPath === undefined) return;

    const passFake = buildRecordingPrograms(() => ({
      stdout: "",
      stderr: "",
      exitCode: 0,
      terminationConfirmed: true,
      outputTruncated: false,
    }));
    const verifier = buildCodesignVerifier();
    const okResult = await verifier(opPath, passFake.capability);
    expect(okResult).toEqual({ ok: true });
    expect(passFake.requests).toHaveLength(1);
    expect(passFake.requests[0]).toMatchObject({
      executable: codesignExecutable,
      args: [
        "--verify",
        "--strict",
        "--test-requirement",
        expectedRequirement,
        opPath.value,
      ],
      workingFolder: "/",
    });

    const failFake = buildRecordingPrograms(() => ({
      stdout: "",
      stderr: "code failed to satisfy specified code requirement(s)",
      exitCode: 3,
      terminationConfirmed: true,
      outputTruncated: false,
    }));
    const failResult = await verifier(opPath, failFake.capability);
    expect(failResult).toEqual({ ok: false, reason: "codesign-failed" });
  });

  const canRunMacOsCodesign =
    process.platform === "darwin" && existsSync(homebrewOpExecutable);

  test.skipIf(!canRunMacOsCodesign)(
    "macOS: buildCodesignVerifier accepts /opt/homebrew/bin/op and refuses /bin/ls",
    async () => {
      const opPath = readAbsolutePath(homebrewOpExecutable);
      const lsPath = readAbsolutePath(systemLsExecutable);
      expect(opPath).toBeDefined();
      expect(lsPath).toBeDefined();
      if (opPath === undefined || lsPath === undefined) return;

      const controller = new AbortController();
      const attached = programsAddon().attach({
        runId: "codesign-macos-test",
        commandIdentity: "credentials.exec",
        summary: "macOS codesign verification",
        signal: controller.signal,
        now: () => Date.now(),
      });
      try {
        const verifier = buildCodesignVerifier();
        const opCheck = await verifier(opPath, attached.capability);
        expect(opCheck).toEqual({ ok: true });

        const lsCheck = await verifier(lsPath, attached.capability);
        expect(lsCheck).toEqual({ ok: false, reason: "codesign-failed" });
      } finally {
        await attached.settle();
      }
    },
  );

  test("macos-keychain token source invokes /usr/bin/security with HOME set to settings.userHome, never '/'", async () => {
    const opPath = readAbsolutePath(homebrewOpExecutable);
    const scope = readSecretScope("agent-credentials-playground");
    const parsedRef = readOnePasswordSecretReference(
      makeFixtureOpReference("a", "b", "credential"),
    );
    expect(opPath).toBeDefined();
    expect(scope).toBeDefined();
    expect(parsedRef).toBeDefined();
    if (
      opPath === undefined ||
      scope === undefined ||
      parsedRef === undefined
    ) {
      return;
    }

    const userHome = readAbsolutePath(join("/", "Users", "fixture-user"));
    const vaultId = readOnePasswordId(makeFixtureId("a"));
    expect(userHome).toBeDefined();
    expect(vaultId).toBeDefined();
    if (userHome === undefined || vaultId === undefined) return;
    const fake = buildRecordingPrograms((request) => {
      if (request.executable === securityExecutable) {
        return {
          stdout: "keychain-token-value\n",
          stderr: "",
          exitCode: 0,
          terminationConfirmed: true,
          outputTruncated: false,
        };
      }
      return {
        stdout: "resolved-secret-value\n",
        stderr: "",
        exitCode: 0,
        terminationConfirmed: true,
        outputTruncated: false,
      };
    });

    const adapter = buildServiceAccountAdapter({
      opPath,
      opVerifier: () => Promise.resolve({ ok: true }),
      userHome,
      host: {
        uid: 501,
        ownerUidForPath: (_path: string, statUid: number): number => statUid,
      },
    });
    const result = await adapter.readSecret(
      parsedRef.reference,
      {
        scope,
        adapter: "service-account",
        vaultId,
        tokenSource: {
          kind: "macos-keychain",
          service: "agent-credentials-playground",
          account: "service-account",
        },
      },
      fake.capability,
    );

    expect(result.kind).toBe("secret");
    if (result.kind === "secret") {
      expect(result.secret.consume()).toBe("resolved-secret-value");
    }

    expect(fake.requests).toHaveLength(2);
    expect(fake.requests[0]).toMatchObject({
      executable: securityExecutable,
      args: [
        "find-generic-password",
        "-w",
        "-s",
        "agent-credentials-playground",
        "-a",
        "service-account",
      ],
      workingFolder: "/",
      environment: {
        HOME: userHome.value,
        LANG: "C",
      },
    });
    expect(fake.requests[0]?.environment?.HOME).toBe(userHome.value);
    expect(fake.requests[0]?.environment?.HOME).not.toBe("/");

    expect(fake.requests[1]).toMatchObject({
      executable: opPath.value,
      args: ["read", parsedRef.reference.value],
      workingFolder: "/",
      environment: {
        HOME: userHome.value,
        OP_SERVICE_ACCOUNT_TOKEN: "keychain-token-value",
      },
    });
  });

  test("preserves trailing CR in secret and refuses empty op output without spawning child", async () => {
    const root = testFolder("ac3-cr-empty-");
    try {
      const fx = createCrAndEmptyServiceAccountFixtures(root);
      const crResult = await runInProcess(
        fx.crBuilt.contract,
        fx.crBuilt.setup,
      )(["exec", "--label", "cr-secret", "--program", fx.crChild, "--json"]);
      expect(crResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });

      const emptyResult = await runInProcess(
        fx.emptyBuilt.contract,
        fx.emptyBuilt.setup,
      )([
        "exec",
        "--label",
        "empty-secret",
        "--program",
        fx.markerChild,
        "--json",
      ]);
      expect(emptyResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });
      expect(existsSync(fx.childMarker)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("vault or account not-found stderr classifies as unavailable (op-scope-not-found), never missing", async () => {
    const opPath = readAbsolutePath(homebrewOpExecutable);
    const userHome = readAbsolutePath(join("/", "Users", "fixture-user"));
    const scope = readSecretScope("fixture-scope");
    const vaultId = readOnePasswordId(makeFixtureId("a"));
    const parsedRef = readOnePasswordSecretReference(
      makeFixtureOpReference("a", "b", "credential"),
    );
    expect(opPath).toBeDefined();
    expect(userHome).toBeDefined();
    expect(scope).toBeDefined();
    expect(vaultId).toBeDefined();
    expect(parsedRef).toBeDefined();
    if (
      opPath === undefined ||
      userHome === undefined ||
      scope === undefined ||
      vaultId === undefined ||
      parsedRef === undefined
    )
      return;

    for (const stderrText of [
      '"vault" isn\'t a vault.\n',
      "vault could not be found\n",
      "account not found\n",
    ]) {
      const fake = buildRecordingPrograms((request) =>
        request.executable === securityExecutable
          ? {
              stdout: "tok\n",
              stderr: "",
              exitCode: 0,
              terminationConfirmed: true,
              outputTruncated: false,
            }
          : {
              stdout: "",
              stderr: stderrText,
              exitCode: 1,
              terminationConfirmed: true,
              outputTruncated: false,
            },
      );
      const adapter = buildServiceAccountAdapter({
        opPath,
        opVerifier: () => Promise.resolve({ ok: true }),
        userHome,
        host: {
          uid: 501,
          ownerUidForPath: (_path: string, statUid: number): number => statUid,
        },
      });
      const scopeSettings = {
        scope,
        adapter: "service-account" as const,
        vaultId,
        tokenSource: {
          kind: "macos-keychain" as const,
          service: "svc",
          account: "acct",
        },
      };
      const readResult = await adapter.readSecret(
        parsedRef.reference,
        scopeSettings,
        fake.capability,
      );
      expect(readResult).toEqual({
        kind: "unavailable",
        reason: "op-scope-not-found",
      });
      const checkResult = await adapter.checkReference(
        parsedRef.reference,
        scopeSettings,
        fake.capability,
      );
      expect(checkResult).toEqual({
        kind: "unavailable",
        reason: "op-scope-not-found",
      });
    }
  });

  test("spec 3 check 4: shared readTokenSecretFile accepts host.uid 0400/0600 up to 16 KiB, rejects 16 KiB + 1 and uid 0, and preserves liveBuild direct fixture mode", async () => {
    const root = testFolder("ac26-token-file-");
    try {
      const fx = createCheck4TokenFixture(root);
      const nonRootUid = 501;
      const baseHost = buildHostSeam();
      const userOwnedHost = {
        uid: nonRootUid,
        ownerUidForPath: (_path: string, _statUid: number): number =>
          nonRootUid,
      };
      const rootOwnedHost = {
        uid: nonRootUid,
        ownerUidForPath: (_path: string, _statUid: number): number => 0,
      };

      const exact16KiB = "t".repeat(16_384);
      for (const mode of [0o400, 0o600]) {
        const tokenPath = join(root, `token-exact-${mode.toString(8)}`);
        writeFileSync(tokenPath, exact16KiB, { mode });
        chmodSync(tokenPath, mode);
        const absToken = requireAbsolutePath(tokenPath, "tokenPath");
        expect(
          readTokenSecretFile({ filePath: absToken, host: userOwnedHost }),
        ).toEqual({ ok: true, token: exact16KiB });
        expect(
          readTokenSecretFile({ filePath: absToken, host: rootOwnedHost }),
        ).toEqual({ ok: false, reason: "file-invalid" });
        chmodSync(tokenPath, 0o600);
      }

      const oversizedPath = join(root, "token-oversized");
      writeFileSync(oversizedPath, "t".repeat(16_385), { mode: 0o600 });
      chmodSync(oversizedPath, 0o600);
      expect(
        readTokenSecretFile({
          filePath: requireAbsolutePath(oversizedPath, "oversizedPath"),
          host: userOwnedHost,
        }),
      ).toEqual({ ok: false, reason: "file-invalid" });

      const built = testBuild({
        policyPath: fx.rootPolicyPath,
        stateRoot: fx.stateRoot,
        opPath: fx.opDouble.path,
        opSha256: fx.opDouble.sha256,
        userHome: fx.userHome,
        ...rootChainHostForPolicy(fx.rootPolicyPath),
      });
      expect(
        await runInProcess(built.contract, built.setup)(["check", "--json"]),
      ).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: { scopes: [{ scope: "fixture-scope", readiness: "ready" }] },
          },
        },
      });

      const plantedRootTokenBuilt = testBuild({
        policyPath: fx.rootPolicyPath,
        stateRoot: fx.stateRoot,
        opPath: fx.opDouble.path,
        opSha256: fx.opDouble.sha256,
        userHome: fx.userHome,
        uid: nonRootUid,
        ...rootChainHostForPolicy(fx.rootPolicyPath, {
          overrides: new Map([
            [fx.validTokenPath, 0],
            [fx.workingFolder, nonRootUid],
            [fx.childPath, nonRootUid],
          ]),
        }),
      });
      expect(
        await runInProcess(
          plantedRootTokenBuilt.contract,
          plantedRootTokenBuilt.setup,
        )(["check", "--json"]),
      ).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
        },
      });

      const liveBuilt = liveBuild({
        policyPath: fx.directLivePolicyPath,
        stateRoot: join(root, "live-state"),
        host: {
          ...baseHost,
          userHome: requireAbsolutePath(fx.userHome, "userHome"),
          callerFolder: () => root,
          environment: {},
        },
      });
      expect(
        await runInProcess(
          liveBuilt.contract,
          liveBuilt.setup,
        )(["check", "--json"]),
      ).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            causeCode: "SUCCESS_UNCHANGED",
            data: {
              scopes: [{ scope: "keychain-scope", adapter: "keychain" }],
            },
          },
        },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
