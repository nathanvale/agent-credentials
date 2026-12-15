import { describe, expect, test } from "bun:test";
import { chmodSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type {
  ProgramRequest,
  ProgramResult,
  ProgramsCapability,
} from "agent-cli-kernel";
import { runInProcess } from "agent-cli-kernel";
import { buildDesktopAppAdapter } from "../../src/adapters/desktop-app-adapter.ts";
import { buildKeychainAdapter } from "../../src/adapters/keychain-adapter.ts";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import { testBuild } from "../../src/builds/test.ts";
import { ReadOnceSecret } from "../../src/shared/read-once-secret.ts";
import {
  readKeychainService,
  readOnePasswordAccount,
  readOnePasswordId,
  readOnePasswordSecretReference,
  readSecretScope,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
} from "../support/credentials-fixtures.ts";
import {
  buildServiceFrontDouble,
  fixtureServiceLabel,
  serviceFoldersOf,
  serviceLaunchHost,
  setupServiceLaunchWorkspace,
} from "../support/service-launch-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const rootUid = 0;
const serviceBudgetMilliseconds = 30_000;

function recordingPrograms(): {
  readonly requests: ProgramRequest[];
  readonly capability: ProgramsCapability;
} {
  const requests: ProgramRequest[] = [];
  return {
    requests,
    capability: {
      inspect: (request: ProgramRequest): Promise<ProgramResult> => {
        requests.push(request);
        return Promise.resolve({
          stdout: "fixture-secret-value\n",
          stderr: "",
          exitCode: 0,
          terminationConfirmed: true,
          outputTruncated: false,
        });
      },
      supplied: () => Promise.reject(new Error("supplied not used")),
      domain: () => {
        throw new Error("domain not used");
      },
    },
  };
}

function opFixture(): {
  readonly scope: NonNullable<ReturnType<typeof readSecretScope>>;
  readonly vaultId: NonNullable<ReturnType<typeof readOnePasswordId>>;
  readonly reference: NonNullable<
    ReturnType<typeof readOnePasswordSecretReference>
  >["reference"];
} {
  const scope = readSecretScope("limit-vault");
  const vaultId = readOnePasswordId(makeFixtureId("l"));
  const parsed = readOnePasswordSecretReference(
    makeFixtureOpReference("l", "i", "credential"),
  );
  if (scope === undefined || vaultId === undefined || parsed === undefined) {
    throw new Error("Fixture values failed to parse.");
  }
  return { scope, vaultId, reference: parsed.reference };
}

describe("a Service launch's 30-second read budget reaches each credential adapter", () => {
  async function launchWithSlowReads(readMilliseconds: number): Promise<{
    readonly causeCode: unknown;
    readonly limits: unknown[];
  }> {
    const workspace = setupServiceLaunchWorkspace();
    try {
      let clock = 1_000_000;
      const limits: unknown[] = [];
      const policyPath = workspace.writePolicy({ serviceRules: [] });
      writeFileSync(
        policyPath,
        JSON.stringify({
          scopes: {
            "limit-keys": { adapter: "keychain", service: "actest.limit" },
          },
          serviceRules: [
            {
              ...workspace.serviceRule,
              secrets: [1, 2, 3].map((key) => ({
                scope: "limit-keys",
                reference: `keychain://actest.limit/key-${String(key)}`,
                delivery: { kind: "env", variable: `LIMIT_KEY_${String(key)}` },
              })),
            },
          ],
        }),
      );
      const built = testBuild({
        policyPath,
        stateRoot: workspace.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: join(workspace.root, "home"),
        ...serviceLaunchHost(workspace, rootUid),
        uid: rootUid,
        now: () => clock,
        serviceFront: buildServiceFrontDouble([{ kind: "ready" }]).seam,
        serviceFolders: serviceFoldersOf(workspace),
        overrideKeychainAdapter: (base) => ({
          ...base,
          verify: () => Promise.resolve({ ok: true }),
          readSecret: (_reference, _scopeSettings, _programs, limit) => {
            limits.push(limit);
            clock += readMilliseconds;
            return Promise.resolve({
              kind: "secret",
              secret: new ReadOnceSecret("limit-fixture-value"),
            });
          },
        }),
      });
      const ran = await runInProcess(
        built.contract,
        built.setup,
      )(["service", "launch", "--label", fixtureServiceLabel]);
      if (ran.kind !== "envelope") {
        throw new Error(`Expected an envelope, got ${ran.kind}.`);
      }
      return { causeCode: ran.envelope.result.causeCode, limits };
    } finally {
      rmSync(workspace.root, { recursive: true, force: true });
    }
  }

  test("each of 3 reads is told the time left when it starts: 30, 21 and 12 seconds when each read takes 9", async () => {
    expect(await launchWithSlowReads(9_000)).toEqual({
      causeCode: "SUCCESS_COMPLETED",
      limits: [
        { remainingMilliseconds: serviceBudgetMilliseconds },
        { remainingMilliseconds: 21_000 },
        { remainingMilliseconds: 12_000 },
      ],
    });
  });

  test("a read is not started with less than 1 millisecond left: after a first read of 29,999.5 ms the second is never asked", async () => {
    expect(await launchWithSlowReads(29_999.5)).toEqual({
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      limits: [{ remainingMilliseconds: serviceBudgetMilliseconds }],
    });
  });
});

describe("a credential adapter told how long is left never runs op for longer", () => {
  function serviceAccountRead(
    limit: { readonly remainingMilliseconds: number } | undefined,
  ): Promise<{
    readonly kind: string;
    readonly requests: readonly ProgramRequest[];
  }> {
    const root = testFolder("ac102-read-limit-");
    const tokenFile = join(root, "token");
    writeFileSync(tokenFile, "ops_fixture_token\n", { mode: 0o600 });
    chmodSync(tokenFile, 0o600);
    const fixture = opFixture();
    const programs = recordingPrograms();
    const adapter = buildServiceAccountAdapter({
      opPath: requireAbsolutePath(join(root, "op"), "opPath"),
      opVerifier: () => Promise.resolve({ ok: true }),
      userHome: requireAbsolutePath(root, "userHome"),
      host: {
        uid: process.getuid?.() ?? -1,
        ownerUidForPath: (_path, statUid) => statUid,
      },
      now: () => 5_000,
    });
    return adapter
      .readSecret(
        fixture.reference,
        {
          scope: fixture.scope,
          adapter: "service-account",
          vaultId: fixture.vaultId,
          tokenSource: {
            kind: "host-secret-file",
            path: requireAbsolutePath(tokenFile, "tokenFile"),
          },
        },
        programs.capability,
        limit,
      )
      .then((read) => ({ kind: read.kind, requests: programs.requests }))
      .finally(() => {
        rmSync(root, { recursive: true, force: true });
      });
  }

  function allowedMilliseconds(request: ProgramRequest | undefined): number {
    if (request === undefined) throw new Error("op was never run.");
    return request.timeoutMilliseconds + request.shutdownMilliseconds;
  }

  test("[positive control] with no limit the service-account adapter gives op its usual 12 seconds and 2 seconds to stop", async () => {
    const read = await serviceAccountRead(undefined);
    expect(read.kind).toBe("secret");
    expect(
      read.requests.map((request) => [
        request.timeoutMilliseconds,
        request.shutdownMilliseconds,
      ]),
    ).toEqual([[12_000, 2_000]]);
  });

  test("with 4 seconds left the service-account adapter gives op 4 seconds in all", async () => {
    const read = await serviceAccountRead({ remainingMilliseconds: 4_000 });
    expect(read.kind).toBe("secret");
    expect(allowedMilliseconds(read.requests[0])).toBe(4_000);
  });

  test("with 1 millisecond left the service-account adapter does not start op and reports unavailable", async () => {
    const read = await serviceAccountRead({ remainingMilliseconds: 1 });
    expect(read).toEqual({ kind: "unavailable", requests: [] });
  });

  test("with 4 seconds left the Keychain adapter asks its reader for at most 4 seconds", async () => {
    const scope = readSecretScope("limit-keys");
    const service = readKeychainService("actest.limit");
    if (scope === undefined || service === undefined) {
      throw new Error("Fixture values failed to parse.");
    }
    const timeouts: (number | undefined)[] = [];
    const adapter = buildKeychainAdapter({
      securityPath: requireAbsolutePath(
        join("/", "usr", "bin", "security"),
        "securityPath",
      ),
      userHome: requireAbsolutePath(join("/", "var", "empty"), "userHome"),
      platform: "darwin",
      readKeychainSecret: (input) => {
        timeouts.push(input.timeoutMilliseconds);
        return Promise.resolve("limit-fixture-value");
      },
    });
    const scopeSettings = { scope, adapter: "keychain", service } as const;
    const reference = adapter.validateSecretReference(
      "keychain://actest.limit/key-1",
      scopeSettings,
    );
    if (reference === undefined) throw new Error("Fixture reference is valid.");
    const read = await adapter.readSecret(
      reference,
      scopeSettings,
      recordingPrograms().capability,
      { remainingMilliseconds: 4_000 },
    );
    expect(read.kind).toBe("secret");
    expect(timeouts).toEqual([4_000]);
  });

  test("with 4 seconds left the desktop-app adapter gives op at most 4 seconds before it is stopped", async () => {
    const fixture = opFixture();
    const account = readOnePasswordAccount("limit-account");
    if (account === undefined) throw new Error("Fixture account is valid.");
    const programs = recordingPrograms();
    const adapter = buildDesktopAppAdapter({
      opPath: requireAbsolutePath(join("/", "bin", "false"), "opPath"),
      opVerifier: () => Promise.resolve({ ok: true }),
      userHome: requireAbsolutePath(join("/", "var", "empty"), "userHome"),
    });
    await adapter.readSecret(
      fixture.reference,
      {
        scope: fixture.scope,
        adapter: "desktop-app",
        vaultId: fixture.vaultId,
        account,
      },
      programs.capability,
      { remainingMilliseconds: 4_000 },
    );
    expect(
      programs.requests.map((request) => request.timeoutMilliseconds),
    ).toEqual([4_000]);
  });
});
