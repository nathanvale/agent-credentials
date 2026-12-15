import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { type ProgramsCapability, runInProcess } from "agent-cli-kernel";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import { testBuild } from "../../src/builds/test.ts";
import {
  readAbsolutePath,
  readOnePasswordId,
  readOnePasswordSecretReference,
  readSecretScope,
} from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  readOpRecords,
  rootChainHostForPolicy,
  sha256Hex,
  writeFixtureChild,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

type PolicyReadFixture = {
  readonly userHome: string;
  readonly workingFolder: string;
  readonly stateRoot: string;
  readonly tokenPath: string;
  readonly recordFile: string;
  readonly opDouble: { readonly path: string; readonly sha256: string };
  readonly childPath: string;
  readonly vaultIdRaw: string;
  readonly opRefRaw: string;
  readonly policy: {
    readonly scopes: {
      readonly "fixture-scope": {
        readonly adapter: "service-account";
        readonly vaultId: string;
        readonly tokenSource: {
          readonly kind: "host-secret-file";
          readonly path: string;
        };
      };
    };
    readonly rules: readonly [
      {
        readonly label: string;
        readonly name: string;
        readonly program: string;
        readonly args: readonly string[];
        readonly cwd: string;
        readonly secrets: readonly [
          { readonly scope: string; readonly reference: string },
        ];
      },
    ];
  };
};

function setupPolicyReadFixture(
  root: string,
  tokenValue: string,
  secretValue: string,
  ruleName: string,
): PolicyReadFixture {
  const userHome = join(root, "home");
  const workingFolder = join(root, "work");
  const stateRoot = join(root, "state");
  mkdirSync(userHome, { recursive: true, mode: 0o700 });
  mkdirSync(workingFolder, { recursive: true, mode: 0o700 });

  const tokenPath = join(root, "sa-token");
  writeFileSync(tokenPath, `${tokenValue}\n`, { mode: 0o600 });
  chmodSync(tokenPath, 0o600);

  const recordFile = join(root, "op-record.jsonl");
  const opDouble = writeOpDouble(root, { recordFile, secretValue });
  const childPath = writeFixtureChild(root, {
    secretSha256: sha256Hex(secretValue),
    args: [],
    workingFolder,
    home: userHome,
  });

  const vaultIdRaw = makeFixtureId("a");
  const opRefRaw = makeFixtureOpReference("a", "b", "credential");
  return {
    userHome,
    workingFolder,
    stateRoot,
    tokenPath,
    recordFile,
    opDouble,
    childPath,
    vaultIdRaw,
    opRefRaw,
    policy: {
      scopes: {
        "fixture-scope": {
          adapter: "service-account",
          vaultId: vaultIdRaw,
          tokenSource: { kind: "host-secret-file", path: tokenPath },
        },
      },
      rules: [
        {
          label: "strict-rule",
          name: ruleName,
          program: childPath,
          args: [],
          cwd: workingFolder,
          secrets: [{ scope: "fixture-scope", reference: opRefRaw }],
        },
      ],
    },
  };
}

function createFifo(fifoPath: string): void {
  const result = Bun.spawnSync(["mkfifo", "-m", "600", fifoPath]);
  if (result.signalCode !== undefined || result.exitCode !== 0) {
    throw new Error(
      `mkfifo failed for ${fifoPath}: exit ${String(result.exitCode)}`,
    );
  }
  chmodSync(fifoPath, 0o600);
}

const unusedPrograms: ProgramsCapability = {
  inspect: () => Promise.reject(new Error("inspect must not be called")),
  supplied: () => Promise.reject(new Error("supplied must not be called")),
  domain: () => {
    throw new Error("domain must not be called");
  },
};

async function expectBothPolicyInvalid(
  built: ReturnType<typeof testBuild>,
  programPath: string,
): Promise<void> {
  const checkResult = await runInProcess(
    built.contract,
    built.setup,
  )(["check", "--json"]);
  expect(checkResult).toMatchObject({
    kind: "envelope",
    exitCode: 3,
    envelope: {
      result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
    },
  });
  const execResult = await runInProcess(
    built.contract,
    built.setup,
  )(["exec", "--label", "strict-rule", "--program", programPath, "--json"]);
  expect(execResult).toMatchObject({
    kind: "envelope",
    exitCode: 3,
    envelope: {
      result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
    },
  });
}

describe("credential policy and token file FIFO and fatal UTF-8 contracts", () => {
  test("FIFO at policy path or host-secret-file token path fails closed without hanging", async () => {
    const root = testFolder("ac4-fifo-");
    try {
      const fx = setupPolicyReadFixture(
        root,
        "tok-fifo-positive",
        "fifo-secret",
        "Strict rule",
      );
      const goodPolicyPath = writePolicyFile(
        join(root, "good-policy-dir"),
        "policy.json",
        fx.policy,
      );
      const goodBuilt = testBuild({
        policyPath: goodPolicyPath,
        stateRoot: fx.stateRoot,
        opPath: fx.opDouble.path,
        opSha256: fx.opDouble.sha256,
        userHome: fx.userHome,
        ...rootChainHostForPolicy(goodPolicyPath),
      });
      expect(
        await runInProcess(
          goodBuilt.contract,
          goodBuilt.setup,
        )(["check", "--json"]),
      ).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: {
              scopes: [{ scope: "fixture-scope", readiness: "ready" }],
            },
          },
        },
      });

      const fifoPolicyDir = join(root, "fifo-policy-dir");
      mkdirSync(fifoPolicyDir, { recursive: true, mode: 0o755 });
      chmodSync(fifoPolicyDir, 0o755);
      const fifoPolicyPath = join(fifoPolicyDir, "policy.json");
      createFifo(fifoPolicyPath);
      await expectBothPolicyInvalid(
        testBuild({
          policyPath: fifoPolicyPath,
          stateRoot: fx.stateRoot,
          opPath: fx.opDouble.path,
          opSha256: fx.opDouble.sha256,
          userHome: fx.userHome,
          ...rootChainHostForPolicy(fifoPolicyPath),
        }),
        fx.childPath,
      );

      const fifoTokenPath = join(root, "fifo-token");
      createFifo(fifoTokenPath);
      const fifoTokenPolicyPath = writePolicyFile(
        join(root, "fifo-token-policy-dir"),
        "policy.json",
        {
          ...fx.policy,
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              vaultId: fx.vaultIdRaw,
              tokenSource: { kind: "host-secret-file", path: fifoTokenPath },
            },
          },
        },
      );
      await expectBothPolicyInvalid(
        testBuild({
          policyPath: fifoTokenPolicyPath,
          stateRoot: fx.stateRoot,
          opPath: fx.opDouble.path,
          opSha256: fx.opDouble.sha256,
          userHome: fx.userHome,
          ...rootChainHostForPolicy(fifoTokenPolicyPath),
        }),
        fx.childPath,
      );

      const opAbsPath = readAbsolutePath(fx.opDouble.path);
      const homeAbsPath = readAbsolutePath(fx.userHome);
      const fifoTokenAbsPath = readAbsolutePath(fifoTokenPath);
      const scope = readSecretScope("fixture-scope");
      const vaultId = readOnePasswordId(fx.vaultIdRaw);
      const parsedRef = readOnePasswordSecretReference(fx.opRefRaw);
      expect(opAbsPath).toBeDefined();
      expect(homeAbsPath).toBeDefined();
      expect(fifoTokenAbsPath).toBeDefined();
      expect(scope).toBeDefined();
      expect(vaultId).toBeDefined();
      expect(parsedRef).toBeDefined();
      if (
        opAbsPath === undefined ||
        homeAbsPath === undefined ||
        fifoTokenAbsPath === undefined ||
        scope === undefined ||
        vaultId === undefined ||
        parsedRef === undefined
      ) {
        return;
      }

      const adapter = buildServiceAccountAdapter({
        opPath: opAbsPath,
        opVerifier: () => Promise.resolve({ ok: true }),
        userHome: homeAbsPath,
        host: {
          uid: process.getuid ? process.getuid() : 0,
          ownerUidForPath: (_path: string, statUid: number): number => statUid,
        },
      });
      const adapterResult = await adapter.readSecret(
        parsedRef.reference,
        {
          scope,
          adapter: "service-account",
          vaultId,
          tokenSource: { kind: "host-secret-file", path: fifoTokenAbsPath },
        },
        unusedPrograms,
      );
      expect(adapterResult).toEqual({
        kind: "unavailable",
        reason: "token-unavailable",
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("invalid UTF-8 bytes in policy rule name or host-secret-file token fail closed", async () => {
    const root = testFolder("ac4-utf8-");
    try {
      const fx = setupPolicyReadFixture(
        root,
        "tok-utf8-positive",
        "utf8-secret",
        "NAME_PLACEHOLDER",
      );
      const goodPolicyPath = writePolicyFile(
        join(root, "good-utf8-policy-dir"),
        "policy.json",
        fx.policy,
      );
      const goodBuilt = testBuild({
        policyPath: goodPolicyPath,
        stateRoot: fx.stateRoot,
        opPath: fx.opDouble.path,
        opSha256: fx.opDouble.sha256,
        userHome: fx.userHome,
        ...rootChainHostForPolicy(goodPolicyPath),
      });
      expect(
        await runInProcess(
          goodBuilt.contract,
          goodBuilt.setup,
        )(["check", "--json"]),
      ).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: {
              scopes: [{ scope: "fixture-scope", readiness: "ready" }],
            },
          },
        },
      });

      const badUtf8PolicyDir = join(root, "bad-utf8-policy-dir");
      mkdirSync(badUtf8PolicyDir, { recursive: true, mode: 0o755 });
      chmodSync(badUtf8PolicyDir, 0o755);
      const badUtf8PolicyPath = join(badUtf8PolicyDir, "policy.json");
      const [beforeName, afterName] = JSON.stringify(fx.policy).split(
        "NAME_PLACEHOLDER",
      );
      expect(beforeName).toBeDefined();
      expect(afterName).toBeDefined();
      if (beforeName === undefined || afterName === undefined) return;
      writeFileSync(
        badUtf8PolicyPath,
        Buffer.concat([
          Buffer.from(beforeName, "utf8"),
          Buffer.from([0x62, 0x61, 0x64, 0xff, 0xfe]),
          Buffer.from(afterName, "utf8"),
        ]),
        { mode: 0o600 },
      );
      chmodSync(badUtf8PolicyPath, 0o600);

      await expectBothPolicyInvalid(
        testBuild({
          policyPath: badUtf8PolicyPath,
          stateRoot: fx.stateRoot,
          opPath: fx.opDouble.path,
          opSha256: fx.opDouble.sha256,
          userHome: fx.userHome,
          ...rootChainHostForPolicy(badUtf8PolicyPath),
        }),
        fx.childPath,
      );

      const badUtf8TokenPath = join(root, "bad-utf8-token");
      writeFileSync(
        badUtf8TokenPath,
        Buffer.from([0x74, 0x6f, 0x6b, 0xff, 0xfe, 0x0a]),
        { mode: 0o600 },
      );
      chmodSync(badUtf8TokenPath, 0o600);
      const badTokenPolicyPath = writePolicyFile(
        join(root, "bad-utf8-token-policy-dir"),
        "policy.json",
        {
          ...fx.policy,
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              vaultId: fx.vaultIdRaw,
              tokenSource: { kind: "host-secret-file", path: badUtf8TokenPath },
            },
          },
        },
      );
      rmSync(fx.recordFile, { force: true });
      const badTokenBuilt = testBuild({
        policyPath: badTokenPolicyPath,
        stateRoot: fx.stateRoot,
        opPath: fx.opDouble.path,
        opSha256: fx.opDouble.sha256,
        userHome: fx.userHome,
        ...rootChainHostForPolicy(badTokenPolicyPath),
      });
      expect(
        await runInProcess(
          badTokenBuilt.contract,
          badTokenBuilt.setup,
        )(["check", "--json"]),
      ).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: {
            data: {
              scopes: [{ scope: "fixture-scope", readiness: "unavailable" }],
            },
          },
        },
      });
      expect(
        await runInProcess(
          badTokenBuilt.contract,
          badTokenBuilt.setup,
        )([
          "exec",
          "--label",
          "strict-rule",
          "--program",
          fx.childPath,
          "--json",
        ]),
      ).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });
      expect(readOpRecords(fx.recordFile)).toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
