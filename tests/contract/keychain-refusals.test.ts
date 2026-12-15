import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { boundary, runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import type { ReadKeychainSecret } from "../../src/shared/credential-adapter.ts";
import { buildChildEnvironment } from "../../src/shared/host-seam.ts";
import {
  readAbsolutePath,
  readKeychainSecretReference,
} from "../../src/shared/secret-references.ts";
import {
  makeFixtureOpReference,
  rootChainHostForPolicy,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import {
  assertSecurityCheckReferenceRecord,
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

function mutateAdapterSource(
  sourceText: string,
  anchor: string,
  replacement: string,
): string {
  const mutated = sourceText.replace(anchor, replacement);
  expect(mutated).not.toBe(sourceText);
  return mutated;
}

type KeychainWorkspace = ReturnType<typeof createKeychainWorkspace>;

function writeKeychainRulePolicy(
  folder: string,
  ws: KeychainWorkspace,
  rule: {
    readonly label?: string;
    readonly name: string;
    readonly scope?: string;
    readonly reference: string;
    readonly program?: string;
  },
): string {
  return writePolicyFile(folder, "policy.json", {
    scopes: { "keychain-scope": { adapter: "keychain", service: ws.service } },
    rules: [
      {
        label: rule.label ?? "keychain-secret",
        name: rule.name,
        program: rule.program ?? ws.childPath,
        args: [],
        cwd: ws.workingFolder,
        secrets: [
          { scope: rule.scope ?? "keychain-scope", reference: rule.reference },
        ],
      },
    ],
  });
}

function buildKeychainTest(
  ws: KeychainWorkspace,
  overrides: Partial<Parameters<typeof testBuild>[0]> = {},
) {
  return testBuild({
    policyPath: ws.policyPath,
    stateRoot: ws.stateRoot,
    opPath: join("/", "bin", "false"),
    opSha256: "0".repeat(64),
    securityPath: ws.securityDouble.path,
    userHome: ws.userHome,
    ...rootChainHostForPolicy(overrides.policyPath ?? ws.policyPath),
    callerFolder: () => ws.callerFolder,
    ...overrides,
  });
}

function expectRefusalCause(result: unknown, causeCode: string): void {
  expect(result).toMatchObject({
    kind: "envelope",
    exitCode: 3,
    envelope: { result: { causeCode } },
  });
}

function runCli(built: ReturnType<typeof testBuild>, argv: readonly string[]) {
  return runInProcess(built.contract, built.setup)(argv);
}

describe("spec 2 check 3: keychain refusals, property tests, and negative controls", () => {
  test("property check: invalid keychain:// references and unallowed services refuse with _POLICY_INVALID and zero security or Bun.secrets calls", async () => {
    const root = testFolder("ac10-keychain-prop-");
    try {
      const ws = createKeychainWorkspace(root);
      const secretCalls: KeychainSecretCall[] = [];
      const invalidReferences: readonly string[] = [
        makeFixtureKeychainReference(makeRandomFixtureService(), ws.account),
        `keychain:///${ws.account}`,
        `keychain://${ws.service}/`,
        `keychain://${ws.service}`,
        `keychain://${ws.service}/${ws.account}/extra`,
        `keychain://../${ws.account}`,
        `keychain://${ws.service}/..`,
        `keychain://./${ws.account}`,
        `keychain://${ws.service}/.`,
        `keychain://${ws.service}/a..b`,
        `keychain://${ws.service}/${ws.account}?query=1`,
        `keychain://${ws.service}/${ws.account}#fragment`,
        `keychain://${ws.service}/${ws.account}\x00bad`,
        `keychain://${ws.service}/${ws.account}\nbad`,
        `keychain://${ws.service}/   `,
        `keychain://   /${ws.account}`,
        `keychain://-flag/${ws.account}`,
        `keychain://${ws.service}/-a`,
        makeFixtureOpReference("a", "b", "credential"),
      ];

      const recordSecretCall: ReadKeychainSecret = ({ service, account }) => {
        secretCalls.push({ service: service.value, account: account.value });
        return Promise.resolve(ws.secretValue);
      };

      for (const [index, badRef] of invalidReferences.entries()) {
        const policyPath = writeKeychainRulePolicy(
          join(root, `policy-ref-${String(index)}`),
          ws,
          { name: "Invalid keychain reference", reference: badRef },
        );
        const built = buildKeychainTest(ws, {
          policyPath,
          readKeychainSecret: recordSecretCall,
        });
        const result = await runCli(built, [
          "exec",
          "--label",
          "keychain-secret",
          "--program",
          ws.childPath,
          "--json",
        ]);
        expectRefusalCause(result, "DOMAIN_CREDENTIALS_POLICY_INVALID");
      }

      const unallowedScopePolicy = writeKeychainRulePolicy(
        join(root, "policy-unallowed-scope"),
        ws,
        {
          name: "Unallowed scope rule",
          scope: "other-scope",
          reference: ws.keychainRef,
        },
      );
      const unallowedBuilt = buildKeychainTest(ws, {
        policyPath: unallowedScopePolicy,
        readKeychainSecret: recordSecretCall,
      });
      expectRefusalCause(
        await runCli(unallowedBuilt, ["check", "--json"]),
        "DOMAIN_CREDENTIALS_POLICY_INVALID",
      );

      const validBuilt = buildKeychainTest(ws, {
        readKeychainSecret: recordSecretCall,
      });
      const unknownLabel = await runCli(validBuilt, [
        "exec",
        "--label",
        "not-approved",
        "--program",
        ws.childPath,
        "--json",
      ]);
      expectRefusalCause(unknownLabel, "DOMAIN_CREDENTIALS_UNAPPROVED");
      expect(readSecurityRecords(ws.recordFile)).toEqual([]);
      expect(secretCalls).toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("negative controls 1-4: planted Bun.secrets.get in check, and planted -w, -g, -ws on security are each caught", async () => {
    const root = testFolder("ac10-keychain-nc-check-");
    try {
      const ws = createKeychainWorkspace(root);
      const homePath = readAbsolutePath(ws.userHome);
      expect(homePath).toBeDefined();
      if (homePath === undefined) return;
      const baseEnv = buildChildEnvironment(homePath);

      const secretCalls: KeychainSecretCall[] = [];
      const parsedRef = readKeychainSecretReference(ws.keychainRef);
      expect(parsedRef).toBeDefined();
      if (parsedRef === undefined) return;
      const readSecretSpy: ReadKeychainSecret = ({
        service,
        account,
      }): Promise<string | null> => {
        secretCalls.push({ service: service.value, account: account.value });
        return Promise.resolve(ws.secretValue);
      };
      const plantedSecretsInCheck = buildKeychainTest(ws, {
        readKeychainSecret: readSecretSpy,
        overrideKeychainAdapter: (base) => ({
          ...base,
          checkReference: async () => {
            await readSecretSpy({
              service: parsedRef.service,
              account: parsedRef.account,
            });
            return { kind: "ready" };
          },
        }),
      });
      await runCli(plantedSecretsInCheck, [
        "check",
        "--label",
        "keychain-secret",
        "--json",
      ]);
      expect(secretCalls.length).toBeGreaterThan(0);

      const forbiddenFlagCases = [
        [
          "-w",
          ["find-generic-password", "-w", "-s", ws.service, "-a", ws.account],
        ],
        [
          "-g",
          ["find-generic-password", "-g", "-s", ws.service, "-a", ws.account],
        ],
        ["-ws", ["find-generic-password", "-ws", ws.service, "-a", ws.account]],
      ] as const;

      for (const [flag, args] of forbiddenFlagCases) {
        rmSync(ws.recordFile, { force: true });
        const plantedBuilt = buildKeychainTest(ws, {
          overrideKeychainAdapter: (base) => ({
            ...base,
            checkReference: async (_ref, _scope, programs) => {
              await programs.inspect({
                executable: boundary.path(ws.securityDouble.path),
                args,
                workingFolder: boundary.path("/"),
                environment: baseEnv,
                timeoutMilliseconds: 5_000,
                outputLimitBytes: 16_384,
                shutdownMilliseconds: 1_000,
              });
              return { kind: "ready" };
            },
          }),
        });
        await runCli(plantedBuilt, [
          "check",
          "--label",
          "keychain-secret",
          "--json",
        ]);
        const records = readSecurityRecords(ws.recordFile);
        expect(records).toHaveLength(1);
        expect(() => {
          if (records[0] !== undefined) {
            assertSecurityCheckReferenceRecord(
              records[0],
              ws.service,
              ws.account,
              ws.userHome,
            );
          }
        }).toThrow(`Forbidden security argument: ${flag}.`);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("negative controls 5-8: source scanner catches delete-generic-password and Bun.secrets.set, skipped scope check fails, and empty secret fails with _UNAVAILABLE", async () => {
    const root = testFolder("ac10-keychain-nc-source-");
    try {
      const adapterSource = readFileSync(
        join(repoRoot, "src/adapters/keychain-adapter.ts"),
        "utf8",
      );
      expect(scanKeychainAdapterSource(adapterSource)).toEqual({
        clean: true,
        hits: [],
      });

      const checkScopeAnchor =
        '      const ran = await runSecurity({\n        securityPath: settings.securityPath,\n        args: ["find-generic-password", "-s", scopeSettings.service.value],';
      const checkRefAnchor =
        '      const ran = await runSecurity({\n        securityPath: settings.securityPath,\n        args: [\n          "find-generic-password",\n          "-s",\n          parsed.service.value,';
      const scopeArgs =
        'args: ["find-generic-password", "-s", scopeSettings.service.value],';
      const refArgsHead =
        '          "find-generic-password",\n          "-s",\n          parsed.service.value,';
      const defaultReadAnchor =
        "  return secrets.get({\n    service: input.service.value,\n    name: input.account.value,\n  });";

      const plantedMutations: readonly (readonly [string, string, string])[] = [
        [
          "secrets.get in checkScope",
          checkScopeAnchor,
          `      await secrets.get({ service: "s", name: "a" });\n${checkScopeAnchor}`,
        ],
        [
          "secrets.get in checkReference",
          checkRefAnchor,
          `      await secrets.get({ service: "s", name: "a" });\n${checkRefAnchor}`,
        ],
        [
          "Bun.secrets.get in checkReference",
          checkRefAnchor,
          `      await Bun.secrets.get({ service: "s", name: "a" });\n${checkRefAnchor}`,
        ],
        [
          "Bun['secrets'].get in checkReference",
          checkRefAnchor,
          `      await Bun["secrets"].get({ service: "s", name: "a" });\n${checkRefAnchor}`,
        ],
        [
          "bare secrets alias in defaultReadKeychainSecret",
          defaultReadAnchor,
          "  const store = secrets;\n  return store.get({ service: input.service.value, name: input.account.value });",
        ],
        [
          "readKeychainValue in checkReference",
          checkRefAnchor,
          `      await readKeychainValue({ service: parsed.service, account: parsed.account });\n${checkRefAnchor}`,
        ],
        [
          "defaultReadKeychainSecret in checkScope",
          checkScopeAnchor,
          `      void defaultReadKeychainSecret;\n${checkScopeAnchor}`,
        ],
        [
          "readKeychainSecret in checkReference",
          checkRefAnchor,
          `      void settings.readKeychainSecret;\n${checkRefAnchor}`,
        ],
        ...["-w", "-g"].map((flag): readonly [string, string, string] => [
          `${flag} flag in checkReference`,
          refArgsHead,
          `          "find-generic-password",\n          "${flag}",\n          "-s",\n          parsed.service.value,`,
        ]),
        [
          "template literal -w flag in checkReference",
          refArgsHead,
          '          "find-generic-password",\n          `-w`,\n          "-s",\n          parsed.service.value,',
        ],
        [
          "-ws flag in checkScope",
          scopeArgs,
          'args: ["find-generic-password", "-ws", scopeSettings.service.value],',
        ],
        ...[
          "delete-generic-password",
          "set-generic-password-partition-list",
          "add-generic-password",
          "add-internet-password",
          "delete-internet-password",
          "delete-keychain",
        ].map((command): readonly [string, string, string] => [
          command,
          scopeArgs,
          `args: ["${command}", "-s", scopeSettings.service.value],`,
        ]),
        [
          "allowUnrestrictedAccess string literal",
          'reason: "keychain-unavailable"',
          'reason: "allowUnrestrictedAccess"',
        ],
        [
          "allowUnrestrictedAccess property",
          defaultReadAnchor,
          "  return secrets.get({ service: input.service.value, name: input.account.value, allowUnrestrictedAccess: true });",
        ],
        [
          "secrets.set in defaultReadKeychainSecret",
          defaultReadAnchor,
          '  return secrets.set({ service: input.service.value, name: input.account.value, value: "x" }).then(() => null);',
        ],
        [
          "Bun.secrets.set in defaultReadKeychainSecret",
          defaultReadAnchor,
          '  return Bun.secrets.set({ service: input.service.value, name: input.account.value, value: "x" }).then(() => null);',
        ],
        [
          "secrets.delete in defaultReadKeychainSecret",
          defaultReadAnchor,
          "  return secrets.delete({ service: input.service.value, name: input.account.value }).then(() => null);",
        ],
      ];

      for (const [name, anchor, replacement] of plantedMutations) {
        const mutated = mutateAdapterSource(adapterSource, anchor, replacement);
        const scanned = scanKeychainAdapterSource(mutated);
        expect({ name, clean: scanned.clean }).toEqual({ name, clean: false });
        expect(scanned.hits.length).toBeGreaterThan(0);
      }

      const ws = createKeychainWorkspace(root);
      const foreignService = makeRandomFixtureService();
      const foreignRef = makeFixtureKeychainReference(
        foreignService,
        makeRandomFixtureKeychainAccount(),
      );
      const crossServicePolicy = writeKeychainRulePolicy(
        join(root, "policy-cross-service"),
        ws,
        { name: "Cross-service rule", reference: foreignRef },
      );
      const strictBuilt = buildKeychainTest(ws, {
        policyPath: crossServicePolicy,
        readKeychainSecret: () => Promise.resolve(ws.secretValue),
      });
      expectRefusalCause(
        await runCli(strictBuilt, ["check", "--json"]),
        "DOMAIN_CREDENTIALS_POLICY_INVALID",
      );

      const skippedScopeBuilt = buildKeychainTest(ws, {
        policyPath: crossServicePolicy,
        readKeychainSecret: () => Promise.resolve(ws.secretValue),
        overrideKeychainAdapter: (base) => ({
          ...base,
          validateSecretReference: (reference, scopeSettings) =>
            scopeSettings.adapter === "keychain"
              ? base.validateSecretReference(
                  makeFixtureKeychainReference(
                    scopeSettings.service.value,
                    ws.account,
                  ),
                  scopeSettings,
                )
              : base.validateSecretReference(reference, scopeSettings),
        }),
      });
      expect(
        await runCli(skippedScopeBuilt, ["check", "--json"]),
      ).toMatchObject({ kind: "envelope", exitCode: 0 });

      const markerPath = join(root, "empty-child-ran.txt");
      const markerChild = join(root, "empty-marker-child.ts");
      writeFileSync(
        markerChild,
        `#!${process.execPath}\nimport { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(markerPath)}, "ran");\nprocess.exit(0);\n`,
        { mode: 0o700 },
      );
      chmodSync(markerChild, 0o700);
      const emptyPolicy = writeKeychainRulePolicy(
        join(root, "empty-policy"),
        ws,
        {
          label: "keychain-empty",
          name: "Empty secret rule",
          reference: ws.keychainRef,
          program: markerChild,
        },
      );
      const emptyBuilt = buildKeychainTest(ws, {
        policyPath: emptyPolicy,
        readKeychainSecret: () => Promise.resolve(""),
      });
      const emptyResult = await runCli(emptyBuilt, [
        "exec",
        "--label",
        "keychain-empty",
        "--program",
        markerChild,
        "--json",
      ]);
      expectRefusalCause(emptyResult, "DOMAIN_CREDENTIALS_UNAVAILABLE");
      expect(existsSync(markerPath)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
