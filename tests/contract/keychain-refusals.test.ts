import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { boundary, runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import { buildChildEnvironment } from "../../src/shared/host-seam.ts";
import { readAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  makeFixtureOpReference,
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

      for (const [index, badRef] of invalidReferences.entries()) {
        const policyPath = writePolicyFile(
          join(root, `policy-ref-${String(index)}`),
          "policy.json",
          {
            scopes: {
              "keychain-scope": {
                adapter: "keychain",
                service: ws.service,
              },
            },
            rules: [
              {
                label: "keychain-secret",
                name: "Invalid keychain reference",
                scope: "keychain-scope",
                reference: badRef,
                program: ws.childPath,
                args: [],
                cwd: ws.workingFolder,
              },
            ],
          },
        );
        const built = testBuild({
          policyPath,
          stateRoot: ws.stateRoot,
          opPath: join("/", "bin", "false"),
          opSha256: "0".repeat(64),
          securityPath: ws.securityDouble.path,
          readKeychainSecret: (service, account) => {
            secretCalls.push({ service, account });
            return Promise.resolve(ws.secretValue);
          },
          userHome: ws.userHome,
          callerFolder: () => ws.callerFolder,
        });
        const result = await runInProcess(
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
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
          },
        });
      }

      const unallowedScopePolicy = writePolicyFile(
        join(root, "policy-unallowed-scope"),
        "policy.json",
        {
          scopes: {
            "keychain-scope": {
              adapter: "keychain",
              service: ws.service,
            },
          },
          rules: [
            {
              label: "keychain-secret",
              name: "Unallowed scope rule",
              scope: "other-scope",
              reference: ws.keychainRef,
              program: ws.childPath,
              args: [],
              cwd: ws.workingFolder,
            },
          ],
        },
      );
      const unallowedBuilt = testBuild({
        policyPath: unallowedScopePolicy,
        stateRoot: ws.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        securityPath: ws.securityDouble.path,
        readKeychainSecret: (service, account) => {
          secretCalls.push({ service, account });
          return Promise.resolve(ws.secretValue);
        },
        userHome: ws.userHome,
        callerFolder: () => ws.callerFolder,
      });
      const unallowedResult = await runInProcess(
        unallowedBuilt.contract,
        unallowedBuilt.setup,
      )(["check", "--json"]);
      expect(unallowedResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
        },
      });

      const validBuilt = testBuild({
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        securityPath: ws.securityDouble.path,
        readKeychainSecret: (service, account) => {
          secretCalls.push({ service, account });
          return Promise.resolve(ws.secretValue);
        },
        userHome: ws.userHome,
        callerFolder: () => ws.callerFolder,
      });
      const unknownLabel = await runInProcess(
        validBuilt.contract,
        validBuilt.setup,
      )([
        "exec",
        "--label",
        "not-approved",
        "--program",
        ws.childPath,
        "--json",
      ]);
      expect(unknownLabel).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED" },
        },
      });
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
      const readSecretSpy = (
        service: string,
        account: string,
      ): Promise<string | null> => {
        secretCalls.push({ service, account });
        return Promise.resolve(ws.secretValue);
      };
      const plantedSecretsInCheck = testBuild({
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        securityPath: ws.securityDouble.path,
        readKeychainSecret: readSecretSpy,
        userHome: ws.userHome,
        callerFolder: () => ws.callerFolder,
        overrideKeychainAdapter: (base) => ({
          ...base,
          checkReference: async () => {
            await readSecretSpy(ws.service, ws.account);
            return { kind: "ready" };
          },
        }),
      });
      await runInProcess(
        plantedSecretsInCheck.contract,
        plantedSecretsInCheck.setup,
      )(["check", "--label", "keychain-secret", "--json"]);
      expect(secretCalls.length).toBeGreaterThan(0);

      const forbiddenFlagCases = [
        {
          flag: "-w",
          args: [
            "find-generic-password",
            "-w",
            "-s",
            ws.service,
            "-a",
            ws.account,
          ],
        },
        {
          flag: "-g",
          args: [
            "find-generic-password",
            "-g",
            "-s",
            ws.service,
            "-a",
            ws.account,
          ],
        },
        {
          flag: "-ws",
          args: ["find-generic-password", "-ws", ws.service, "-a", ws.account],
        },
      ] as const;

      for (const planted of forbiddenFlagCases) {
        rmSync(ws.recordFile, { force: true });
        const plantedBuilt = testBuild({
          policyPath: ws.policyPath,
          stateRoot: ws.stateRoot,
          opPath: join("/", "bin", "false"),
          opSha256: "0".repeat(64),
          securityPath: ws.securityDouble.path,
          userHome: ws.userHome,
          callerFolder: () => ws.callerFolder,
          overrideKeychainAdapter: (base) => ({
            ...base,
            checkReference: async (_ref, _scope, programs) => {
              await programs.inspect({
                executable: boundary.path(ws.securityDouble.path),
                args: planted.args,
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
        await runInProcess(
          plantedBuilt.contract,
          plantedBuilt.setup,
        )(["check", "--label", "keychain-secret", "--json"]);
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
        }).toThrow(`Forbidden security argument: ${planted.flag}.`);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("negative controls 5-8: source scanner catches delete-generic-password and Bun.secrets.set, skipped scope check fails, and empty secret fails with _UNAVAILABLE", async () => {
    const root = testFolder("ac10-keychain-nc-source-");
    try {
      const deleteScan = scanKeychainAdapterSource(
        'const args = ["delete-generic-password", "-s", svc];',
      );
      expect(deleteScan.clean).toBe(false);
      expect(deleteScan.hits).toContain("delete-generic-password");

      const setScan = scanKeychainAdapterSource(
        "await Bun.secrets.set({ service, name: account, value });",
      );
      expect(setScan.clean).toBe(false);
      expect(setScan.hits).toContain(".set(");

      const ws = createKeychainWorkspace(root);
      const foreignService = makeRandomFixtureService();
      const foreignRef = makeFixtureKeychainReference(
        foreignService,
        makeRandomFixtureKeychainAccount(),
      );
      const crossServicePolicy = writePolicyFile(
        join(root, "policy-cross-service"),
        "policy.json",
        {
          scopes: {
            "keychain-scope": {
              adapter: "keychain",
              service: ws.service,
            },
          },
          rules: [
            {
              label: "keychain-secret",
              name: "Cross-service rule",
              scope: "keychain-scope",
              reference: foreignRef,
              program: ws.childPath,
              args: [],
              cwd: ws.workingFolder,
            },
          ],
        },
      );
      const strictBuilt = testBuild({
        policyPath: crossServicePolicy,
        stateRoot: ws.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        securityPath: ws.securityDouble.path,
        readKeychainSecret: () => Promise.resolve(ws.secretValue),
        userHome: ws.userHome,
        callerFolder: () => ws.callerFolder,
      });
      const strictResult = await runInProcess(
        strictBuilt.contract,
        strictBuilt.setup,
      )(["check", "--json"]);
      expect(strictResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
        },
      });

      const skippedScopeBuilt = testBuild({
        policyPath: crossServicePolicy,
        stateRoot: ws.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        securityPath: ws.securityDouble.path,
        readKeychainSecret: () => Promise.resolve(ws.secretValue),
        userHome: ws.userHome,
        callerFolder: () => ws.callerFolder,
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
      const skippedScopeResult = await runInProcess(
        skippedScopeBuilt.contract,
        skippedScopeBuilt.setup,
      )(["check", "--json"]);
      expect(skippedScopeResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
      });

      const markerPath = join(root, "empty-child-ran.txt");
      const markerChild = join(root, "empty-marker-child.ts");
      writeFileSync(
        markerChild,
        `#!${process.execPath}\nimport { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(markerPath)}, "ran");\nprocess.exit(0);\n`,
        { mode: 0o700 },
      );
      chmodSync(markerChild, 0o700);
      const emptyPolicy = writePolicyFile(
        join(root, "empty-policy"),
        "policy.json",
        {
          scopes: {
            "keychain-scope": {
              adapter: "keychain",
              service: ws.service,
            },
          },
          rules: [
            {
              label: "keychain-empty",
              name: "Empty secret rule",
              scope: "keychain-scope",
              reference: ws.keychainRef,
              program: markerChild,
              args: [],
              cwd: ws.workingFolder,
            },
          ],
        },
      );
      const emptyBuilt = testBuild({
        policyPath: emptyPolicy,
        stateRoot: ws.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        securityPath: ws.securityDouble.path,
        readKeychainSecret: () => Promise.resolve(""),
        userHome: ws.userHome,
        callerFolder: () => ws.callerFolder,
      });
      const emptyResult = await runInProcess(
        emptyBuilt.contract,
        emptyBuilt.setup,
      )([
        "exec",
        "--label",
        "keychain-empty",
        "--program",
        markerChild,
        "--json",
      ]);
      expect(emptyResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });
      expect(existsSync(markerPath)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
