import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { boundary, runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import { buildChildEnvironment } from "../../src/shared/host-seam.ts";
import { readAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  readOpRecords,
  rootChainHostForPolicy,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import {
  assertDesktopCheckRecord,
  assertDesktopReadRecord,
  createDesktopAppWorkspace,
  makeRandomFixtureAccount,
} from "../support/desktop-app-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("spec 2 check 1: desktop-app refusals and planted faults", () => {
  test("unallowed scope, cross-vault op:// reference, and unknown label refuse with zero op calls", async () => {
    const root = testFolder("ac9-desktop-refuse-");
    try {
      const ws = createDesktopAppWorkspace(root);
      const invalidPolicies = [
        {
          dir: "policy-unknown-scope",
          scope: "Personal",
          reference: ws.opRef,
        },
        {
          dir: "policy-cross-vault",
          scope: "desktop-scope",
          reference: makeFixtureOpReference("z", "b", "credential"),
        },
      ];
      for (const entry of invalidPolicies) {
        const policyPath = writePolicyFile(
          join(root, entry.dir),
          "policy.json",
          {
            scopes: {
              "desktop-scope": {
                adapter: "desktop-app",
                vaultId: ws.vaultId,
                account: ws.account,
              },
            },
            rules: [
              {
                label: "desktop-secret",
                name: "Invalid scope or vault rule",
                scope: entry.scope,
                reference: entry.reference,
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
          opPath: ws.opDouble.path,
          opSha256: ws.opDouble.sha256,
          userHome: ws.userHome,
          ...rootChainHostForPolicy(policyPath),
          callerFolder: () => ws.callerFolder,
        });
        const result = await runInProcess(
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
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
          },
        });
      }

      const validBuilt = testBuild({
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opDouble.path,
        opSha256: ws.opDouble.sha256,
        userHome: ws.userHome,
        ...rootChainHostForPolicy(ws.policyPath),
        callerFolder: () => ws.callerFolder,
      });
      const unknownLabelResult = await runInProcess(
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
      expect(unknownLabelResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED" },
        },
      });
      expect(readOpRecords(ws.recordFile)).toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("property check: missing, empty, whitespace, dash-leading, and control-byte accounts all return _POLICY_INVALID with zero op calls", async () => {
    const root = testFolder("ac9-desktop-account-prop-");
    try {
      const ws = createDesktopAppWorkspace(root);
      const invalidAccounts: unknown[] = [
        undefined,
        "",
        " ",
        "\t",
        ` ${makeRandomFixtureAccount()}`,
        `${makeRandomFixtureAccount()} `,
        "-",
        "-a",
        "--account",
        "--vault=Personal",
        "acct\x00bad",
        "acct\nbad",
        "acct\rbad",
        "acct\x1fbad",
        "acct\x7fbad",
        12345,
        null,
      ];

      for (const [index, badAccount] of invalidAccounts.entries()) {
        const scopeEntry: Record<string, unknown> = {
          adapter: "desktop-app",
          vaultId: makeFixtureId("a"),
        };
        if (badAccount !== undefined) scopeEntry.account = badAccount;
        const policyPath = writePolicyFile(
          join(root, `policy-bad-${String(index)}`),
          "policy.json",
          {
            scopes: { "desktop-scope": scopeEntry },
            rules: [
              {
                label: "desktop-secret",
                name: "Bad account rule",
                scope: "desktop-scope",
                reference: ws.opRef,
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
          opPath: ws.opDouble.path,
          opSha256: ws.opDouble.sha256,
          userHome: ws.userHome,
          ...rootChainHostForPolicy(policyPath),
          callerFolder: () => ws.callerFolder,
        });
        const result = await runInProcess(
          built.contract,
          built.setup,
        )(["check", "--json"]);
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: { causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID" },
          },
        });
      }
      expect(readOpRecords(ws.recordFile)).toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("negative controls: planted item get, dropped --account, inherited OP_CONNECT_HOST/OP_SERVICE_ACCOUNT_TOKEN, and empty secret each fail", async () => {
    const root = testFolder("ac9-desktop-nc-");
    try {
      const ws = createDesktopAppWorkspace(root);
      const homePath = readAbsolutePath(ws.userHome);
      expect(homePath).toBeDefined();
      if (homePath === undefined) return;
      const baseEnv = buildChildEnvironment(homePath);

      const plantedCases = [
        {
          args: ["item", "get", makeFixtureId("b"), "--account", ws.account],
          env: baseEnv,
          errorPattern: "Disallowed op subcommand",
        },
        {
          args: ["whoami", "--account", ws.account],
          env: baseEnv,
          errorPattern: "Disallowed op subcommand",
        },
        {
          args: ["account", "list"],
          env: baseEnv,
          errorPattern: "Unexpected desktop-app check argv",
        },
        {
          args: ["account", "list", "--format", "json"],
          env: { ...baseEnv, OP_CONNECT_HOST: "https://connect.example" },
          errorPattern: "OP_CONNECT_HOST",
        },
        {
          args: ["account", "list", "--format", "json"],
          env: { ...baseEnv, OP_SERVICE_ACCOUNT_TOKEN: "ops_leaked" },
          errorPattern: "OP_SERVICE_ACCOUNT_TOKEN",
        },
      ];

      for (const planted of plantedCases) {
        rmSync(ws.recordFile, { force: true });
        const plantedBuilt = testBuild({
          policyPath: ws.policyPath,
          stateRoot: ws.stateRoot,
          opPath: ws.opDouble.path,
          opSha256: ws.opDouble.sha256,
          userHome: ws.userHome,
          ...rootChainHostForPolicy(ws.policyPath),
          callerFolder: () => ws.callerFolder,
          overrideDesktopAppAdapter: (base) => ({
            ...base,
            checkReference: async (_ref, _scope, programs) => {
              await programs.inspect({
                executable: boundary.path(ws.opDouble.path),
                args: planted.args,
                workingFolder: boundary.path("/"),
                environment: planted.env,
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
        )(["check", "--label", "desktop-secret", "--json"]);
        const records = readOpRecords(ws.recordFile);
        expect(records).toHaveLength(1);
        expect(() => {
          if (records[0] !== undefined) {
            assertDesktopCheckRecord(records[0], ws.userHome);
          }
        }).toThrow(planted.errorPattern);
      }

      rmSync(ws.recordFile, { force: true });
      const droppedAccountBuilt = testBuild({
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opDouble.path,
        opSha256: ws.opDouble.sha256,
        userHome: ws.userHome,
        ...rootChainHostForPolicy(ws.policyPath),
        callerFolder: () => ws.callerFolder,
        overrideDesktopAppAdapter: (base) => ({
          ...base,
          readSecret: async (ref, _scope, programs) => {
            await programs.inspect({
              executable: boundary.path(ws.opDouble.path),
              args: ["read", ref.value],
              workingFolder: boundary.path("/"),
              environment: baseEnv,
              timeoutMilliseconds: 5_000,
              outputLimitBytes: 16_384,
              shutdownMilliseconds: 1_000,
            });
            return { kind: "unavailable", reason: "planted-dropped-account" };
          },
        }),
      });
      await runInProcess(
        droppedAccountBuilt.contract,
        droppedAccountBuilt.setup,
      )([
        "exec",
        "--label",
        "desktop-secret",
        "--program",
        ws.childPath,
        "--json",
      ]);
      const droppedAccountRecords = readOpRecords(ws.recordFile);
      expect(droppedAccountRecords).toHaveLength(1);
      expect(() => {
        if (droppedAccountRecords[0] !== undefined) {
          assertDesktopReadRecord(
            droppedAccountRecords[0],
            ws.account,
            ws.opRef,
            ws.userHome,
          );
        }
      }).toThrow("Unexpected desktop-app read argv");

      const emptyWs = createDesktopAppWorkspace(join(root, "empty"), {
        opMode: "empty",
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
            "desktop-scope": {
              adapter: "desktop-app",
              vaultId: emptyWs.vaultId,
              account: emptyWs.account,
            },
          },
          rules: [
            {
              label: "desktop-empty",
              name: "Empty secret rule",
              scope: "desktop-scope",
              reference: emptyWs.opRef,
              program: markerChild,
              args: [],
              cwd: emptyWs.workingFolder,
            },
          ],
        },
      );
      const emptyBuilt = testBuild({
        policyPath: emptyPolicy,
        stateRoot: emptyWs.stateRoot,
        opPath: emptyWs.opDouble.path,
        opSha256: emptyWs.opDouble.sha256,
        userHome: emptyWs.userHome,
        ...rootChainHostForPolicy(emptyPolicy),
        callerFolder: () => emptyWs.callerFolder,
      });
      const emptyResult = await runInProcess(
        emptyBuilt.contract,
        emptyBuilt.setup,
      )([
        "exec",
        "--label",
        "desktop-empty",
        "--program",
        markerChild,
        "--json",
      ]);
      expect(emptyResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" } },
      });
      expect(existsSync(markerPath)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
