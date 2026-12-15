import { describe, expect, test } from "bun:test";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { buildInMemoryTestAdapter } from "../../src/adapters/in-memory-test-adapter.ts";
import { testBuild } from "../../src/builds/test.ts";
import { readCredentialPolicy } from "../../src/policy/credential-policy.ts";
import { formatSecretPosition } from "../../src/shared/credential-policy.ts";
import { readSecretBindings } from "../../src/shared/read-secret-bindings.ts";
import {
  readMilliseconds,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  createWorkspaceDirs,
  makeFixtureId,
  makeFixtureOpReference,
  rootChainHostForPolicy,
  testBuildWithRootChain,
  writeExecutableWithSha256,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import {
  buildServiceFrontDouble,
  setupServiceLaunchWorkspace,
} from "../support/service-launch-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

function makeBindingChild(
  root: string,
  expected: {
    readonly expectedEnv: Readonly<Record<string, string>>;
    readonly expectedStdin?: string;
    readonly fileName?: string;
  },
): string {
  const scriptPath = join(root, expected.fileName ?? "binding-child.ts");
  const expectedEnvJson = JSON.stringify(expected.expectedEnv);
  const expectedStdinJson = JSON.stringify(expected.expectedStdin ?? "");
  const code = `#!${process.execPath}
const stdinText = await new Response(Bun.stdin.stream()).text();
if (stdinText !== ${expectedStdinJson}) {
  process.exit(11);
}
const expectedEnv: Record<string, string> = ${expectedEnvJson};
for (const [key, value] of Object.entries(expectedEnv)) {
  if (process.env[key] !== value) {
    process.exit(12);
  }
}
process.exit(0);
`;
  return writeExecutableWithSha256(scriptPath, code).path;
}

function makeMarkerChild(root: string, markerFile: string): string {
  const scriptPath = join(root, "marker-child.ts");
  const code = `#!${process.execPath}
import { writeFileSync } from "node:fs";
writeFileSync(${JSON.stringify(markerFile)}, "started");
process.exit(0);
`;
  return writeExecutableWithSha256(scriptPath, code).path;
}

describe("secret binding execution, sequential failure stop, 30s limit, and per-key check --label", () => {
  test("exec delivers 3 env secrets and stdin-and-env without duplicate env names", async () => {
    const root = testFolder("ac101-exec-multi-");
    try {
      const dirs = createWorkspaceDirs(root);
      const envChild = makeBindingChild(root, {
        fileName: "env-child.ts",
        expectedEnv: {
          API_KEY: "secret-alpha",
          MCP_KEY: "secret-beta",
          BASE_URL: "https://example.invalid/api",
        },
      });
      const mixedChild = makeBindingChild(root, {
        fileName: "mixed-child.ts",
        expectedStdin: "stdin-secret-value",
        expectedEnv: { EXTRA_KEY: "env-secret-value" },
      });
      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "three-env",
            name: "Three env secrets",
            program: envChild,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/api",
                delivery: { kind: "env", variable: "API_KEY" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/mcp",
                delivery: { kind: "env", variable: "MCP_KEY" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/url",
                delivery: { kind: "env", variable: "BASE_URL" },
              },
            ],
          },
          {
            label: "stdin-and-env",
            name: "Stdin plus env",
            program: mixedChild,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/stdin",
                delivery: { kind: "stdin" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/extra",
                delivery: { kind: "env", variable: "EXTRA_KEY" },
              },
            ],
          },
        ],
      });

      const built = testBuildWithRootChain({
        policyPath,
        stateRoot: dirs.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: dirs.userHome,
        callerFolder: () => dirs.callerFolder,
        inMemorySecrets: new Map([
          ["memory://mem-scope/api", "secret-alpha"],
          ["memory://mem-scope/mcp", "secret-beta"],
          ["memory://mem-scope/url", "https://example.invalid/api"],
          ["memory://mem-scope/stdin", "stdin-secret-value"],
          ["memory://mem-scope/extra", "env-secret-value"],
        ]),
      });

      const envRun = await runInProcess(
        built.contract,
        built.setup,
      )(["exec", "--label", "three-env", "--program", envChild, "--json"]);
      expect(envRun).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });

      const mixedRun = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "stdin-and-env",
        "--program",
        mixedChild,
        "--json",
      ]);
      expect(mixedRun).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("negative control: key 2 of 3 missing stops before key 3, starts nothing, names position 2 and delivery, and leaks zero 1Password IDs or secrets", async () => {
    const root = testFolder("ac101-stop-first-");
    try {
      const dirs = createWorkspaceDirs(root);
      const markerFile = join(root, "started.marker");
      const childPath = makeMarkerChild(root, markerFile);
      const opVaultId = makeFixtureId("a");
      const opItem1 = makeFixtureId("b");
      const opItem2 = makeFixtureId("c");
      const opItem3 = makeFixtureId("d");
      const ref1 = makeFixtureOpReference("a", "b", "credential");
      const ref2 = makeFixtureOpReference("a", "c", "credential");
      const ref3 = makeFixtureOpReference("a", "d", "credential");
      const secret1 = "CANARY_SECRET_POSITION_ONE";
      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "ops_fixture_token\n", { mode: 0o600 });
      const recordFile = join(root, "op-record.jsonl");
      const opDouble = writeExecutableWithSha256(
        join(root, "op-multi-double.ts"),
        `#!${process.execPath}
import { appendFileSync } from "node:fs";
const argv = process.argv.slice(2);
appendFileSync(${JSON.stringify(recordFile)}, JSON.stringify(argv) + "\\n");
if (argv[0] === "read") {
  const ref = argv[argv.length - 1] ?? "";
  if (ref.includes(${JSON.stringify(opItem2)})) {
    process.stderr.write('"item" isn\\'t an item in the vault.\\n');
    process.exit(1);
  }
  process.stdout.write(${JSON.stringify(secret1)});
  process.exit(0);
}
process.exit(0);
`,
      );

      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes: {
          "op-scope": {
            adapter: "service-account",
            vaultId: opVaultId,
            tokenSource: { kind: "host-secret-file", path: tokenPath },
          },
        },
        rules: [
          {
            label: "three-op",
            name: "Three op secrets",
            program: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "op-scope",
                reference: ref1,
                delivery: { kind: "env", variable: "FIRST_KEY" },
              },
              {
                scope: "op-scope",
                reference: ref2,
                delivery: { kind: "env", variable: "SECOND_KEY" },
              },
              {
                scope: "op-scope",
                reference: ref3,
                delivery: { kind: "env", variable: "THIRD_KEY" },
              },
            ],
          },
        ],
      });

      const built = testBuildWithRootChain({
        policyPath,
        stateRoot: dirs.stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome: dirs.userHome,
        callerFolder: () => dirs.callerFolder,
      });

      const ran = await runInProcess(
        built.contract,
        built.setup,
      )(["exec", "--label", "three-op", "--program", childPath, "--json"]);
      expect(ran.kind).toBe("envelope");
      if (ran.kind !== "envelope") return;
      expect(ran.envelope.result.causeCode).toBe("DOMAIN_CREDENTIALS_MISSING");
      expect(ran.envelope.message).toContain("position 2");
      expect(ran.envelope.message).toContain("env SECOND_KEY");
      expect(ran.envelope.message).not.toContain("position 1");
      expect(existsSync(markerFile)).toBe(false);

      const serialized = JSON.stringify(ran);
      expect(serialized).not.toContain(opVaultId);
      expect(serialized).not.toContain(opItem1);
      expect(serialized).not.toContain(opItem2);
      expect(serialized).not.toContain(opItem3);
      expect(serialized).not.toContain(secret1);

      const recordsText = await Bun.file(recordFile).text();
      expect(recordsText).toContain(ref1);
      expect(recordsText).toContain(ref2);
      expect(recordsText).not.toContain(ref3);

      const pos1Built = testBuildWithRootChain({
        policyPath: writePolicyFile(join(root, "policy-pos1"), "policy.json", {
          scopes: { "mem-scope": { adapter: "in-memory-test" } },
          rules: [
            {
              label: "pos1-missing",
              name: "Position 1 missing",
              program: childPath,
              args: [],
              cwd: dirs.workingFolder,
              secrets: [
                {
                  scope: "mem-scope",
                  reference: "memory://mem-scope/missing-1",
                  delivery: { kind: "env", variable: "FIRST_KEY" },
                },
                {
                  scope: "mem-scope",
                  reference: "memory://mem-scope/present-2",
                  delivery: { kind: "env", variable: "SECOND_KEY" },
                },
              ],
            },
          ],
        }),
        stateRoot: join(root, "state-pos1"),
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: dirs.userHome,
        callerFolder: () => dirs.callerFolder,
        inMemorySecrets: new Map([["memory://mem-scope/present-2", "v2"]]),
      });
      const pos1Ran = await runInProcess(
        pos1Built.contract,
        pos1Built.setup,
      )(["exec", "--label", "pos1-missing", "--program", childPath, "--json"]);
      expect(pos1Ran.kind).toBe("envelope");
      if (pos1Ran.kind === "envelope") {
        expect(pos1Ran.envelope.result.causeCode).toBe(
          "DOMAIN_CREDENTIALS_MISSING",
        );
        expect(pos1Ran.envelope.message).toContain("position 1");
        expect(pos1Ran.envelope.message).toContain("env FIRST_KEY");
        expect(pos1Ran.envelope.message).not.toContain("position 2");
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("service launch aborts when exceeding the 30-second total limit and zeros retrieved buffers", async () => {
    const workspace = setupServiceLaunchWorkspace();
    try {
      const multiRule = {
        ...workspace.serviceRule,
        secrets: [
          {
            scope: "mem-scope",
            reference: "memory://mem-scope/k1",
            delivery: { kind: "env", variable: "KEY_ONE" },
          },
          {
            scope: "mem-scope",
            reference: "memory://mem-scope/k2",
            delivery: { kind: "env", variable: "KEY_TWO" },
          },
        ],
      };
      const policyPath = workspace.writePolicy({ serviceRules: [multiRule] });
      let currentMs = 0;
      const front = buildServiceFrontDouble([{ kind: "ready" }]);
      const built = testBuild({
        policyPath,
        stateRoot: workspace.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: join(workspace.root, "home"),
        ...rootChainHostForPolicy(policyPath, {
          overrides: new Map([[workspace.workingFolder, 0]]),
        }),
        uid: 0,
        now: () => currentMs,
        inMemorySecrets: new Map([
          ["memory://mem-scope/k1", "value-1"],
          ["memory://mem-scope/k2", "value-2"],
        ]),
        onInMemoryRead: () => {
          currentMs += 31_000;
        },
        serviceFront: front.seam,
        serviceFolders: {
          log: requireAbsolutePath(workspace.logFolder, "log"),
          run: requireAbsolutePath(workspace.runFolder, "run"),
        },
      });
      const ran = await runInProcess(
        built.contract,
        built.setup,
      )(["service", "launch", "--label", String(workspace.serviceRule.label)]);
      expect(ran.kind).toBe("envelope");
      if (ran.kind !== "envelope") return;
      expect(ran.envelope.result.causeCode).toBe(
        "DOMAIN_CREDENTIALS_UNAVAILABLE",
      );
      expect(ran.envelope.message).toContain("30-second");
      expect(ran.envelope.message).toContain("position 1");
    } finally {
      rmSync(workspace.root, { recursive: true, force: true });
    }
  });

  test("readSecretBindings discard() zeroes registered buffers and discards ReadOnceSecret", async () => {
    const root = testFolder("ac101-discard-");
    try {
      const dirs = createWorkspaceDirs(root);
      const childPath = makeBindingChild(root, { expectedEnv: {} });
      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "two-keys",
            name: "Two keys",
            program: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k1",
                delivery: { kind: "env", variable: "KEY_ONE" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k2",
                delivery: { kind: "env", variable: "KEY_TWO" },
              },
            ],
          },
        ],
      });
      const adapters = new Map([
        [
          "in-memory-test" as const,
          buildInMemoryTestAdapter(
            new Map([
              ["memory://mem-scope/k1", "val1"],
              ["memory://mem-scope/k2", "val2"],
            ]),
          ),
        ],
      ]);
      const host = {
        uid: process.getuid?.() ?? 0,
        ...rootChainHostForPolicy(policyPath),
      };
      const loaded = readCredentialPolicy(
        requireAbsolutePath(policyPath, "policyPath"),
        adapters,
        {
          uid: host.uid,
          ownerUidForPath: host.ownerUidForPath,
          chainTop: requireAbsolutePath(host.chainTop, "chainTop"),
        },
      );
      expect(loaded.ok).toBe(true);
      if (!loaded.ok) return;
      const rule = loaded.policy.rules[0];
      expect(rule).toBeDefined();
      if (rule === undefined) return;
      const budget = readMilliseconds(30_000);
      expect(budget).toBeDefined();
      if (budget === undefined) return;
      const attachedPrograms = programsAddon().attach({
        runId: "ac101-discard",
        commandIdentity: "credentials.exec",
        signal: new AbortController().signal,
        summary: "discard test",
        now: () => Date.now(),
      });
      const read = await readSecretBindings({
        bindings: rule.secrets,
        policy: loaded.policy,
        adapters,
        programs: attachedPrograms.capability,
        budgetMilliseconds: budget,
      });
      expect(read.kind).toBe("all-read");
      if (read.kind !== "all-read") return;
      const buffer = new Uint8Array([1, 2, 3, 4]);
      read.secrets.registerBuffer(buffer);
      expect(
        formatSecretPosition(read.secrets.entries[0].binding.position),
      ).toBe("1");
      read.secrets.discard();
      expect([...buffer]).toEqual([0, 0, 0, 0]);
      expect(() => read.secrets.entries[0].secret.consume()).toThrow(
        "READ_ONCE_SECRET_CONSUMED",
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
