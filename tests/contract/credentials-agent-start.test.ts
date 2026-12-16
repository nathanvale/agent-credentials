import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { version } from "../../package.json" with { type: "json" };
import { buildCliContract } from "../../src/builds/launch-shim.ts";
import { testBuild } from "../../src/builds/test.ts";
import { buildHostSeam } from "../../src/shared/host-seam.ts";
import {
  expectAdapterVerificationRefusal,
  makeFixtureId,
  makeFixtureOpReference,
  rootChainHostForPolicy,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { generateEd25519Pair } from "../support/ssh-loopback-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";
import { declaredWorkflowCommands } from "../support/trust-anchor-fixtures.ts";

const cli = join(import.meta.dir, "../../src/cli.ts");
const forbiddenCharacters = /[–—\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const negationWords = /\b(?:never|not|no|don't|avoid|without)\b/i;
const readOnlyHeading = "Inspect (read-only)";
const deliveryHeading = "Deliver secrets (external)";
const serviceHeading = "Run services (root only)";
const groupOfEveryRoute = {
  "service,install": serviceHeading,
  "service,launch": serviceHeading,
  "service,plan": readOnlyHeading,
  "service,restart": serviceHeading,
  "service,status": readOnlyHeading,
  "service,uninstall": serviceHeading,
  check: readOnlyHeading,
  pending: readOnlyHeading,
  exec: deliveryHeading,
  ssh: deliveryHeading,
};
const workflowCommands = [...declaredWorkflowCommands];
const elsewhere = testFolder("cli-agent-start-");

afterAll(() => {
  rmSync(elsewhere, { recursive: true, force: true });
});

type HelpFacts = {
  readonly summary: string;
  readonly note: string;
  readonly commands: readonly {
    readonly command: string;
    readonly summary: string;
  }[];
  readonly groups: Record<string, unknown>;
};

function realCli(argv: readonly string[]): {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
} {
  const child = Bun.spawnSync([process.execPath, "run", cli, ...argv], {
    cwd: elsewhere,
    stdout: "pipe",
    stderr: "pipe",
  });
  return {
    exitCode: child.exitCode,
    stdout: child.stdout.toString(),
    stderr: child.stderr.toString(),
  };
}

function unwrapped(text: string): string {
  return text.replace(/\s+/g, " ");
}

function recordOf(value: unknown): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("Expected a JSON object.");
  }
  return Object.fromEntries(Object.entries(value));
}

function listOf(value: unknown): readonly unknown[] {
  if (!Array.isArray(value)) throw new Error("Expected a JSON array.");
  return value;
}

function resultData(stdout: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(stdout);
  return recordOf(recordOf(recordOf(parsed)["result"])["data"]);
}

function helpFacts(data: Record<string, unknown>): HelpFacts {
  const agentStart = recordOf(data["agentStart"]);
  return {
    summary: String(data["summary"]),
    note: String(agentStart["note"]),
    commands: listOf(agentStart["commands"]).map((entry) => {
      const row = recordOf(entry);
      return {
        command: String(row["command"]),
        summary: String(row["summary"]),
      };
    }),
    groups: Object.fromEntries(
      listOf(data["commands"]).map((entry) => {
        const row = recordOf(entry);
        return [String(row["route"]), row["group"]];
      }),
    ),
  };
}

async function discoveryRun(argv: readonly string[]): Promise<unknown> {
  const discovery = buildCliContract(buildHostSeam());
  const ran = await runInProcess(discovery.contract, discovery.setup)(argv);
  if (ran.kind !== "envelope") throw new Error(`Got ${ran.kind}.`);
  expect(ran.envelope.result.exitCode).toBe(0);
  return ran.envelope.result.data;
}

function expectHelpLine(text: string, limit: number): void {
  expect(text.length).toBeGreaterThan(0);
  expect(text.length).toBeLessThanOrEqual(limit);
  expect(text).toBe(text.trim());
  expect(text).not.toMatch(forbiddenCharacters);
}

function linesUnder(stdout: string, heading: string): string {
  const start = stdout.indexOf(`${heading}:\n`);
  expect(start).toBeGreaterThanOrEqual(0);
  const end = stdout.indexOf("\n\n", start);
  return stdout.slice(start, end === -1 ? undefined : end);
}

describe("credentials help: summary, Agent start block, Help groups, and version", () => {
  test("the buildCliContract discovery contract declares help text inside the installed kernel's limits, in positive words", async () => {
    const declared = helpFacts(
      recordOf(await discoveryRun(["--help", "--json"])),
    );
    expectHelpLine(declared.summary, 240);
    expect(declared.summary).not.toBe("Commands for credentials.");
    expect(declared.summary).not.toMatch(negationWords);
    expectHelpLine(declared.note, 240);
    expect(declared.note).not.toMatch(negationWords);
    expect(declared.commands.map((entry) => entry.command)).toEqual(
      workflowCommands,
    );
    for (const entry of declared.commands) {
      expectHelpLine(entry.command, 120);
      expectHelpLine(entry.summary, 160);
      expect(entry.summary).not.toMatch(negationWords);
    }
    expect(declared.groups).toEqual(groupOfEveryRoute);
    expectHelpLine(readOnlyHeading, 64);
    expectHelpLine(deliveryHeading, 64);
    expectHelpLine(serviceHeading, 64);
  });

  test("the buildCliContract discovery contract reports the package.json version", async () => {
    expect(await discoveryRun(["--version", "--json"])).toEqual({
      cli: "credentials",
      version,
    });
  });

  test("credentials --help and --help --json carry the same summary, Agent start block, and Help groups", () => {
    const json = realCli(["--help", "--json"]);
    expect(json.exitCode).toBe(0);
    const facts = helpFacts(resultData(json.stdout));
    expect(facts.groups).toEqual(groupOfEveryRoute);
    expect(facts.commands.map((entry) => entry.command)).toEqual(
      workflowCommands,
    );

    const plain = realCli(["--help"]);
    expect({ exitCode: plain.exitCode, stderr: plain.stderr }).toEqual({
      exitCode: 0,
      stderr: "",
    });
    const flat = unwrapped(plain.stdout);
    expect(plain.stdout).toContain("Usage: credentials <command> [options]");
    expect(plain.stdout).not.toContain("Commands for credentials.");
    expect(flat).toContain(facts.summary);
    expect(plain.stdout).toContain("Start here (for AI agents):");
    expect(flat).toContain(facts.note);
    for (const entry of facts.commands) {
      expect(flat).toContain(entry.command);
      expect(flat).toContain(entry.summary);
    }
    const readOnlyLines = linesUnder(plain.stdout, readOnlyHeading);
    const deliveryLines = linesUnder(plain.stdout, deliveryHeading);
    expect(readOnlyLines).toMatch(/^ {2}check /m);
    expect(readOnlyLines).toMatch(/^ {2}pending /m);
    expect(readOnlyLines).not.toMatch(/^ {2}(?:exec|ssh) /m);
    expect(deliveryLines).toMatch(/^ {2}exec /m);
    expect(deliveryLines).toMatch(/^ {2}ssh /m);
    expect(deliveryLines).not.toMatch(/^ {2}(?:check|pending) /m);
  });

  test("credentials --version and --version --json report the package.json version", () => {
    const plain = realCli(["--version"]);
    expect(plain.exitCode).toBe(0);
    expect(plain.stdout).toStartWith(`credentials ${version} (`);
    expect(plain.stdout).not.toContain("version not declared");

    const json = realCli(["--version", "--json"]);
    expect(json.exitCode).toBe(0);
    expect(json.stdout).not.toContain("version not declared");
    expect(resultData(json.stdout)).toEqual({
      cli: "credentials",
      version,
    });
  });

  test("credentials exec --help and ssh --help name the credential adapter, with no op wording on adapter verification", () => {
    for (const route of ["exec", "ssh"]) {
      for (const argv of [
        [route, "--help"],
        [route, "--help", "--json"],
      ]) {
        const help = realCli(argv);
        expect(help.exitCode).toBe(0);
        expect(help.stdout).not.toContain("op verifier");
        expect(help.stdout).not.toContain("op binary");
        expect(help.stdout).not.toContain("verify op");
      }
    }
    expect(realCli(["exec", "--help"]).stdout).toContain(
      "The credential adapter, its program check, token source, or state journal is unavailable.",
    );
  });

  test("ssh bad adapter verification refuses with provider-neutral message naming the adapter", async () => {
    const root = testFolder("ac54-ssh-bad-verifier-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const callerFolder = join(root, "caller");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true });
      mkdirSync(workingFolder, { recursive: true });
      mkdirSync(callerFolder, { recursive: true });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, "tok-ssh\n", { mode: 0o600 });
      const recordFile = join(root, "op-should-not-run.json");
      const opDouble = writeOpDouble(root, {
        recordFile,
        secretValue: "unused-key",
      });
      const hostKeyPair = generateEd25519Pair();
      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "ssh-scope": {
              adapter: "service-account",
              vaultId: makeFixtureId("a"),
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [],
          sshRules: [
            {
              label: "verified-ssh",
              scope: "ssh-scope",
              reference: makeFixtureOpReference("a", "b", "ssh-key"),
              host: "127.0.0.1",
              port: 2222,
              user: "agent",
              hostKey: hostKeyPair.publicKeyOpenSsh,
              cwd: workingFolder,
              timeoutMs: 15_000,
            },
          ],
        },
      );

      const built = testBuild({
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: "f".repeat(64),
        userHome,
        callerFolder: () => callerFolder,
        ...rootChainHostForPolicy(policyPath),
      });
      const refused = await runInProcess(
        built.contract,
        built.setup,
      )(["ssh", "--label", "verified-ssh", "--", "echo", "hi"]);
      expectAdapterVerificationRefusal(refused, "service-account");
      expect(existsSync(recordFile)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
