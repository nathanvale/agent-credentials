import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { extractProvisionerSetupGenerator } from "../support/keychain-provisioner-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const proofScriptPath = join(
  repoRoot,
  "scripts",
  "release-keychain-provisioner.sh",
);
const leakedValue = "READER_VALUE_NEVER_PRINTED";

type ReaderReply = { readonly exitCode: number; readonly stdout: string };

function writeStubReader(path: string, reply: ReaderReply): void {
  writeFileSync(
    path,
    `#!/bin/sh\nprintf '%s\\n' '${reply.stdout}'\nexit ${String(reply.exitCode)}\n`,
  );
  chmodSync(path, 0o755);
}

function runProof(
  args: readonly string[],
  env: Readonly<Record<string, string>>,
): { readonly exitCode: number; readonly stderr: string } {
  const ran = Bun.spawnSync(["bash", proofScriptPath, ...args], {
    cwd: repoRoot,
    env: { ...process.env, ...env },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 15_000,
  });
  if (ran.exitedDueToTimeout === true) {
    return {
      exitCode: 124,
      stderr: `release-keychain-provisioner.sh ${args.join(" ")} timed out after 15 s.`,
    };
  }
  return { exitCode: ran.exitCode ?? 128, stderr: ran.stderr.toString() };
}

const installedLauncherPath = join("/", "usr", "local", "bin", "credentials");

type PolicyRule = {
  readonly label: string;
  readonly program: string;
  readonly args: readonly string[];
};

function ownField(value: unknown, key: string): unknown {
  return typeof value === "object" &&
    value !== null &&
    Object.hasOwn(value, key)
    ? Reflect.get(value, key)
    : undefined;
}

function firstPolicyRule(policy: unknown): PolicyRule | undefined {
  const rules = ownField(policy, "rules");
  const rule: unknown = Array.isArray(rules) ? rules[0] : undefined;
  const label = ownField(rule, "label");
  const program = ownField(rule, "program");
  const args = ownField(rule, "args");
  if (typeof label !== "string" || typeof program !== "string") {
    return undefined;
  }
  const argList: readonly unknown[] = Array.isArray(args) ? args : [];
  if (!Array.isArray(args)) return undefined;
  const stringArgs: string[] = [];
  for (const arg of argList) {
    if (typeof arg !== "string") return undefined;
    stringArgs.push(arg);
  }
  return { label, program, args: stringArgs };
}

describe("release keychain provisioner proof names each failed check", () => {
  test("each item-a denial check names the reader, the check and a Repair without printing reader output", () => {
    const root = testFolder("ac-74-proof-");
    try {
      const denied: ReaderReply = { exitCode: 1, stdout: "-25293" };
      const faults: readonly {
        readonly check: string;
        readonly bin: ReaderReply;
        readonly prov: ReaderReply;
      }[] = [
        {
          check: "bin-reader read of item-a exited 0, expected 1.",
          bin: { exitCode: 0, stdout: leakedValue },
          prov: denied,
        },
        {
          check: "bin-reader read of item-a did not return -25293.",
          bin: { exitCode: 1, stdout: leakedValue },
          prov: denied,
        },
        {
          check: "prov-reader read of item-a exited 0, expected 1.",
          bin: denied,
          prov: { exitCode: 0, stdout: leakedValue },
        },
        {
          check: "prov-reader read of item-a did not return -25293.",
          bin: denied,
          prov: { exitCode: 1, stdout: leakedValue },
        },
      ];
      for (const [index, fault] of faults.entries()) {
        const siblingTmp = join(root, `sibling-${String(index)}`);
        mkdirSync(siblingTmp);
        writeStubReader(join(siblingTmp, "bin-reader"), fault.bin);
        writeStubReader(join(siblingTmp, "prov-reader"), fault.prov);
        const res = runProof(["verify", "-25293"], {
          SIBLING_TMP: siblingTmp,
          SIBLING_KC: join(siblingTmp, "unused.keychain-db"),
        });
        expect(res.exitCode, fault.check).toBe(1);
        expect(res.stderr, fault.check).toContain(fault.check);
        expect(res.stderr, fault.check).toContain("Repair:");
        expect(res.stderr, fault.check).not.toContain(leakedValue);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("a missing archive checksum and an unknown mode name their cause and a Repair", () => {
    const root = testFolder("ac-74-proof-setup-");
    try {
      const distDir = join(root, "dist");
      mkdirSync(distDir);
      writeFileSync(
        join(distDir, "agent-credentials-v1.2.3-darwin-arm64.tar.gz"),
        "archive",
      );
      writeFileSync(join(distDir, "SHA256SUMS.txt"), "");
      const setup = runProof(["setup"], {
        SIBLING_TMP: join(root, "sibling"),
        RELEASE_VERSION: "1.2.3",
        DIST_DIR: distDir,
      });
      expect(setup.exitCode).toBe(1);
      expect(setup.stderr).toContain(
        "SHA256SUMS.txt has no digest for agent-credentials-v1.2.3-darwin-arm64.tar.gz.",
      );
      expect(setup.stderr).toContain("Repair:");

      const usage = runProof([], {});
      expect(usage.exitCode).toBe(2);
      expect(usage.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("provision runs credentials exec with every required option and the program and arguments of the proof's access rule", () => {
    const scriptText = readFileSync(proofScriptPath, "utf8");
    const execLine =
      /^\s*exec_out="\$\((\/usr\/local\/bin\/credentials exec [^\n]*)\)"$/m.exec(
        scriptText,
      )?.[1];
    expect(execLine, "provision has no credentials exec call").toBeDefined();
    const generator = extractProvisionerSetupGenerator(scriptText);
    expect(generator).toBeDefined();
    if (execLine === undefined || generator === undefined) return;
    const root = testFolder("ac-release-proof-exec-");
    try {
      const generated = Bun.spawnSync(["bun", "-"], {
        cwd: root,
        env: { ...process.env, SIBLING_TMP: root },
        stdin: Buffer.from(generator),
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
      });
      expect(generated.exitCode, generated.stderr.toString()).toBe(0);
      const rule = firstPolicyRule(
        JSON.parse(readFileSync(join(root, "policy.json"), "utf8")),
      );
      expect(rule).toBeDefined();
      if (rule === undefined) return;

      const stub = join(root, "credentials");
      writeFileSync(
        stub,
        '#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done\n',
      );
      chmodSync(stub, 0o755);
      const ran = Bun.spawnSync(
        ["bash", "-c", execLine.replace(installedLauncherPath, stub)],
        { stdout: "pipe", stderr: "pipe", timeout: 15_000 },
      );
      expect(ran.exitCode, ran.stderr.toString()).toBe(0);
      const argv = ran.stdout.toString().split("\n").slice(0, -1);
      expect(argv).toEqual([
        "exec",
        "--label",
        rule.label,
        "--program",
        rule.program,
        ...rule.args.flatMap((arg) => ["--arg", arg]),
        "--json",
      ]);

      const help = Bun.spawnSync(
        ["bun", "run", "src/cli.ts", "exec", "--help"],
        {
          cwd: repoRoot,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
        },
      ).stdout.toString();
      const required = [
        ...help.matchAll(/^\s+(--[a-z-]+) <[^>]*>\s+required/gm),
      ].map((match) => match[1] ?? "");
      expect(required.length).toBeGreaterThan(0);
      for (const option of required) {
        expect(argv, option).toContain(option);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 30_000);
});
