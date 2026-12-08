import { describe, expect, test } from "bun:test";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { git, gitFixture } from "../support/git-fixture.ts";

const scriptPath = join(
  import.meta.dir,
  "../../scripts/check-1password-ids.ts",
);

function runIdCheck(args: readonly string[]): {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
} {
  const result = Bun.spawnSync([process.execPath, scriptPath, ...args], {
    stdout: "pipe",
    stderr: "pipe",
    timeout: 15_000,
    killSignal: "SIGKILL",
  });
  return {
    exitCode: result.exitCode,
    stdout: result.stdout.toString(),
    stderr: result.stderr.toString(),
  };
}

function initRepoWithBase(prefix: string): {
  readonly root: string;
  readonly base: string;
} {
  const root = gitFixture(prefix);
  writeFileSync(join(root, "README.md"), "# Fixture repo\n");
  git(root, "add", "README.md");
  git(root, "commit", "-m", "chore: initial commit");
  const base = git(root, "rev-parse", "HEAD");
  return { root, base };
}

function makeFixedId(): string {
  return `${"a".repeat(10)}${"2".repeat(6)}${"z".repeat(10)}`;
}

function makeDigitFreeId(): string {
  return `${"m".repeat(13)}${"n".repeat(13)}`;
}

function makeGeneratedId(seed: number): string {
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let value = "";
  let state = seed;
  for (let index = 0; index < 26; index += 1) {
    state = (state * 1103515245 + 12345) & 0x7fffffff;
    value += alphabet[state % alphabet.length] ?? "a";
  }
  return value;
}

describe("check:1password-ids", () => {
  test("passes silently on clean positive controls (SHA-256, base64, op://fixture, playground key)", () => {
    const { root, base } = initRepoWithBase("id-check-clean-");
    try {
      const sha256 = "0123456789abcdef".repeat(4);
      const base64 = "dGhpcyBpcyBhIGJhc2U2NCBlbmNvZGVkIHN0cmluZw==";
      const fixtureRef = ["op:/", "fixture", "item-name", "credential"].join(
        "/",
      );
      const knownVaultRef = [
        "op:/",
        "known-vault",
        "item-name",
        "credential",
      ].join("/");
      const content = [
        `sha256=${sha256}`,
        `base64=${base64}`,
        `fixture=${fixtureRef}`,
        `known=${knownVaultRef}`,
        "playground=agent-credentials-playground",
        "",
      ].join("\n");
      writeFileSync(join(root, "clean.txt"), content);
      git(root, "add", "clean.txt");
      git(root, "commit", "-m", "feat: add clean fixtures");

      const result = runIdCheck(["--repo", root, "--base", base]);
      expect(result).toEqual({ exitCode: 0, stdout: "", stderr: "" });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails with Repair: on a fixed 1Password ID in a tracked file", () => {
    const { root, base } = initRepoWithBase("id-check-fixed-");
    try {
      writeFileSync(join(root, "leak.txt"), `token: ${makeFixedId()}\n`);
      git(root, "add", "leak.txt");
      git(root, "commit", "-m", "feat: add file");

      const result = runIdCheck(["--repo", root, "--base", base]);
      expect(result.exitCode).toBe(1);
      expect(result.stdout).toBe("");
      expect(result.stderr).toContain("leak.txt");
      expect(result.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails with Repair: on a digit-free 26-character base32 ID", () => {
    const { root, base } = initRepoWithBase("id-check-nodigit-");
    try {
      writeFileSync(join(root, "nodigit.txt"), `id: ${makeDigitFreeId()}\n`);
      git(root, "add", "nodigit.txt");
      git(root, "commit", "-m", "feat: add digit-free id");

      const result = runIdCheck(["--repo", root, "--base", base]);
      expect(result.exitCode).toBe(1);
      expect(result.stderr).toContain("nodigit.txt");
      expect(result.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails with Repair: on an op:// reference with 26-char IDs in vault or item position", () => {
    const { root, base } = initRepoWithBase("id-check-op-uri-");
    try {
      const ref = ["op:/", "fixture", makeFixedId(), "credential"].join("/");
      writeFileSync(join(root, "uri.txt"), `ref=${ref}\n`);
      git(root, "add", "uri.txt");
      git(root, "commit", "-m", "feat: add op uri");

      const result = runIdCheck(["--repo", root, "--base", base]);
      expect(result.exitCode).toBe(1);
      expect(result.stderr).toContain("uri.txt");
      expect(result.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails with Repair: on a 1Password ID in a commit message since merge base", () => {
    const { root, base } = initRepoWithBase("id-check-msg-");
    try {
      writeFileSync(join(root, "note.txt"), "clean line\n");
      git(root, "add", "note.txt");
      git(root, "commit", "-m", `feat: mention ${makeFixedId()}`);

      const result = runIdCheck(["--repo", root, "--base", base]);
      expect(result.exitCode).toBe(1);
      expect(result.stderr).toContain("commit");
      expect(result.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails with Repair: on a 1Password ID added in one commit and removed in a later commit", () => {
    const { root, base } = initRepoWithBase("id-check-removed-");
    try {
      writeFileSync(join(root, "history.txt"), `secret: ${makeFixedId()}\n`);
      git(root, "add", "history.txt");
      git(root, "commit", "-m", "feat: add line");
      writeFileSync(join(root, "history.txt"), "cleaned\n");
      git(root, "add", "history.txt");
      git(root, "commit", "-m", "fix: remove line");

      const result = runIdCheck(["--repo", root, "--base", base]);
      expect(result.exitCode).toBe(1);
      expect(result.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails with Repair: with --repo on an added op:// ref outside op://fixture/ and op://known-vault/", () => {
    const { root, base } = initRepoWithBase("id-check-op-vault-");
    try {
      const ref = ["op:/", "API Credentials", "x", "y"].join("/");
      writeFileSync(join(root, "ref.txt"), `secret=${ref}\n`);
      git(root, "add", "ref.txt");
      git(root, "commit", "-m", "feat: add non-fixture op ref");

      const result = runIdCheck(["--repo", root, "--base", base]);
      expect(result.exitCode).toBe(1);
      expect(result.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("catches every generated 26-character base32 ID across 12 seeds", () => {
    for (let seed = 1; seed <= 12; seed += 1) {
      const { root, base } = initRepoWithBase(
        `id-check-generated-${String(seed)}-`,
      );
      try {
        writeFileSync(
          join(root, "generated.txt"),
          `entry: ${makeGeneratedId(seed)}\n`,
        );
        git(root, "add", "generated.txt");
        git(root, "commit", "-m", `feat: seed ${String(seed)}`);
        const result = runIdCheck(["--repo", root, "--base", base]);
        expect(result.exitCode).toBe(1);
        expect(result.stderr).toContain("Repair:");
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }
  });

  test("fails with Repair: when a second op:// reference on the same line holds a 26-char ID", () => {
    const { root, base } = initRepoWithBase("id-check-multi-op-");
    try {
      const firstRef = ["op:/", "fixture", "x", "y"].join("/");
      const secondRef = ["op:/", "fixture", makeFixedId(), "credential"].join(
        "/",
      );
      writeFileSync(join(root, "multi.txt"), `${firstRef} ${secondRef}\n`);
      git(root, "add", "multi.txt");
      git(root, "commit", "-m", "feat: add two op refs on one line");

      const result = runIdCheck(["--repo", root, "--base", base]);
      expect(result.exitCode).toBe(1);
      expect(result.stderr).toContain("multi.txt");
      expect(result.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails with Repair: on a standalone 26-char ID immediately after =", () => {
    const { root, base } = initRepoWithBase("id-check-equals-");
    try {
      writeFileSync(join(root, "env.txt"), `VAULT_ID=${makeFixedId()}\n`);
      git(root, "add", "env.txt");
      git(root, "commit", "-m", "feat: add assigned vault id");

      const result = runIdCheck(["--repo", root, "--base", base]);
      expect(result.exitCode).toBe(1);
      expect(result.stderr).toContain("env.txt");
      expect(result.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails closed with Repair: when given an invalid base ref", () => {
    const { root } = initRepoWithBase("id-check-bad-base-");
    try {
      const result = runIdCheck(["--repo", root, "--base", "nonexistent-ref"]);
      expect(result.exitCode).not.toBe(0);
      expect(result.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
