import { describe, expect, test } from "bun:test";
import { rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runOnePasswordIdCheck } from "../../scripts/check-1password-ids.ts";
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
      expect(result.stderr).toContain("outside exempt vaults");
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

  test("fails with Repair: on a non-exempt op:// vault in a tracked file already at base", () => {
    const root = gitFixture("id-check-tracked-op-vault-");
    try {
      const ref = ["op:/", "PrivateVault", "item", "credential"].join("/");
      writeFileSync(join(root, "existing.txt"), `secret=${ref}\n`);
      git(root, "add", "existing.txt");
      git(root, "commit", "-m", "chore: initial with non-exempt op vault");
      const base = git(root, "rev-parse", "HEAD");

      const result = runIdCheck(["--repo", root, "--base", base]);
      expect(result.exitCode).toBe(1);
      expect(result.stderr).toContain("existing.txt");
      expect(result.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails with Repair: on 1Password private web links containing 26-char IDs in query or path", () => {
    const { root, base } = initRepoWithBase("id-check-weblink-");
    try {
      const accountId = makeFixedId();
      const vaultId = makeDigitFreeId();
      const itemId = makeGeneratedId(7);
      const queryLink = `https://start.1password.com/open/i?a=${accountId}&v=${vaultId}&i=${itemId}&h=my.1password.com`;

      writeFileSync(join(root, "query-link.txt"), `${queryLink}\n`);
      git(root, "add", "query-link.txt");
      git(root, "commit", "-m", "feat: add query web link");
      const queryResult = runIdCheck(["--repo", root, "--base", base]);
      expect(queryResult.exitCode).toBe(1);
      expect(queryResult.stderr).toContain("query-link.txt");
      expect(queryResult.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }

    const { root: pathRoot, base: pathBase } = initRepoWithBase(
      "id-check-weblink-path-",
    );
    try {
      const vaultId = makeDigitFreeId();
      const itemId = makeGeneratedId(9);
      const pathLink = `https://my.1password.com/vaults/${vaultId}/allitems/${itemId}`;

      writeFileSync(join(pathRoot, "path-link.txt"), `${pathLink}\n`);
      git(pathRoot, "add", "path-link.txt");
      git(pathRoot, "commit", "-m", "feat: add path web link");
      const pathResult = runIdCheck(["--repo", pathRoot, "--base", pathBase]);
      expect(pathResult.exitCode).toBe(1);
      expect(pathResult.stderr).toContain("path-link.txt");
      expect(pathResult.stderr).toContain("Repair:");
    } finally {
      rmSync(pathRoot, { recursive: true, force: true });
    }
  });

  test("fails with Repair: on regional 1Password web links (1password.eu and 1password.ca)", () => {
    for (const domain of ["1password.eu", "1password.ca"]) {
      const { root, base } = initRepoWithBase("id-check-weblink-regional-");
      try {
        const vaultId = makeDigitFreeId();
        const itemId = makeGeneratedId(11);
        const regionalLink = `https://start.${domain}/vaults/${vaultId}/allitems/${itemId}`;

        writeFileSync(join(root, "regional-link.txt"), `${regionalLink}\n`);
        git(root, "add", "regional-link.txt");
        git(root, "commit", "-m", `feat: add ${domain} web link`);
        const result = runIdCheck(["--repo", root, "--base", base]);
        expect(result.exitCode).toBe(1);
        expect(result.stderr).toContain("regional-link.txt");
        expect(result.stderr).toContain("Repair:");
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }
  });

  test("ignores cwd .env BASE override when invoked with --no-install --env-file=/dev/null", () => {
    const { root } = initRepoWithBase("id-check-dotenv-isolation-");
    try {
      writeFileSync(join(root, ".env"), "BASE=nonexistent-ref-from-dotenv\n");
      const defaultPath = [join("/", "usr", "bin"), join("/", "bin")].join(":");
      const isolated = Bun.spawnSync(
        [
          process.execPath,
          "--no-install",
          "--env-file=/dev/null",
          scriptPath,
          "--repo",
          root,
        ],
        {
          cwd: root,
          env: { PATH: process.env.PATH ?? defaultPath },
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
          killSignal: "SIGKILL",
        },
      );
      expect(isolated.exitCode).toBe(0);

      const unisolated = Bun.spawnSync(
        [process.execPath, "--no-install", scriptPath, "--repo", root],
        {
          cwd: root,
          env: { PATH: process.env.PATH ?? defaultPath },
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
          killSignal: "SIGKILL",
        },
      );
      expect(unisolated.exitCode).not.toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("default mode allows agent-credentials-playground while rejecting other plain op:// vaults, and --repo rejects agent-credentials-playground", async () => {
    const { root, base } = initRepoWithBase("id-check-mode-vaults-");
    try {
      const playgroundRef = [
        "op:/",
        "agent-credentials-playground",
        "item",
        "credential",
      ].join("/");
      writeFileSync(join(root, "playground.txt"), `${playgroundRef}\n`);
      git(root, "add", "playground.txt");
      git(root, "commit", "-m", "feat: add playground op ref");

      const defaultAllowed = await runOnePasswordIdCheck(
        ["--base", base],
        root,
      );
      expect(defaultAllowed).toEqual({ exitCode: 0, stderr: "" });

      const repoRejected = runIdCheck(["--repo", root, "--base", base]);
      expect(repoRejected.exitCode).toBe(1);
      expect(repoRejected.stderr).toContain("Repair:");

      const privateRef = ["op:/", "PersonalVault", "item", "credential"].join(
        "/",
      );
      writeFileSync(join(root, "private.txt"), `${privateRef}\n`);
      git(root, "add", "private.txt");
      git(root, "commit", "-m", "feat: add private vault op ref");

      const defaultRejected = await runOnePasswordIdCheck(
        ["--base", base],
        root,
      );
      expect(defaultRejected.exitCode).toBe(1);
      expect(defaultRejected.stderr).toContain("private.txt");
      expect(defaultRejected.stderr).toContain("outside exempt vaults");
      expect(defaultRejected.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("fails with Repair: on 1Password private web links followed by ordinary prose punctuation without flagging longer tokens", () => {
    const itemId = makeGeneratedId(15);
    const punctuatedLinks = [
      `See https://my.1password.com/vaults/shared/allitems/${itemId}.`,
      `(https://my.1password.com/vaults/shared/allitems/${itemId})`,
    ];

    for (const line of punctuatedLinks) {
      const { root, base } = initRepoWithBase("id-check-weblink-punct-");
      try {
        writeFileSync(join(root, "prose-link.txt"), `${line}\n`);
        git(root, "add", "prose-link.txt");
        git(root, "commit", "-m", "feat: add punctuated web link");
        const result = runIdCheck(["--repo", root, "--base", base]);
        expect(result.exitCode).toBe(1);
        expect(result.stderr).toContain("prose-link.txt");
        expect(result.stderr).toContain("Repair:");
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    }

    const { root: cleanRoot, base: cleanBase } = initRepoWithBase(
      "id-check-weblink-long-",
    );
    try {
      const longTokenLink = `See https://my.1password.com/vaults/shared/allitems/${itemId}extra.`;
      writeFileSync(join(cleanRoot, "clean-link.txt"), `${longTokenLink}\n`);
      git(cleanRoot, "add", "clean-link.txt");
      git(cleanRoot, "commit", "-m", "feat: add longer non-id web link");
      const cleanResult = runIdCheck([
        "--repo",
        cleanRoot,
        "--base",
        cleanBase,
      ]);
      expect(cleanResult).toEqual({ exitCode: 0, stdout: "", stderr: "" });
    } finally {
      rmSync(cleanRoot, { recursive: true, force: true });
    }
  });
});
