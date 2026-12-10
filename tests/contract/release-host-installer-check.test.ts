import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { verifyRules } from "../support/release-signing-policy.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const checkScriptPath = join(
  repoRoot,
  "scripts",
  "release-host-installer-check.sh",
);
const releaseWorkflowPath = join(repoRoot, ".github/workflows/release.yml");
const linuxDigest = "a".repeat(64);
const darwinDigest = "b".repeat(64);

function writeExecutable(path: string, lines: readonly string[]): void {
  writeFileSync(path, `${lines.join("\n")}\n`, "utf8");
  chmodSync(path, 0o755);
}

function prepareCheckRoot(root: string, sums: string) {
  const scriptsDir = join(root, "scripts");
  const binDir = join(root, "bin");
  const distDir = join(root, "dist");
  const logPath = join(root, "calls.log");
  for (const dir of [scriptsDir, binDir, distDir]) {
    mkdirSync(dir, { recursive: true });
  }
  copyFileSync(
    checkScriptPath,
    join(scriptsDir, "release-host-installer-check.sh"),
  );
  writeExecutable(join(scriptsDir, "host-installer.sh"), [
    "#!/bin/sh",
    'printf "%s\\n" "$*" >> "$AC_CHECK_LOG"',
    'if [ "$1" = stage ]; then',
    '  from="$5"; out="$7"',
    '  printf "from: %s\\n" "$(ls "$from" | tr "\\n" " ")" >> "$AC_CHECK_LOG"',
    '  cp "$0" "$out/host-installer.sh"',
    "fi",
  ]);
  writeExecutable(join(binDir, "sudo"), [
    "#!/bin/sh",
    'printf "sudo %s\\n" "$*" >> "$AC_CHECK_LOG"',
    'exec "$@"',
  ]);
  writeFileSync(
    join(distDir, "agent-credentials-v1.2.3-linux-x64.tar.gz"),
    "archive",
  );
  writeFileSync(join(distDir, "SHA256SUMS.txt"), sums);
  return { scriptsDir, binDir, distDir, logPath };
}

function runCheck(
  root: string,
  paths: ReturnType<typeof prepareCheckRoot>,
  args: readonly string[],
  env: Readonly<Record<string, string | undefined>> = {},
) {
  const ran = Bun.spawnSync(
    [
      "/bin/sh",
      join(paths.scriptsDir, "release-host-installer-check.sh"),
      ...args,
    ],
    {
      cwd: root,
      env: {
        ...process.env,
        PATH: `${paths.binDir}:${process.env.PATH ?? ""}`,
        AC_CHECK_LOG: paths.logPath,
        RELEASE_VERSION: "1.2.3",
        DIST_DIR: paths.distDir,
        ...env,
      },
      stdout: "pipe",
      stderr: "pipe",
      timeout: 30_000,
      killSignal: "SIGKILL",
    },
  );
  const log = existsSync(paths.logPath)
    ? readFileSync(paths.logPath, "utf8")
    : "";
  return {
    exitCode: ran.exitCode ?? 128,
    stderr: ran.stderr.toString(),
    calls: log.split("\n").filter((line) => line !== ""),
  };
}

function withCheckRoot(prefix: string, body: (root: string) => void): void {
  const root = testFolder(prefix);
  try {
    body(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

function replaceOnce(text: string, target: string, replacement: string) {
  expect(text.split(target).length - 1, target).toBe(1);
  return text.replace(target, replacement);
}

describe("release Host installer check", () => {
  test("stages the platform's Release archive with its SHA256SUMS digest, installs as root from the staged folder, then checks the pinned version", () => {
    withCheckRoot("ac-73-host-check-", (root) => {
      const paths = prepareCheckRoot(
        root,
        `${darwinDigest}  agent-credentials-v1.2.3-darwin-arm64.tar.gz\n${linuxDigest}  agent-credentials-v1.2.3-linux-x64.tar.gz\n`,
      );
      const res = runCheck(root, paths, ["linux-x64"]);
      expect(res.exitCode, res.stderr).toBe(0);
      const stage =
        /^stage --version v1\.2\.3 --from-dir (\S+) --out-dir (\S+) --skip-attestation --sha256 (\S+)$/.exec(
          res.calls[0] ?? "",
        );
      expect(stage, res.calls.join("\n")).not.toBeNull();
      const [, fromDir = "", outDir = "", digest = ""] = stage ?? [];
      expect(digest).toBe(linuxDigest);
      expect(res.calls.slice(1)).toEqual([
        "from: SHA256SUMS.txt agent-credentials-v1.2.3-linux-x64.tar.gz host-installer.sh ",
        `sudo sh ${outDir}/host-installer.sh install --version v1.2.3 --sha256 ${linuxDigest} --from-dir ${outDir}`,
        `install --version v1.2.3 --sha256 ${linuxDigest} --from-dir ${outDir}`,
        "check --version v1.2.3",
      ]);
      expect(existsSync(fromDir)).toBe(false);
      expect(existsSync(outDir)).toBe(false);
    });
  }, 30_000);

  test("refuses a missing platform, unset release variables, and a digest-less archive before staging", () => {
    withCheckRoot("ac-73-host-check-refuse-", (root) => {
      const paths = prepareCheckRoot(
        root,
        `${darwinDigest}  agent-credentials-v1.2.3-darwin-arm64.tar.gz\n`,
      );
      const cases = [
        { args: [], env: {}, cause: "Missing platform. Repair:" },
        {
          args: ["linux-x64"],
          env: { RELEASE_VERSION: "" },
          cause: "RELEASE_VERSION or DIST_DIR is unset. Repair:",
        },
        {
          args: ["linux-x64"],
          env: { DIST_DIR: "" },
          cause: "RELEASE_VERSION or DIST_DIR is unset. Repair:",
        },
        {
          args: ["linux-x64"],
          env: {},
          cause:
            "SHA256SUMS.txt has no digest for agent-credentials-v1.2.3-linux-x64.tar.gz. Repair: rerun bun run release:archive for linux-x64",
        },
      ] as const;
      for (const item of cases) {
        const res = runCheck(root, paths, item.args, item.env);
        expect(res.exitCode, item.cause).toBe(1);
        expect(res.stderr, item.cause).toContain(item.cause);
        expect(res.calls, item.cause).toEqual([]);
      }
      writeFileSync(
        join(paths.distDir, "agent-credentials-v1.2.3-darwin-arm64.tar.gz"),
        "archive",
      );
      const listed = runCheck(root, paths, ["darwin-arm64"]);
      expect(listed.exitCode, listed.stderr).toBe(0);
      expect(listed.calls[0]).toContain(`--sha256 ${darwinDigest}`);
    });
  }, 30_000);

  test("each signed and Linux build job runs the check after its Release archive, and breaking one job fires only that job's rule", () => {
    const baseYaml = readFileSync(releaseWorkflowPath, "utf8");
    expect(verifyRules(baseYaml)).toEqual([]);
    const macosCall =
      "sh scripts/release-host-installer-check.sh darwin-arm64\n";
    const linuxCall =
      'sh scripts/release-host-installer-check.sh "$PLATFORM"\n';
    const mutations = [
      ["macos-installer-smoke", macosCall, "true\n"],
      [
        "macos-installer-smoke",
        macosCall,
        "sh scripts/release-host-installer-check.sh linux-x64\n",
      ],
      ["linux-installer-smoke", linuxCall, "true\n"],
      [
        "linux-installer-smoke",
        `--target broker\n          bun run release:archive \\\n            --version "$RELEASE_VERSION" \\\n            --platform "$PLATFORM" \\\n            --input-dir "$BUILD_OUT" \\\n            --out-dir "$DIST_DIR"\n          ${linuxCall}`,
        `--target broker\n          ${linuxCall}          bun run release:archive --version "$RELEASE_VERSION" --platform "$PLATFORM" --input-dir "$BUILD_OUT" --out-dir "$DIST_DIR"\n`,
      ],
    ] as const;
    for (const [rule, target, replacement] of mutations) {
      const rules = verifyRules(replaceOnce(baseYaml, target, replacement));
      expect(rules, target).toEqual([rule]);
    }
  });
});
