import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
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
    '[ "$1" != -n ] || shift',
    'case "$1" in chown|chmod) [ "$1" != "${AC_SUDO_FAIL_ON:-}" ]; exit "$?" ;; esac',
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
        RUNNER_ENVIRONMENT: "",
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

  const hostSums = `${linuxDigest}  agent-credentials-v1.2.3-linux-x64.tar.gz\n`;
  const bothSums = `${darwinDigest}  agent-credentials-v1.2.3-darwin-arm64.tar.gz\n${hostSums}`;
  const runnerChmod = "sudo -n chmod 0755 /usr/local/bin";
  const runnerCustody = ["sudo -n chown 0:0 /usr/local/bin", runnerChmod];
  const custodyCalls = (calls: readonly string[]) =>
    calls.filter((call) => call.endsWith(" /usr/local/bin"));
  const prepareBothPlatforms = (root: string) => {
    const paths = prepareCheckRoot(root, bothSums);
    writeFileSync(
      join(paths.distDir, "agent-credentials-v1.2.3-darwin-arm64.tar.gz"),
      "archive",
    );
    return paths;
  };

  for (const platform of ["linux-x64", "darwin-arm64"] as const) {
    test(`on a GitHub-hosted runner, gives /usr/local/bin root custody before the ${platform} install`, () => {
      withCheckRoot("ac-release-runner-custody-", (root) => {
        const paths = prepareBothPlatforms(root);
        const res = runCheck(root, paths, [platform], {
          RUNNER_ENVIRONMENT: "github-hosted",
        });
        expect(res.exitCode, res.stderr).toBe(0);
        expect(custodyCalls(res.calls)).toEqual(runnerCustody);
        const chmodAt = res.calls.indexOf(runnerChmod);
        const installAt = res.calls.findIndex((call) =>
          call.startsWith("sudo sh "),
        );
        expect(chmodAt).toBeGreaterThan(-1);
        expect(installAt).toBeGreaterThan(chmodAt);
      });
    }, 30_000);
  }

  for (const runnerEnvironment of ["self-hosted", ""] as const) {
    test(`leaves /usr/local/bin alone when RUNNER_ENVIRONMENT is "${runnerEnvironment}"`, () => {
      withCheckRoot("ac-release-runner-alone-", (root) => {
        const paths = prepareBothPlatforms(root);
        for (const platform of ["linux-x64", "darwin-arm64"] as const) {
          rmSync(paths.logPath, { force: true });
          const res = runCheck(root, paths, [platform], {
            RUNNER_ENVIRONMENT: runnerEnvironment,
          });
          expect(res.exitCode, res.stderr).toBe(0);
          expect(custodyCalls(res.calls), platform).toEqual([]);
        }
      });
    }, 30_000);
  }

  for (const failOn of ["chown", "chmod"] as const) {
    test(`refuses with one line naming its cause and Repair, and installs nothing, when the runner's ${failOn} fails`, () => {
      withCheckRoot("ac-release-runner-refuse-", (root) => {
        const paths = prepareCheckRoot(root, hostSums);
        const res = runCheck(root, paths, ["linux-x64"], {
          RUNNER_ENVIRONMENT: "github-hosted",
          AC_SUDO_FAIL_ON: failOn,
        });
        expect(res.exitCode).toBe(1);
        expect(res.stderr).toBe(
          "release-host-installer-check: Could not give the GitHub-hosted runner's /usr/local/bin root custody. Repair: give /usr/local/bin owner 0:0 and mode 0755 with passwordless sudo, then rerun this check.\n",
        );
        expect(res.calls.some((call) => call.startsWith("sudo sh "))).toBe(
          false,
        );
      });
    }, 30_000);
  }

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

  const linuxSums = `${linuxDigest}  agent-credentials-v1.2.3-linux-x64.tar.gz\n`;
  const archiveRepair =
    "rerun bun run release:archive for linux-x64, then rerun this check.";
  const tempRepair =
    "free space or fix permissions in the temp folder, then rerun this check.";
  const checkInputs = [
    { folder: "distDir", name: "SHA256SUMS.txt", repair: archiveRepair },
    {
      folder: "distDir",
      name: "agent-credentials-v1.2.3-linux-x64.tar.gz",
      repair: archiveRepair,
    },
    {
      folder: "scriptsDir",
      name: "host-installer.sh",
      repair:
        "restore scripts/host-installer.sh beside this check from the repository, then rerun this check.",
    },
  ] as const;
  const inputFaults = [
    { fault: "missing", plant: (path: string) => rmSync(path) },
    { fault: "unreadable", plant: (path: string) => chmodSync(path, 0o000) },
    {
      fault: "a folder",
      plant: (path: string) => {
        rmSync(path);
        mkdirSync(path);
      },
    },
  ] as const;
  const runsAsRoot = process.getuid?.() === 0;

  for (const { fault, plant } of inputFaults) {
    for (const input of checkInputs) {
      test.skipIf(fault === "unreadable" && runsAsRoot)(
        `refuses ${input.name} that is ${fault} with one line naming its cause and Repair, before staging (unreadable skips as root)`,
        () => {
          withCheckRoot("ac-73-host-check-input-", (root) => {
            const paths = prepareCheckRoot(root, linuxSums);
            const folder = paths[input.folder];
            plant(join(folder, input.name));
            const res = runCheck(root, paths, ["linux-x64"]);
            expect(res.exitCode, res.stderr).toBe(1);
            expect(res.stderr).toBe(
              `release-host-installer-check: Cannot read ${input.name} in ${folder}. Repair: ${input.repair}\n`,
            );
            expect(res.calls).toEqual([]);
          });
        },
        30_000,
      );
    }
  }

  const stepFailures = [
    {
      tool: "awk",
      failOn: "SHA256SUMS.txt",
      cause:
        "Could not read the digest for agent-credentials-v1.2.3-linux-x64.tar.gz from SHA256SUMS.txt.",
      repair: archiveRepair,
    },
    {
      tool: "mktemp",
      failOn: "release-host-installer-check.XXXXXX",
      cause: "Could not make a staging folder in the temp folder.",
      repair: tempRepair,
    },
    {
      tool: "mkdir",
      failOn: "/from",
      cause:
        "Could not make the from and out folders in the staging folder (mkdir: planted failure).",
      repair: tempRepair,
    },
    {
      tool: "cp",
      failOn: "agent-credentials-v1.2.3-linux-x64.tar.gz",
      cause:
        "Could not copy agent-credentials-v1.2.3-linux-x64.tar.gz and SHA256SUMS.txt into the staging folder (cp: planted failure).",
      repair: tempRepair,
    },
    {
      tool: "cp",
      failOn: "host-installer.sh",
      cause:
        "Could not copy host-installer.sh into the staging folder (cp: planted failure).",
      repair: tempRepair,
    },
  ] as const;

  for (const step of stepFailures) {
    test(`refuses a failed ${step.tool} on ${step.failOn} with one line naming its cause and Repair, leaves no staging folder, and stages when the same step passes`, () => {
      withCheckRoot("ac-73-host-check-step-", (root) => {
        const paths = prepareCheckRoot(root, linuxSums);
        const tempDir = join(root, "temp");
        mkdirSync(tempDir);
        const realTool = Bun.which(step.tool);
        if (realTool === null) {
          throw new Error(`${step.tool} is not on PATH`);
        }
        writeExecutable(join(paths.binDir, step.tool), [
          "#!/bin/sh",
          'if [ -n "${AC_FAIL_ON:-}" ]; then',
          '  case "$*" in',
          `    *"$AC_FAIL_ON"*) echo "${step.tool}: planted failure" >&2; exit 2 ;;`,
          "  esac",
          "fi",
          `exec '${realTool}' "$@"`,
        ]);
        const res = runCheck(root, paths, ["linux-x64"], {
          AC_FAIL_ON: step.failOn,
          TMPDIR: tempDir,
        });
        expect(res.exitCode, res.stderr).toBe(1);
        expect(res.stderr).toBe(
          `release-host-installer-check: ${step.cause} Repair: ${step.repair}\n`,
        );
        expect(res.calls).toEqual([]);
        expect(readdirSync(tempDir)).toEqual([]);
        const passing = runCheck(root, paths, ["linux-x64"], {
          TMPDIR: tempDir,
        });
        expect(passing.exitCode, passing.stderr).toBe(0);
        expect(passing.calls[0]).toStartWith(
          `stage --version v1.2.3 --from-dir ${tempDir}/release-host-installer-check.`,
        );
        expect(readdirSync(tempDir)).toEqual([]);
      });
    }, 30_000);
  }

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
