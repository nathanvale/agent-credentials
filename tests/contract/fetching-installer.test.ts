import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  symlinkSync,
} from "node:fs";
import { join } from "node:path";
import {
  withInstallerTemp,
  writeStubId,
} from "../support/host-installer-fixtures.ts";
import {
  fixtureVersion,
  logLines,
  prepareFetchingInstallerHost,
  runFetchingInstaller,
  scratchEntries,
} from "../support/fetching-installer-fixtures.ts";
import { verifyRules } from "../support/release-signing-policy.ts";

const tag = `v${fixtureVersion}`;
const repo = "nathanvale/agent-credentials";
const usage = "sh install.sh [vX.Y.Z] [--verbose] [--prefix /path]";
const escapedTag = tag.replaceAll(".", "\\.");
const bootDownload = new RegExp(
  `^release download ${escapedTag} --repo ${repo} --pattern host-installer\\.sh --dir \\S+/ac-boot\\.\\w+$`,
);
const bootAttestation = new RegExp(
  `^attestation verify \\S+/ac-boot\\.\\w+/host-installer\\.sh --repo ${repo} --signer-workflow ${repo}/\\.github/workflows/release\\.yml --source-ref refs/tags/${escapedTag} --deny-self-hosted-runners$`,
);
const rootInstall =
  /^\/usr\/bin\/env -i PATH=\/usr\/bin:\/bin:\/usr\/sbin:\/sbin \/bin\/sh (\S+)\/host-installer\.sh install --version (\S+) --sha256 (\S+) --from-dir (\S+) --prefix (\S+)$/;

describe("fetching installer (install.sh)", () => {
  test("installs the latest release with one password prompt, then cleans up", () => {
    withInstallerTemp("ac-fetch-ok-", (root) => {
      const host = prepareFetchingInstallerHost(root);
      const ran = runFetchingInstaller(host, []);
      expect(ran.stderr).toBe("");
      expect(ran.exitCode).toBe(0);
      expect(ran.stdout).toBe(
        [
          `Checking agent-credentials ${tag}...`,
          `Verified: checksum, build attestation and Developer ID signatures match release ${tag}.`,
          `Installing into ${host.prefix} needs your password once.`,
          `Installed agent-credentials ${tag}. Try: ${host.prefix}/bin/credentials --version`,
          "",
        ].join("\n"),
      );
      const sudo = logLines(host.sudoLog);
      expect(sudo).toHaveLength(1);
      const staged = rootInstall.exec(sudo[0] ?? "");
      const outDir = staged?.[1] ?? "missing";
      expect(staged?.slice(2)).toEqual([tag, host.sha256, outDir, host.prefix]);
      expect(outDir.startsWith(`${host.scratch}/ac-out.`)).toBe(true);
      const gh = logLines(host.ghLog);
      expect(gh.slice(0, 2)).toEqual([
        "auth status --hostname github.com",
        `release view --repo ${repo} --json tagName --jq .tagName`,
      ]);
      expect(gh[2]).toMatch(bootDownload);
      expect(gh[3]).toMatch(bootAttestation);
      expect(existsSync(join(host.prefix, "bin", "credentials"))).toBe(true);
      expect(scratchEntries(host)).toEqual([]);
    });
  }, 30_000);

  test("a pinned version skips the latest lookup, --verbose shows the digest, and a rerun installs again", () => {
    withInstallerTemp("ac-fetch-pin-", (root) => {
      const host = prepareFetchingInstallerHost(root);
      const quiet = runFetchingInstaller(host, [tag]);
      expect(quiet.exitCode).toBe(0);
      expect(quiet.stdout).not.toContain(host.sha256);
      expect(quiet.stdout).not.toContain(host.scratch);
      const loud = runFetchingInstaller(host, [tag, "--verbose"]);
      expect(loud.exitCode).toBe(0);
      expect(loud.stdout).toContain(host.sha256);
      expect(loud.stdout).toContain(
        `Installed v${fixtureVersion} into ${host.prefix}`,
      );
      expect(logLines(host.sudoLog)).toHaveLength(2);
      expect(
        logLines(host.ghLog).some((l) => l.startsWith("release view")),
      ).toBe(false);
    });
  }, 60_000);

  test("on Linux it claims only the checksum and build attestation", () => {
    withInstallerTemp("ac-fetch-linux-", (root) => {
      const host = prepareFetchingInstallerHost(root, "linux");
      const ran = runFetchingInstaller(host, [tag], { AC_STUB_SUDO_FAIL: "1" });
      expect(ran.stdout).toContain(
        `Verified: checksum and build attestation match release ${tag}.\n`,
      );
      expect(ran.stdout).not.toContain("Developer ID");
    });
  }, 30_000);

  test("refuses with a cause and a repair before anything privileged runs", () => {
    withInstallerTemp("ac-fetch-refuse-", (root) => {
      const host = prepareFetchingInstallerHost(root);
      const rootBin = join(root, "root-bin");
      writeStubId(rootBin, "0");
      const noGhBin = join(root, "no-gh-bin");
      mkdirSync(noGhBin);
      const realId = Bun.which("id");
      expect(realId).not.toBeNull();
      symlinkSync(realId ?? "id", join(noGhBin, "id"));
      const shared = join(root, "shared");
      mkdirSync(shared);
      chmodSync(shared, 0o777);
      const refusal = (cause: string, repair: string) =>
        `install.sh: ${cause} Repair: ${repair}\n`;
      const badVersions = ["v1.0.0;id", "v01.0.0", "v1.2.3.4", "v1..3"];
      const cases: readonly (readonly [
        readonly string[],
        Readonly<Record<string, string>>,
        string,
      ])[] = [
        [
          [],
          { PATH: `${rootBin}:${host.env.PATH ?? ""}` },
          refusal(
            "install.sh is running as root.",
            "run it without sudo; it asks for your password once, at the install step.",
          ),
        ],
        [
          [],
          { PATH: noGhBin },
          refusal(
            "GitHub CLI (gh) not found.",
            "install gh from https://cli.github.com, run gh auth login, then rerun.",
          ),
        ],
        [
          [],
          { AC_STUB_GH_SIGNED_OUT: "1" },
          refusal(
            "GitHub CLI is not signed in to github.com.",
            "run gh auth login, then rerun.",
          ),
        ],
        [
          [],
          { AC_STUB_GH_LATEST: "" },
          refusal(
            `Could not find the latest release of ${repo}.`,
            `pass a version: ${usage}`,
          ),
        ],
        [
          [],
          { AC_STUB_GH_LATEST: "1.2.3" },
          refusal("Bad version '1.2.3'.", "pass vX.Y.Z, for example v1.2.3."),
        ],
        ...badVersions.map(
          (bad) =>
            [
              [bad],
              {},
              refusal(
                `Bad version '${bad}'.`,
                "pass vX.Y.Z, for example v1.2.3.",
              ),
            ] as const,
        ),
        [["--yes"], {}, refusal("Unknown argument '--yes'.", `run: ${usage}`)],
        [
          [tag],
          { TMPDIR: shared },
          refusal(
            `Temporary folder ${shared}, or a folder above it, can be written by other users.`,
            "set TMPDIR to a private folder you own.",
          ),
        ],
        [
          [tag],
          { AC_STUB_GH_DOWNLOAD_FAIL: "1" },
          refusal(
            `Could not download host-installer.sh from release ${tag}.`,
            `check the release exists: gh release view ${tag} --repo ${repo}`,
          ),
        ],
        [
          [tag],
          { AC_STUB_GH_ATTEST_FAIL_IN: "/ac-boot." },
          refusal(
            `host-installer.sh from release ${tag} failed its build attestation check, so it was not run.`,
            `report this at https://github.com/${repo}/issues`,
          ),
        ],
      ];
      for (const [args, env, stderr] of cases) {
        const ran = runFetchingInstaller(host, args, env);
        expect({ exitCode: ran.exitCode, stderr: ran.stderr }).toEqual({
          exitCode: 1,
          stderr,
        });
      }
      expect(logLines(host.sudoLog)).toEqual([]);
      expect(scratchEntries(host)).toEqual([]);
    });
  }, 60_000);

  test("a release that fails stage is never installed", () => {
    withInstallerTemp("ac-fetch-stage-", (root) => {
      const host = prepareFetchingInstallerHost(root);
      const ran = runFetchingInstaller(host, [tag], {
        AC_STUB_GH_ATTEST_FAIL_IN: "/ac-out.",
      });
      expect(ran.exitCode).toBe(1);
      expect(ran.stderr).toMatch(/^host-installer: Attest failed: \S+/);
      expect(ran.stderr).toEndWith(
        `install.sh: Release ${tag} failed verification, so nothing was installed. Repair: follow the repair in the line above, then rerun.\n`,
      );
      expect(logLines(host.sudoLog)).toEqual([]);
      expect(scratchEntries(host)).toEqual([]);
    });
  }, 30_000);

  test("a failed or cancelled password step names its repair", () => {
    withInstallerTemp("ac-fetch-sudo-", (root) => {
      const host = prepareFetchingInstallerHost(root);
      const ran = runFetchingInstaller(host, [tag], { AC_STUB_SUDO_FAIL: "1" });
      expect(ran.exitCode).toBe(1);
      expect(ran.stderr).toBe(
        `sudo: a password is required\ninstall.sh: The install step did not finish. Repair: follow the repair in the line above, then rerun sh install.sh ${tag}.\n`,
      );
      expect(existsSync(join(host.prefix, "bin", "credentials"))).toBe(false);
      expect(scratchEntries(host)).toEqual([]);
    });
  }, 30_000);

  test("the release workflow stages, attests and publishes install.sh", () => {
    const yaml = readFileSync(
      join(import.meta.dir, "../../.github/workflows/release.yml"),
      "utf8",
    );
    expect(verifyRules(yaml)).toEqual([]);
    const mutations: readonly (readonly [string, string])[] = [
      ["            ${{ runner.temp }}/release-publish/install.sh\n", ""],
      ['            "$STAGE_DIR/install.sh" \\\n', ""],
      ["scripts/fetching-installer.sh", "scripts/host-installer.sh"],
    ];
    for (const [target, replacement] of mutations) {
      const mutated = yaml.replace(target, replacement);
      expect(mutated).not.toBe(yaml);
      expect(verifyRules(mutated)).toContain("publish-fetching-installer");
    }
  });
});
