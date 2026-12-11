import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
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
const bootstrapAttestation = new RegExp(
  `^attestation verify \\S+/host-installer\\.sh --repo ${repo} --signer-workflow ${repo}/\\.github/workflows/release\\.yml --source-ref refs/tags/${tag.replaceAll(".", "\\.")} --deny-self-hosted-runners$`,
);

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
          `Verified: checksum, build attestation and signatures all match release ${tag}.`,
          `Installing into ${host.prefix} needs your password once.`,
          `Installed agent-credentials ${tag}. Try: ${host.prefix}/bin/credentials --version`,
          "",
        ].join("\n"),
      );
      const sudo = logLines(host.sudoLog);
      expect(sudo).toHaveLength(1);
      const staged =
        /^sh (\S+)\/host-installer\.sh install --version (\S+) --sha256 (\S+) --from-dir (\S+) --prefix (\S+)$/.exec(
          sudo[0] ?? "",
        );
      expect(staged?.slice(2)).toEqual([
        tag,
        host.sha256,
        staged?.[1] ?? "",
        host.prefix,
      ]);
      expect(staged?.[1]?.startsWith(host.scratch)).toBe(true);
      const gh = logLines(host.ghLog);
      expect(gh[0]).toBe("auth status");
      expect(gh[1]).toBe(
        `release view --repo ${repo} --json tagName --jq .tagName`,
      );
      expect(gh[3]).toMatch(bootstrapAttestation);
      expect(existsSync(join(host.prefix, "bin", "credentials"))).toBe(true);
      expect(scratchEntries(host)).toEqual([]);
    });
  }, 30_000);

  test("an explicit version skips the latest lookup and --verbose shows the digest", () => {
    withInstallerTemp("ac-fetch-pin-", (root) => {
      const host = prepareFetchingInstallerHost(root);
      const ran = runFetchingInstaller(host, [tag, "--verbose"]);
      expect(ran.exitCode).toBe(0);
      expect(ran.stdout).toContain(host.sha256);
      expect(ran.stdout).toContain(
        `Installed v${fixtureVersion} into ${host.prefix}`,
      );
      expect(
        logLines(host.ghLog).some((l) => l.startsWith("release view")),
      ).toBe(false);
    });
  }, 30_000);

  test("hides the digest and temporary folders unless --verbose is passed", () => {
    withInstallerTemp("ac-fetch-quiet-", (root) => {
      const host = prepareFetchingInstallerHost(root);
      const ran = runFetchingInstaller(host, [tag]);
      expect(ran.exitCode).toBe(0);
      expect(ran.stdout).not.toContain(host.sha256);
      expect(ran.stdout).not.toContain(host.scratch);
    });
  }, 30_000);

  test("an installed match is left alone unless --reinstall is passed", () => {
    withInstallerTemp("ac-fetch-again-", (root) => {
      const host = prepareFetchingInstallerHost(root);
      expect(runFetchingInstaller(host, [tag]).exitCode).toBe(0);
      const again = runFetchingInstaller(host, [tag]);
      expect(again.exitCode).toBe(0);
      expect(again.stdout).toBe(
        `agent-credentials ${tag} is already installed. Nothing to do.\nTo reinstall it: sh install.sh ${tag} --reinstall\n`,
      );
      expect(logLines(host.sudoLog)).toHaveLength(1);
      const forced = runFetchingInstaller(host, [tag, "--reinstall"]);
      expect(forced.exitCode).toBe(0);
      expect(logLines(host.sudoLog)).toHaveLength(2);
    });
  }, 60_000);

  test("refuses with a cause and a repair before anything privileged runs", () => {
    withInstallerTemp("ac-fetch-refuse-", (root) => {
      const host = prepareFetchingInstallerHost(root);
      const rootBin = join(root, "root-bin");
      writeStubId(rootBin, "0");
      const noGhBin = join(root, "no-gh-bin");
      mkdirSync(noGhBin);
      const cases: readonly (readonly [
        string,
        readonly string[],
        Readonly<Record<string, string>>,
        string,
      ])[] = [
        [
          "root",
          [],
          { PATH: `${rootBin}:${host.env.PATH ?? ""}` },
          "install.sh: install.sh is running as root. Repair: run it without sudo; it asks for your password once, at the install step.",
        ],
        [
          "no gh",
          [],
          { PATH: `${noGhBin}:/usr/bin:/bin` },
          "install.sh: GitHub CLI (gh) not found. Repair: install gh from https://cli.github.com, run gh auth login, then rerun.",
        ],
        [
          "signed out",
          [],
          { AC_STUB_GH_SIGNED_OUT: "1" },
          "install.sh: GitHub CLI is not signed in. Repair: run gh auth login, then rerun.",
        ],
        [
          "no latest",
          [],
          { AC_STUB_GH_LATEST: "" },
          `install.sh: Could not find the latest release of ${repo}. Repair: pass a version: sh install.sh [vX.Y.Z] [--reinstall] [--verbose] [--prefix /path]`,
        ],
        [
          "bad version",
          ["v1.0.0;id"],
          {},
          "install.sh: Bad version 'v1.0.0;id'. Repair: pass vX.Y.Z.",
        ],
        [
          "unknown flag",
          ["--yes"],
          {},
          "install.sh: Unknown argument '--yes'. Repair: run: sh install.sh [vX.Y.Z] [--reinstall] [--verbose] [--prefix /path]",
        ],
        [
          "bootstrap attestation",
          [tag],
          { AC_STUB_GH_ATTEST_FAIL: "1" },
          `install.sh: host-installer.sh from release ${tag} failed its build attestation check, so it was not run. Repair: report this at https://github.com/${repo}/issues`,
        ],
      ];
      for (const [label, args, env, line] of cases) {
        const ran = runFetchingInstaller(host, args, env);
        expect({ label, exitCode: ran.exitCode, stderr: ran.stderr }).toEqual({
          label,
          exitCode: 1,
          stderr: `${line}\n`,
        });
      }
      expect(logLines(host.sudoLog)).toEqual([]);
      expect(scratchEntries(host)).toEqual([]);
    });
  }, 60_000);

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
