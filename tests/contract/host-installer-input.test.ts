import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  createFixtureReleaseDir,
  createRawTarGz,
  currentUidString,
  runHostInstaller,
  sha256Hex,
  stubCodesignEnv,
  testInstallArgs,
  withInstallerTemp,
} from "../support/host-installer-fixtures.ts";
import {
  assertRefused,
  stageOffline,
} from "../support/host-installer-linux-fixtures.ts";

function stageAdhocArgs(
  version: string,
  fromDir: string,
  outDir: string,
  sha256: string,
): string[] {
  return [
    ...stageOffline(version, fromDir, outDir, sha256),
    "--allow-adhoc-for-tests",
  ];
}

describe("host-installer input refusals", () => {
  test("stage refuses a tar entry whose name joins two allowed names with a space", () => {
    withInstallerTemp("ac-73-tar-joined-", (root) => {
      const env = stubCodesignEnv(join(root, "stub-bin"));
      const archiveName = "agent-credentials-v1.0.0-darwin-arm64.tar.gz";
      const content = Buffer.from("#!/bin/sh\necho bin\n");
      const bytes = createRawTarGz(
        [
          "credentials",
          "credentials credentials-bin",
          "credentials-provisioner",
          "host-installer.sh",
        ].map((name) => ({ name, typeflag: "0" as const, content })),
      );
      const digest = sha256Hex(bytes);
      const caseDir = join(root, "joined");
      mkdirSync(caseDir);
      writeFileSync(join(caseDir, archiveName), bytes);
      writeFileSync(
        join(caseDir, "SHA256SUMS.txt"),
        `${digest}  ${archiveName}\n`,
      );
      writeFileSync(join(caseDir, "host-installer.sh"), "#!/bin/sh\n");
      const res = runHostInstaller(
        stageAdhocArgs("v1.0.0", caseDir, join(root, "out"), digest),
        { env },
      );
      assertRefused(res, "joined", "Bad entry: credentials credentials-bin.");
      expect(res.stdout).not.toContain("Verified");
    });
  }, 30_000);

  for (const flag of ["--out-dir", "--prefix"] as const) {
    test(`refuses a newline in ${flag} with its cause and Repair before journaling, and touches no file outside it`, () => {
      withInstallerTemp("ac-73-newline-", (root) => {
        const env = stubCodesignEnv(join(root, "stub-bin"));
        const srcDir = join(root, "src");
        const release = createFixtureReleaseDir(srcDir, "1.2.3");
        const bystander = join(root, "release");
        writeFileSync(bystander, "keep");
        const splitPath = `${bystander}\nstage`;
        const args =
          flag === "--out-dir"
            ? stageAdhocArgs("v1.2.3", srcDir, splitPath, release.sha256)
            : testInstallArgs(
                "1.2.3",
                release.sha256,
                srcDir,
                splitPath,
                currentUidString(),
              );
        const res = runHostInstaller(args, { env });
        assertRefused(res, flag, `Control character in ${flag}.`);
        expect(readFileSync(bystander, "utf8")).toBe("keep");
        expect(existsSync(splitPath)).toBe(false);
      });
    }, 30_000);
  }
});
