import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  createFixtureReleaseDir,
  currentUidString,
  runHostInstaller,
  stubCodesignEnv,
  testCheckArgs,
  testInstallArgs,
  testStageArgs,
  withInstallerTemp,
  writeStubGh,
  writeStubId,
  writeStubUnameDarwin,
} from "../support/host-installer-fixtures.ts";

function stageOfflineArgs(
  version: string,
  fromDir: string,
  outDir: string,
  sha256: string,
): string[] {
  return testStageArgs(version, outDir, [
    "--from-dir",
    fromDir,
    "--skip-attestation",
    "--sha256",
    sha256,
    "--allow-adhoc-for-tests",
  ]);
}

const privateOutDirRepair = 'Repair: pass --out-dir "$(mktemp -d)".';

type OutDirCase = {
  readonly label: string;
  readonly arrange: (root: string) => {
    readonly outDir: string;
    readonly refusal?: string;
    readonly otherUid?: boolean;
  };
};

function privateFolder(path: string, mode = 0o700): string {
  mkdirSync(path, { recursive: true });
  chmodSync(path, mode);
  return path;
}

const outDirRefusalFor = (outDir: string): string =>
  `Out-dir must be a caller-owned directory, not a symlink, and not group- or world-writable: ${outDir}.`;

const outDirCases: readonly OutDirCase[] = [
  {
    label: "group-writable",
    arrange: (root) => {
      const outDir = privateFolder(join(root, "out"), 0o770);
      return {
        outDir,
        refusal: outDirRefusalFor(outDir),
      };
    },
  },
  {
    label: "world-writable",
    arrange: (root) => {
      const outDir = privateFolder(join(root, "out"), 0o707);
      return {
        outDir,
        refusal: outDirRefusalFor(outDir),
      };
    },
  },
  {
    label: "symlink",
    arrange: (root) => {
      const outDir = join(root, "out");
      symlinkSync(privateFolder(join(root, "target")), outDir);
      return {
        outDir,
        refusal: outDirRefusalFor(outDir),
      };
    },
  },
  {
    label: "owned by another uid",
    arrange: (root) => {
      const outDir = privateFolder(join(root, "out"));
      return {
        outDir,
        otherUid: true,
        refusal: outDirRefusalFor(outDir),
      };
    },
  },
  ...(
    [
      ["group can write", 0o775],
      ["world can write", 0o707],
    ] as const
  ).map(
    ([parentLabel, parentMode]): OutDirCase => ({
      label: `under a parent the ${parentLabel}`,
      arrange: (root) => {
        const parent = privateFolder(join(root, "shared"), parentMode);
        return {
          outDir: join(parent, "out"),
          refusal: `Out-dir parent writable by others: ${parent}.`,
        };
      },
    }),
  ),
  {
    label: "fresh under the private test folder",
    arrange: (root) => ({ outDir: join(root, "fresh", "out") }),
  },
  {
    label: "fresh under a sticky shared parent",
    arrange: (root) => ({
      outDir: join(privateFolder(join(root, "sticky"), 0o1777), "out"),
    }),
  },
];

describe("host-installer artifact and destination paths", () => {
  test("stage refuses an out-dir another user could replace, and creates a fresh one private", () => {
    for (const outDirCase of outDirCases) {
      withInstallerTemp("ac-74-out-dir-", (root) => {
        const stubBin = join(root, "stub-bin");
        const env = stubCodesignEnv(stubBin);
        const arranged = outDirCase.arrange(root);
        if (arranged.otherUid === true) {
          writeStubId(stubBin, String(Number(currentUidString()) + 1));
        }
        const srcDir = join(root, "src");
        const release = createFixtureReleaseDir(srcDir, "1.2.3");
        const res = runHostInstaller(
          stageOfflineArgs("v1.2.3", srcDir, arranged.outDir, release.sha256),
          { env },
        );
        const label = outDirCase.label;
        const staged = join(arranged.outDir, "host-installer.sh");
        if (arranged.refusal === undefined) {
          expect(res.exitCode, `${label}: ${res.stderr}`).toBe(0);
          expect(statSync(arranged.outDir).mode & 0o7777, label).toBe(0o700);
          expect(readFileSync(staged, "utf8"), label).toBe(
            "#!/bin/sh\necho host-installer-1.2.3\n",
          );
          return;
        }
        expect(res.exitCode, label).not.toBe(0);
        expect(res.stderr, label).toContain(
          `${arranged.refusal} ${privateOutDirRepair}`,
        );
        expect(existsSync(staged), label).toBe(false);
      });
    }
  }, 30_000);

  test("stage replaces a read-only installer already in the out-dir, copied from the from-dir or downloaded, through a fresh file", () => {
    for (const readOnlyIn of ["out-dir", "from-dir", "download"] as const) {
      withInstallerTemp("ac-74-read-only-", (root) => {
        const stubBin = join(root, "stub-bin");
        const env = stubCodesignEnv(stubBin);
        const srcDir = join(root, "src");
        const outDir = privateFolder(join(root, "out"));
        const release = createFixtureReleaseDir(srcDir, "1.2.3");
        const readOnly = join(
          readOnlyIn === "out-dir" ? outDir : srcDir,
          "host-installer.sh",
        );
        if (readOnlyIn === "out-dir") writeFileSync(readOnly, "stale\n");
        chmodSync(readOnly, 0o444);
        if (readOnlyIn === "download") {
          writeStubGh(stubBin, join(root, "gh.log"), 0, srcDir);
        }
        const args =
          readOnlyIn === "download"
            ? testStageArgs("v1.2.3", outDir, [
                "--skip-attestation",
                "--sha256",
                release.sha256,
                "--allow-adhoc-for-tests",
              ])
            : stageOfflineArgs("v1.2.3", srcDir, outDir, release.sha256);
        const res = runHostInstaller(args, { env });
        expect(res.exitCode, `${readOnlyIn}: ${res.stderr}`).toBe(0);
        expect(
          readFileSync(join(outDir, "host-installer.sh"), "utf8"),
          readOnlyIn,
        ).toBe("#!/bin/sh\necho host-installer-1.2.3\n");
        expect(readdirSync(outDir).sort(), readOnlyIn).toEqual(
          ["SHA256SUMS.txt", release.archiveName, "host-installer.sh"].sort(),
        );
      });
    }
  }, 30_000);

  test("stage, install and check verify each artifact at its own path when the temp folder and prefix names hold a colon", () => {
    withInstallerTemp("ac-74-colon-", (root) => {
      const colonTemp = join(root, "tmp:dir");
      mkdirSync(colonTemp);
      writeStubUnameDarwin(join(root, "stub-bin"));
      const env = stubCodesignEnv(join(root, "stub-bin"), {
        TMPDIR: colonTemp,
      });
      const uid = currentUidString();
      const srcDir = join(root, "src");
      const prefix = join(root, "pre:fix");
      const release = createFixtureReleaseDir(srcDir, "1.2.3");
      for (const args of [
        stageOfflineArgs("v1.2.3", srcDir, join(root, "out"), release.sha256),
        testInstallArgs("1.2.3", release.sha256, srcDir, prefix, uid),
        testCheckArgs(prefix, uid),
      ]) {
        const res = runHostInstaller(args, { env });
        expect(res.exitCode, `${args[0] ?? ""}: ${res.stderr}`).toBe(0);
      }
    });
  });

  test("stage prints an install command that runs the installer from the verified archive", () => {
    withInstallerTemp("ac-74-stage-installer-", (root) => {
      const env = stubCodesignEnv(join(root, "stub-bin"));
      const srcDir = join(root, "src");
      const outDir = join(root, "out");
      const release = createFixtureReleaseDir(srcDir, "1.2.3");
      writeFileSync(
        join(srcDir, "host-installer.sh"),
        "#!/bin/sh\necho stale-standalone-installer\n",
      );
      const staged = runHostInstaller(
        stageOfflineArgs("v1.2.3", srcDir, outDir, release.sha256),
        { env },
      );
      expect(staged.exitCode, staged.stderr).toBe(0);
      expect(staged.stdout).toContain(
        `sudo sh ${join(outDir, "host-installer.sh")} install --version v1.2.3 --sha256 ${release.sha256} --from-dir ${outDir}`,
      );
      expect(readFileSync(join(outDir, "host-installer.sh"), "utf8")).toBe(
        "#!/bin/sh\necho host-installer-1.2.3\n",
      );
    });
  });

  test("install refuses every destination that exists and is not a regular file before moving any artifact", () => {
    withInstallerTemp("ac-74-dest-kind-", (root) => {
      const env = stubCodesignEnv(join(root, "stub-bin"));
      const uid = currentUidString();
      const srcDir = join(root, "src");
      const release = createFixtureReleaseDir(srcDir, "1.2.3");
      const destinations: readonly (readonly string[])[] = [
        ["bin", "credentials"],
        ["libexec", "agent-credentials", "credentials-bin"],
        ["libexec", "agent-credentials", "credentials-provisioner"],
        ["libexec", "agent-credentials", "host-installer.sh"],
      ];
      for (const segments of destinations) {
        const prefix = join(root, `prefix-${segments.join("-")}`);
        const blocked = join(prefix, ...segments);
        mkdirSync(blocked, { recursive: true });
        const res = runHostInstaller(
          testInstallArgs("1.2.3", release.sha256, srcDir, prefix, uid),
          { env },
        );
        expect(res.exitCode, blocked).not.toBe(0);
        expect(res.stderr, blocked).toContain(
          `Not a regular file: ${blocked}. Repair:`,
        );
        expect(readdirSync(blocked), blocked).toEqual([]);
        const others = destinations.filter((other) => other !== segments);
        for (const other of others) {
          expect(existsSync(join(prefix, ...other)), blocked).toBe(false);
        }
      }
    });
  });

  test("an install refusal's Repair stages into a fresh private folder and runs the install command stage prints, not the installed installer", () => {
    withInstallerTemp("ac-74-repair-installer-", (root) => {
      const env = stubCodesignEnv(join(root, "stub-bin"));
      const srcDir = join(root, "src");
      createFixtureReleaseDir(srcDir, "1.2.3");
      const res = runHostInstaller(
        testInstallArgs(
          "1.2.3",
          "0".repeat(64),
          srcDir,
          join(root, "prefix"),
          currentUidString(),
        ),
        { env },
      );
      expect(res.exitCode).not.toBe(0);
      expect(res.stderr).toContain(
        'TOCTOU mismatch. Repair: host-installer.sh stage --version v1.2.3 --out-dir "$(mktemp -d)", then run the install command it prints.\n',
      );
      expect(res.stderr).not.toContain("ac-stage");
      expect(res.stderr).not.toContain(
        join("/", "usr", "local", "libexec", "agent-credentials"),
      );
    });
  }, 30_000);
});
