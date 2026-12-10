import { describe, expect, test } from "bun:test";
import {
  mkdirSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runBuildRelease } from "../../scripts/build-release.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");

describe("build:release output folder guards", () => {
  test("build:release fails closed when out-dir parent is a regular file", async () => {
    const root = testFolder("ac6-out-dir-file-");
    try {
      const blockingFile = join(root, "not-a-folder");
      writeFileSync(blockingFile, "occupied");
      const failed = await runBuildRelease(
        ["--out-dir", join(blockingFile, "out")],
        repoRoot,
        "linux",
      );
      expect(failed.ok).toBe(false);
      if (!failed.ok) {
        expect(failed.code).toBe("build-failed");
        expect(failed.message).toContain("Repair:");
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
  test.skipIf(process.platform !== "darwin")(
    "build:release keeps the build failure and the folder when an output path is a folder",
    async () => {
      const root = testFolder("ac-74-out-folder-");
      try {
        mkdirSync(join(root, "src", "builds"), { recursive: true });
        writeFileSync(
          join(root, "src", "builds", "release.ts"),
          'console.log("release");\n',
        );
        symlinkSync(join(repoRoot, "native"), join(root, "native"));
        const outputNames = [
          "credentials-bin",
          "credentials",
          "credentials-provisioner",
        ];
        for (const outputName of outputNames) {
          const outDir = join(root, `out-${outputName}`);
          const blockingFolder = join(outDir, outputName);
          mkdirSync(blockingFolder, { recursive: true });
          const failed = await runBuildRelease(
            ["--out-dir", outDir],
            root,
            "darwin",
          );
          expect(failed.ok, outputName).toBe(false);
          if (!failed.ok) {
            expect(failed.code, outputName).toBe("build-failed");
            expect(failed.message, outputName).toContain(
              `Output path ${blockingFolder} exists and is not a regular file. Repair:`,
            );
          }
          expect(readdirSync(outDir), outputName).toEqual([outputName]);
          expect(readdirSync(blockingFolder), outputName).toEqual([]);
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    },
    60_000,
  );
});
