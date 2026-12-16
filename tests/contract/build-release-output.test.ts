import { describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runBuildRelease } from "../../scripts/build-release.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const outputNames = [
  "credentials-bin",
  "credentials",
  "credentials-provisioner",
] as const;

function writeEarlierOutputs(outDir: string): void {
  mkdirSync(outDir, { recursive: true });
  for (const outputName of outputNames) {
    writeFileSync(join(outDir, outputName), `earlier ${outputName}\n`);
  }
}

function writeReleaseEntrypoint(root: string, source: string): void {
  mkdirSync(join(root, "src", "builds"), { recursive: true });
  writeFileSync(join(root, "src", "builds", "release.ts"), source);
}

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

  test.skipIf(process.getuid?.() === 0)(
    "build:release returns build-failed naming the output path and the permission it needs when the out-dir cannot be searched",
    async () => {
      const root = testFolder("ac-74-out-search-");
      const outDir = join(root, "out");
      try {
        mkdirSync(outDir, { mode: 0o700 });
        chmodSync(outDir, 0o600);
        const failed = await runBuildRelease(
          ["--out-dir", outDir],
          repoRoot,
          "linux",
        );
        expect(failed).toMatchObject({ ok: false, code: "build-failed" });
        if (!failed.ok) {
          expect(failed.message).toContain(
            `Output path ${join(outDir, "credentials-bin")} cannot be inspected:`,
          );
          expect(failed.message).toContain(
            `It needs search and write permission on ${outDir}. Repair: run chmod u+wx ${outDir}, or pass another --out-dir, and rerun bun run build:release.`,
          );
        }
      } finally {
        chmodSync(outDir, 0o700);
        rmSync(root, { recursive: true, force: true });
      }
    },
    30_000,
  );

  test("a failed credentials-bin compile removes only the output it attempted and keeps the earlier launcher and provisioner", async () => {
    const root = testFolder("ac-74-attempted-");
    try {
      writeReleaseEntrypoint(root, "export const broken = ;\n");
      const outDir = join(root, "out");
      writeEarlierOutputs(outDir);
      const failed = await runBuildRelease(
        ["--out-dir", outDir],
        root,
        "darwin",
      );
      expect(failed).toMatchObject({ ok: false, code: "build-failed" });
      expect(readdirSync(outDir).sort()).toEqual([
        "credentials",
        "credentials-provisioner",
      ]);
      for (const outputName of ["credentials", "credentials-provisioner"]) {
        expect(readFileSync(join(outDir, outputName), "utf8")).toBe(
          `earlier ${outputName}\n`,
        );
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 30_000);

  test.skipIf(process.platform !== "darwin")(
    "a failed native build removes the outputs it attempted and keeps the ones it did not reach",
    async () => {
      const cases = [
        {
          label: "launcher",
          sources: [
            "root-chain.c",
            "root-chain.h",
            "keychain-path.c",
            "keychain-path.h",
            "keychain-provisioner.c",
          ],
          kept: ["credentials-provisioner"],
        },
        {
          label: "provisioner",
          sources: [
            "root-chain.c",
            "root-chain.h",
            "keychain-pipe-frame.c",
            "keychain-pipe-frame.h",
            "launch-plan-frame.c",
            "launch-plan-frame.h",
            "launch-ledger.c",
            "launch-ledger.h",
            "service-front.c",
            "service-front.h",
            "native-launcher.c",
          ],
          kept: [],
        },
      ] as const;
      for (const failingCase of cases) {
        const root = testFolder(`ac-74-attempted-${failingCase.label}-`);
        try {
          writeReleaseEntrypoint(root, 'console.log("release");\n');
          mkdirSync(join(root, "native"));
          for (const source of failingCase.sources) {
            symlinkSync(
              join(repoRoot, "native", source),
              join(root, "native", source),
            );
          }
          const outDir = join(root, "out");
          writeEarlierOutputs(outDir);
          const failed = await runBuildRelease(
            ["--out-dir", outDir],
            root,
            "darwin",
          );
          expect(failed, failingCase.label).toMatchObject({
            ok: false,
            code: "build-failed",
          });
          expect(readdirSync(outDir).sort(), failingCase.label).toEqual([
            ...failingCase.kept,
          ]);
        } finally {
          rmSync(root, { recursive: true, force: true });
        }
      }
    },
    30_000,
  );
});
