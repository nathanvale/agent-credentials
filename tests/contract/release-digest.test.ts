import { describe, expect, test } from "bun:test";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { testFolder } from "../support/test-folder.ts";

const releaseWorkflowPath = join(
  import.meta.dir,
  "../../.github/workflows/release.yml",
);
const platforms = ["darwin-arm64", "linux-arm64", "linux-x64"] as const;

function publishMergeScript(): string {
  const yaml = readFileSync(releaseWorkflowPath, "utf8");
  const match =
    /node -e '\n([\s\S]*?)\n\s*' "\$ARTIFACTS_DIR" "\$STAGE_DIR"/.exec(yaml);
  expect(match, "publish merge script in release.yml").not.toBeNull();
  return match?.[1] ?? "";
}

function archiveName(platform: string): string {
  return `agent-credentials-v1.2.3-${platform}.tar.gz`;
}

function writeArtifact(root: string, platform: string, sums: string): void {
  const dir = join(root, "artifacts", `release-${platform}`);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, archiveName(platform)), `archive-${platform}`);
  writeFileSync(join(dir, "SHA256SUMS.txt"), sums);
}

function runMerge(root: string) {
  const stage = join(root, "stage");
  rmSync(stage, { recursive: true, force: true });
  mkdirSync(stage);
  const ran = Bun.spawnSync(
    [
      process.execPath,
      "-e",
      publishMergeScript(),
      join(root, "artifacts"),
      stage,
    ],
    { stdout: "pipe", stderr: "pipe", timeout: 30_000, killSignal: "SIGKILL" },
  );
  const stderr = ran.stderr.toString();
  const cause =
    stderr
      .split("\n")
      .find((line) => line.startsWith("error: "))
      ?.slice("error: ".length) ?? "";
  return { exitCode: ran.exitCode ?? 128, stderr, cause, stage };
}

function withDigestRoot(prefix: string, body: (root: string) => void): void {
  const root = testFolder(prefix);
  try {
    body(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const digestOf = (index: number) => String(index).repeat(64);

describe("release digest merge in the publish job", () => {
  test("merges one SHA256SUMS line per platform archive, sorted, and copies every archive", () => {
    withDigestRoot("ac-73-digest-ok-", (root) => {
      platforms.forEach((platform, index) => {
        writeArtifact(
          root,
          platform,
          `${digestOf(index)}  ${archiveName(platform)}\n`,
        );
      });
      const res = runMerge(root);
      expect(res.exitCode, res.stderr).toBe(0);
      expect(readFileSync(join(res.stage, "SHA256SUMS.txt"), "utf8")).toBe(
        platforms
          .map(
            (platform, index) =>
              `${digestOf(index)}  ${archiveName(platform)}\n`,
          )
          .join(""),
      );
      for (const platform of platforms) {
        expect(
          existsSync(join(res.stage, archiveName(platform))),
          platform,
        ).toBe(true);
      }
    });
  }, 30_000);

  test("refuses a malformed line and a duplicate entry with distinct causes and repairs", () => {
    withDigestRoot("ac-73-digest-refuse-", (root) => {
      const [darwin, linuxArm, linuxX64] = platforms;
      writeArtifact(root, darwin, `${digestOf(0)}  ${archiveName(darwin)}\n`);
      writeArtifact(
        root,
        linuxArm,
        `${digestOf(1)}  ${archiveName(linuxArm)}\n`,
      );
      writeArtifact(root, linuxX64, `not-a-digest  ${archiveName(linuxX64)}\n`);
      const malformed = runMerge(root);
      expect(malformed.exitCode).not.toBe(0);
      expect(malformed.cause, malformed.stderr).toBe(
        `Malformed SHA256SUMS.txt line: not-a-digest  ${archiveName(linuxX64)}. Repair: regenerate it with bun run release:archive.`,
      );

      writeArtifact(root, linuxX64, `${digestOf(2)}  ${archiveName(darwin)}\n`);
      const duplicate = runMerge(root);
      expect(duplicate.exitCode).not.toBe(0);
      expect(duplicate.cause, duplicate.stderr).toBe(
        `Duplicate checksum entry: ${archiveName(darwin)}. Repair: give each build job a distinct platform.`,
      );
    });
  }, 30_000);
});
