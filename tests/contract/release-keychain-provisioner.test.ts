import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const proofScriptPath = join(
  repoRoot,
  "scripts",
  "release-keychain-provisioner.sh",
);
const leakedValue = "READER_VALUE_NEVER_PRINTED";

type ReaderReply = { readonly exitCode: number; readonly stdout: string };

function writeStubReader(path: string, reply: ReaderReply): void {
  writeFileSync(
    path,
    `#!/bin/sh\nprintf '%s\\n' '${reply.stdout}'\nexit ${String(reply.exitCode)}\n`,
  );
  chmodSync(path, 0o755);
}

function runProof(
  args: readonly string[],
  env: Readonly<Record<string, string>>,
): { readonly exitCode: number; readonly stderr: string } {
  const ran = Bun.spawnSync(["bash", proofScriptPath, ...args], {
    cwd: repoRoot,
    env: { ...process.env, ...env },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 15_000,
  });
  if (ran.exitedDueToTimeout === true) {
    return {
      exitCode: 124,
      stderr: `release-keychain-provisioner.sh ${args.join(" ")} timed out after 15 s.`,
    };
  }
  return { exitCode: ran.exitCode ?? 128, stderr: ran.stderr.toString() };
}

describe("release keychain provisioner proof names each failed check", () => {
  test("each item-a denial check names the reader, the check and a Repair without printing reader output", () => {
    const root = testFolder("ac-74-proof-");
    try {
      const denied: ReaderReply = { exitCode: 1, stdout: "-25293" };
      const faults: readonly {
        readonly check: string;
        readonly bin: ReaderReply;
        readonly prov: ReaderReply;
      }[] = [
        {
          check: "bin-reader read of item-a exited 0, expected 1.",
          bin: { exitCode: 0, stdout: leakedValue },
          prov: denied,
        },
        {
          check: "bin-reader read of item-a did not return -25293.",
          bin: { exitCode: 1, stdout: leakedValue },
          prov: denied,
        },
        {
          check: "prov-reader read of item-a exited 0, expected 1.",
          bin: denied,
          prov: { exitCode: 0, stdout: leakedValue },
        },
        {
          check: "prov-reader read of item-a did not return -25293.",
          bin: denied,
          prov: { exitCode: 1, stdout: leakedValue },
        },
      ];
      for (const [index, fault] of faults.entries()) {
        const siblingTmp = join(root, `sibling-${String(index)}`);
        mkdirSync(siblingTmp);
        writeStubReader(join(siblingTmp, "bin-reader"), fault.bin);
        writeStubReader(join(siblingTmp, "prov-reader"), fault.prov);
        const res = runProof(["verify", "-25293"], {
          SIBLING_TMP: siblingTmp,
          SIBLING_KC: join(siblingTmp, "unused.keychain-db"),
        });
        expect(res.exitCode, fault.check).toBe(1);
        expect(res.stderr, fault.check).toContain(fault.check);
        expect(res.stderr, fault.check).toContain("Repair:");
        expect(res.stderr, fault.check).not.toContain(leakedValue);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("a missing archive checksum and an unknown mode name their cause and a Repair", () => {
    const root = testFolder("ac-74-proof-setup-");
    try {
      const distDir = join(root, "dist");
      mkdirSync(distDir);
      writeFileSync(
        join(distDir, "agent-credentials-v1.2.3-darwin-arm64.tar.gz"),
        "archive",
      );
      writeFileSync(join(distDir, "SHA256SUMS.txt"), "");
      const setup = runProof(["setup"], {
        SIBLING_TMP: join(root, "sibling"),
        RELEASE_VERSION: "1.2.3",
        DIST_DIR: distDir,
      });
      expect(setup.exitCode).toBe(1);
      expect(setup.stderr).toContain(
        "SHA256SUMS.txt has no digest for agent-credentials-v1.2.3-darwin-arm64.tar.gz.",
      );
      expect(setup.stderr).toContain("Repair:");

      const usage = runProof([], {});
      expect(usage.exitCode).toBe(2);
      expect(usage.stderr).toContain("Repair:");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
