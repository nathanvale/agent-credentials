import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, realpathSync, rmSync } from "node:fs";
import { join } from "node:path";
import {
  createDarwinProvisionerWorkspace,
  destroyDarwinProvisionerWorkspace,
} from "../support/keychain-provisioner-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const rootChainSourcePath = join(repoRoot, "native", "root-chain.c");

function thrownMessage(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
  return "";
}

function userKeychainSearchList(): string {
  const listed = Bun.spawnSync(["security", "list-keychains", "-d", "user"], {
    env: { ...process.env },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 15_000,
  });
  return listed.stdout.toString();
}

describe.if(process.platform === "darwin")(
  "macOS keychain provisioner workspace cleans up its keychains",
  () => {
    test("a failed workspace setup leaves no keychain, keychain search-list entry or folder behind", () => {
      const root = realpathSync(testFolder("ac-74-setup-fail-"));
      try {
        const failure = thrownMessage(() =>
          createDarwinProvisionerWorkspace({
            root,
            rootChainSourcePath,
            provisionerSourcePath: join(root, "missing-provisioner.c"),
          }),
        );
        expect(failure).toContain("clang failed");
        expect(existsSync(root)).toBe(false);
        expect(userKeychainSearchList()).not.toContain(root);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    test("a failed keychain deletion is reported with its path and a Repair after the folder is removed", () => {
      const root = testFolder("ac-74-teardown-fail-");
      try {
        const notAKeychain = join(root, "folder.keychain-db");
        mkdirSync(notAKeychain);
        const unused = join(root, "unused");
        const failure = thrownMessage(() =>
          destroyDarwinProvisionerWorkspace({
            root,
            keychainPath: notAKeychain,
            lockedKeychainPath: join(root, "absent.keychain-db"),
            provisionerBin: unused,
            asanProvisionerBin: unused,
            rootUidProvisionerBin: unused,
            launcherReaderBin: unused,
            rogueReaderBin: unused,
            uid: 0,
          }),
        );
        expect(failure).toContain(
          `security delete-keychain ${notAKeychain} failed`,
        );
        expect(failure).toContain(
          `Repair: run security delete-keychain ${notAKeychain}`,
        );
        expect(existsSync(root)).toBe(false);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  },
);
