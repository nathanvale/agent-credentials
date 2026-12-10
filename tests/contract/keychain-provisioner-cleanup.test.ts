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

const searchListQuery = ["security", "list-keychains", "-d", "user"] as const;
const searchListByteLimit = 1_048_576;

function searchListFailure(
  listed: ReturnType<typeof Bun.spawnSync>,
  timeoutMs: number,
): string | undefined {
  if (listed.exitedDueToTimeout === true)
    return `timed out after ${String(timeoutMs)} ms`;
  if (listed.exitedDueToMaxBuffer === true)
    return `wrote more than ${String(searchListByteLimit)} bytes`;
  if (listed.signalCode !== null && listed.signalCode !== undefined)
    return `was stopped by ${listed.signalCode}`;
  if (listed.exitCode !== 0) return `exited ${String(listed.exitCode)}`;
  return undefined;
}

function userKeychainSearchList(
  options: { readonly query: readonly string[]; readonly timeoutMs: number } = {
    query: searchListQuery,
    timeoutMs: 15_000,
  },
): string {
  const listed = Bun.spawnSync([...options.query], {
    env: { ...process.env },
    stdout: "pipe",
    stderr: "pipe",
    timeout: options.timeoutMs,
    killSignal: "SIGKILL",
    maxBuffer: searchListByteLimit,
  });
  const failure = searchListFailure(listed, options.timeoutMs);
  if (failure === undefined) return listed.stdout.toString();
  const command = options.query.join(" ");
  const stderr = listed.stderr.toString().trim();
  const detail = stderr === "" ? "" : ` (${stderr})`;
  throw new Error(
    `${command} ${failure}${detail}, so the keychain search list is unknown. Repair: run ${command} by hand, fix what it reports, then rerun this test.`,
  );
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

describe("the keychain search-list reader refuses an unknown search list", () => {
  test("each failed query throws its cause and a Repair, and only a clean exit returns stdout", () => {
    const failedQueries = [
      {
        label: "non-zero exit",
        query: ["/bin/sh", "-c", "printf partial; exit 3"],
        cause: "exited 3",
        timeoutMs: 15_000,
      },
      {
        label: "signal",
        query: ["/bin/sh", "-c", "printf partial; kill -TERM $$"],
        cause: "was stopped by SIGTERM",
        timeoutMs: 15_000,
      },
      {
        label: "timeout",
        query: ["/bin/sh", "-c", "printf partial; exec sleep 5"],
        cause: "timed out after 200 ms",
        timeoutMs: 200,
      },
      {
        label: "truncated output",
        query: ["/bin/sh", "-c", "head -c 2000000 /dev/zero"],
        cause: "wrote more than 1048576 bytes",
        timeoutMs: 15_000,
      },
    ] as const;
    for (const failed of failedQueries) {
      const message = thrownMessage(() =>
        userKeychainSearchList({
          query: failed.query,
          timeoutMs: failed.timeoutMs,
        }),
      );
      expect(message, failed.label).toContain(
        `${failed.query.join(" ")} ${failed.cause}`,
      );
      expect(message, failed.label).toContain(
        "so the keychain search list is unknown. Repair:",
      );
    }
    expect(
      userKeychainSearchList({
        query: ["/bin/sh", "-c", "printf listed"],
        timeoutMs: 15_000,
      }),
    ).toBe("listed");
  }, 30_000);
});
