import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { openSsfC17Flags } from "../../scripts/check-native.ts";
import {
  assertSecretAbsent,
  createDarwinProvisionerWorkspace,
  type DarwinProvisionerWorkspace,
  destroyDarwinProvisionerWorkspace,
  runProvisionerCommand,
} from "../support/keychain-provisioner-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const provisionerSourcePath = join(
  repoRoot,
  "native",
  "keychain-provisioner.c",
);
const rootChainSourcePath = join(repoRoot, "native", "root-chain.c");
const provisionerOptions = [
  "--service",
  "--account",
  "--launcher",
  "--keychain",
] as const;

const launchFailureHarnessSource = `#include "root-chain.h"
#include <errno.h>
#include <stdint.h>

int failing_execve(const char *path, char *const argv[], char *const envp[]);
int failing_executable_path(char *buffer, uint32_t *size);

int failing_execve(const char *path, char *const argv[], char *const envp[]) {
  (void)path;
  (void)argv;
  (void)envp;
  errno = ENOENT;
  return -1;
}

int failing_executable_path(char *buffer, uint32_t *size) {
  (void)buffer;
  (void)size;
  return -1;
}

int main(int argc, char **argv) {
  (void)argc;
  root_chain_launch_safe_env(argv, "credentials-provisioner");
  return 0;
}
`;

describe.if(process.platform === "darwin")(
  "macOS keychain provisioner refusals keep the existing credential",
  () => {
    let ws: DarwinProvisionerWorkspace | undefined;

    function requireWs(): DarwinProvisionerWorkspace {
      if (ws === undefined) throw new Error("darwin workspace not initialized");
      return ws;
    }

    function provisionerArgs(
      env: DarwinProvisionerWorkspace,
      account: string,
    ): string[] {
      return [
        "--service",
        "ac74.fix2.refusal",
        "--account",
        account,
        "--launcher",
        env.launcherReaderBin,
        "--keychain",
        env.keychainPath,
      ];
    }

    beforeAll(() => {
      ws = createDarwinProvisionerWorkspace({
        root: testFolder("ac-74-"),
        rootChainSourcePath,
        provisionerSourcePath,
      });
    });

    afterAll(() => {
      destroyDarwinProvisionerWorkspace(ws);
    });

    test("names a closed standard descriptor and its Repair before reading the secret", () => {
      const env = requireWs();
      const closedCases: readonly {
        readonly redirect: string;
        readonly stderrVisible: boolean;
      }[] = [
        { redirect: "<&-", stderrVisible: true },
        { redirect: ">&-", stderrVisible: true },
        { redirect: "2>&-", stderrVisible: false },
      ];
      for (const item of closedCases) {
        const res = runProvisionerCommand(
          [
            "/bin/sh",
            "-c",
            `exec "$@" ${item.redirect}`,
            "sh",
            env.provisionerBin,
            ...provisionerArgs(env, "closed-fd"),
          ],
          env.root,
        );
        expect(res.exitCode, item.redirect).toBe(3);
        if (item.stderrVisible) {
          expect(res.stderr, item.redirect).toContain(
            "stdin, stdout or stderr is closed.",
          );
          expect(res.stderr, item.redirect).toContain("Repair:");
        } else {
          expect(res.stderr, item.redirect).toBe("");
        }
      }
    });

    test("refuses every option whose value is another option", () => {
      const env = requireWs();
      const validValues: Readonly<
        Record<(typeof provisionerOptions)[number], string>
      > = {
        "--service": "ac74.fix2.option",
        "--account": "option-value",
        "--launcher": env.launcherReaderBin,
        "--keychain": env.keychainPath,
      };
      let checked = 0;
      for (const option of provisionerOptions) {
        for (const valueOption of provisionerOptions) {
          const args = provisionerOptions.flatMap((name) => [
            name,
            name === option ? valueOption : validValues[name],
          ]);
          const res = runProvisionerCommand(
            [env.provisionerBin, ...args],
            env.root,
            "OPTION_VALUE_SECRET_NEVER_LEAK",
          );
          const label = `${option} ${valueOption}`;
          expect(res.exitCode, label).toBe(2);
          expect(res.stderr, label).toContain(
            "option value is another option.",
          );
          expect(res.stderr, label).toContain("Repair:");
          assertSecretAbsent(
            `${res.stdout}${res.stderr}`,
            "OPTION_VALUE_SECRET_NEVER_LEAK",
            label,
          );
          checked += 1;
        }
      }
      expect(checked).toBe(16);
    });

    test("refuses a FIFO keychain or launcher without waiting for a writer", () => {
      const env = requireWs();
      const fifoPath = join(env.root, "no-writer.fifo");
      expect(runProvisionerCommand(["mkfifo", fifoPath], env.root)).toEqual({
        exitCode: 0,
        stdout: "",
        stderr: "",
      });
      const fifoCases: readonly {
        readonly option: "--keychain" | "--launcher";
        readonly cause: string;
      }[] = [
        { option: "--keychain", cause: "is not a regular file" },
        { option: "--launcher", cause: "launcher binary failed root-chain" },
      ];
      for (const item of fifoCases) {
        const args = provisionerArgs(env, "fifo");
        args[args.indexOf(item.option) + 1] = fifoPath;
        const res = runProvisionerCommand(
          [env.provisionerBin, ...args],
          env.root,
          "FIFO_SECRET_NEVER_LEAK",
        );
        expect(res.exitCode, item.option).toBe(3);
        expect(res.stderr, item.option).toContain(item.cause);
        expect(res.stderr, item.option).toContain("Repair:");
      }
    });

    test("writes the item to the keychain file it checked when --keychain is relative or reached through a linked folder", () => {
      const env = requireWs();
      const linkedFolder = join(env.root, "linked-folder");
      symlinkSync(env.root, linkedFolder);
      const finalLink = join(env.root, "final-link.keychain-db");
      symlinkSync(env.keychainPath, finalLink);
      const keychainForms: readonly string[] = [
        "isolated.keychain-db",
        join("linked-folder", "isolated.keychain-db"),
        join(linkedFolder, "isolated.keychain-db"),
      ];
      for (const [index, keychainArg] of keychainForms.entries()) {
        const account = `canonical-${String(index)}`;
        const secret = `CANONICAL_SECRET_${String(index)}`;
        const args = provisionerArgs(env, account);
        args[args.indexOf("--keychain") + 1] = keychainArg;
        const res = runProvisionerCommand(
          [env.provisionerBin, ...args],
          env.root,
          secret,
        );
        expect(res, keychainArg).toEqual({
          exitCode: 0,
          stdout: "",
          stderr: "",
        });
        expect(
          runProvisionerCommand(
            [
              env.launcherReaderBin,
              "read-value",
              env.keychainPath,
              "ac74.fix2.refusal",
              account,
              "unused",
            ],
            env.root,
          ),
          keychainArg,
        ).toMatchObject({ exitCode: 0, stdout: `${secret}\n` });
      }

      const args = provisionerArgs(env, "final-link");
      args[args.indexOf("--keychain") + 1] = finalLink;
      const linked = runProvisionerCommand(
        [env.provisionerBin, ...args],
        env.root,
        "FINAL_LINK_SECRET",
      );
      expect(linked.exitCode).toBe(3);
      expect(linked.stderr).toContain("is not a regular file");
    });

    test("keeps the existing item when building the replacement fails", () => {
      const env = requireWs();
      const invalidUtf8Account = '"$(printf "\\377")"';
      const security = (command: string): number =>
        runProvisionerCommand(
          [
            "/bin/sh",
            "-c",
            `security ${command} -s ac74.fix2.keep -a ${invalidUtf8Account} "$0"`,
            env.keychainPath,
          ],
          env.root,
        ).exitCode;
      expect(security("add-generic-password -w ORIGINAL_KEEP_SECRET")).toBe(0);
      expect(security("find-generic-password")).toBe(0);

      const res = runProvisionerCommand(
        [
          "/bin/sh",
          "-c",
          `exec "$0" --service ac74.fix2.keep --account ${invalidUtf8Account} --launcher "$1" --keychain "$2"`,
          env.provisionerBin,
          env.launcherReaderBin,
          env.keychainPath,
        ],
        env.root,
        "REPLACEMENT_SECRET_NEVER_LEAK",
      );
      expect(res.exitCode).toBe(3);
      expect(res.stderr).toContain("failed to encode service or account");
      expect(res.stderr).toContain("Repair:");
      expect(security("find-generic-password")).toBe(0);
    });

    test("names a Repair when the executable path or the environment scrub fails", () => {
      const env = requireWs();
      const harnessPath = join(env.root, "launch-failure-harness.c");
      writeFileSync(harnessPath, launchFailureHarnessSource);
      const failures: readonly {
        readonly define: string;
        readonly cause: string;
      }[] = [
        {
          define: "-D_NSGetExecutablePath=failing_executable_path",
          cause: "failed to resolve executable path.",
        },
        {
          define: "-Dexecve=failing_execve",
          cause: "failed to clear environment.",
        },
      ];
      for (const [index, item] of failures.entries()) {
        const binPath = join(env.root, `launch-failure-${String(index)}`);
        expect(
          runProvisionerCommand(
            [
              "clang",
              ...openSsfC17Flags,
              item.define,
              `-I${join(repoRoot, "native")}`,
              rootChainSourcePath,
              harnessPath,
              "-o",
              binPath,
            ],
            env.root,
          ).exitCode,
          item.define,
        ).toBe(0);
        const res = runProvisionerCommand([binPath], env.root);
        expect(res.exitCode, item.define).toBe(3);
        expect(res.stderr, item.define).toContain(item.cause);
        expect(res.stderr, item.define).toContain(
          "Repair: reinstall credentials-provisioner",
        );
      }
    });
  },
);
