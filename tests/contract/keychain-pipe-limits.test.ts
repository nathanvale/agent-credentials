import { describe, expect, test } from "bun:test";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  buildKeychainPipe,
  type KeychainPipeCommand,
  keychainPipeCommandLimits,
  readKeychainPipeCommand,
} from "../../src/adapters/keychain-pipe.ts";
import { secretBindingLimit } from "../../src/shared/credential-policy.ts";
import { openSsfC17Flags } from "../../scripts/check-native.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "..", "..");
const cCompiler = Bun.which("clang") ?? Bun.which("cc") ?? Bun.which("gcc");

function readDefineU32(filePath: string, macroName: string): number {
  const source = readFileSync(filePath, "utf8");
  const pattern = new RegExp(`#define\\s+${macroName}\\s+(\\d+)U?\\b`);
  const match = pattern.exec(source);
  if (match?.[1] === undefined) {
    throw new Error(`Missing C macro ${macroName} in ${filePath}.`);
  }
  return Number.parseInt(match[1], 10);
}

function buildPipeDouble(options: { readonly command: KeychainPipeCommand }) {
  const greeting = Buffer.from("ACLP0001", "ascii");
  let readQueue = Buffer.from(greeting);
  let sentFrames = 0;

  const pipe = buildKeychainPipe({
    platform: "darwin",
    fd: 3,
    command: options.command,
    isSocketFd: () => true,
    readFd: (_fd, buffer, offset, length) => {
      if (readQueue.length === 0) return Promise.resolve(0);
      const take = Math.min(length, readQueue.length);
      readQueue.copy(buffer, offset, 0, take);
      readQueue = readQueue.subarray(take);
      return Promise.resolve(take);
    },
    writeFd: (_fd, buffer, offset, length) => {
      sentFrames += 1;
      const op = buffer[offset];
      if (op === 0x01 || op === 0x04) {
        const body = Buffer.from("ok", "utf8");
        const reply = Buffer.alloc(5 + body.length);
        reply.writeUInt8(0x00, 0);
        reply.writeUInt32BE(body.length, 1);
        body.copy(reply, 5);
        readQueue = Buffer.concat([readQueue, reply]);
      } else if (op === 0x02) {
        const reply = Buffer.alloc(5);
        reply.writeUInt8(0x00, 0);
        reply.writeUInt32BE(0, 1);
        readQueue = Buffer.concat([readQueue, reply]);
      }
      return Promise.resolve(length);
    },
    closeFd: () => {},
  });

  return { pipe, sentFrames: () => sentFrames };
}

describe("keychain pipe route budgets contract", () => {
  test("pins TypeScript limits directly to KEYCHAIN_PIPE_*_LIMIT and SECRET_COUNT_LIMIT in C headers", () => {
    const pipeHeader = join(repoRoot, "native", "keychain-pipe-frame.h");
    const launchPlanSource = join(repoRoot, "native", "launch-plan-frame.c");

    const cExecLimit = readDefineU32(pipeHeader, "KEYCHAIN_PIPE_EXEC_LIMIT");
    const cServiceLaunchLimit = readDefineU32(
      pipeHeader,
      "KEYCHAIN_PIPE_SERVICE_LAUNCH_LIMIT",
    );
    const cSshLimit = readDefineU32(
      join(repoRoot, "native", "keychain-pipe-frame.c"),
      "KEYCHAIN_PIPE_SSH_LIMIT",
    );
    const cTokenLimit = readDefineU32(pipeHeader, "KEYCHAIN_PIPE_TOKEN_LIMIT");
    const cReadinessTokenLimit = readDefineU32(
      pipeHeader,
      "KEYCHAIN_PIPE_READINESS_TOKEN_LIMIT",
    );
    const cReadinessLimit = readDefineU32(
      pipeHeader,
      "KEYCHAIN_PIPE_READINESS_LIMIT",
    );
    const cSecretCountLimit = readDefineU32(
      launchPlanSource,
      "SECRET_COUNT_LIMIT",
    );

    expect(secretBindingLimit).toBe(8);
    expect(cExecLimit).toBe(secretBindingLimit);
    expect(cServiceLaunchLimit).toBe(secretBindingLimit);
    expect(cSecretCountLimit).toBe(secretBindingLimit);
    expect(cSshLimit).toBe(1);

    expect(cExecLimit).toBe(keychainPipeCommandLimits.exec.readLimit);
    expect(cTokenLimit).toBe(keychainPipeCommandLimits.exec.tokenLimit);
    expect(keychainPipeCommandLimits.exec.readinessLimit).toBe(0);
    expect(keychainPipeCommandLimits.exec.allowLaunchPlan).toBe(false);

    expect(cServiceLaunchLimit).toBe(
      keychainPipeCommandLimits["service-launch"].readLimit,
    );
    expect(cTokenLimit).toBe(
      keychainPipeCommandLimits["service-launch"].tokenLimit,
    );
    expect(keychainPipeCommandLimits["service-launch"].readinessLimit).toBe(0);
    expect(keychainPipeCommandLimits["service-launch"].allowLaunchPlan).toBe(
      true,
    );

    expect(cSshLimit).toBe(keychainPipeCommandLimits.ssh.readLimit);
    expect(keychainPipeCommandLimits.ssh.tokenLimit).toBe(1);
    expect(keychainPipeCommandLimits.ssh.readinessLimit).toBe(0);
    expect(keychainPipeCommandLimits.ssh.allowLaunchPlan).toBe(false);
    expect(keychainPipeCommandLimits.readiness.readLimit).toBe(0);
    expect(cReadinessTokenLimit).toBe(
      keychainPipeCommandLimits.readiness.tokenLimit,
    );
    expect(cReadinessLimit).toBe(
      keychainPipeCommandLimits.readiness.readinessLimit,
    );
    expect(keychainPipeCommandLimits.readiness.allowLaunchPlan).toBe(false);
  });

  test("TypeScript keychain pipe enforces 8 vs 9 value reads on exec/service-launch and refuses value reads on check/plan/status/install", async () => {
    for (const command of ["exec", "service-launch"] as const) {
      const { pipe } = buildPipeDouble({ command });
      for (let index = 0; index < 8; index += 1) {
        const read = await pipe.readSecret({
          service: "svc",
          account: `acct-${String(index)}`,
          timeoutMilliseconds: 1_000,
          maxBytes: 64,
        });
        expect(read).toEqual({ kind: "secret", value: "ok" });
      }
      const ninth = await pipe.readSecret({
        service: "svc",
        account: "acct-8",
        timeoutMilliseconds: 1_000,
        maxBytes: 64,
      });
      expect(ninth).toEqual({
        kind: "unavailable",
        reason: "keychain-pipe-budget-exceeded",
      });
    }

    for (const argv of [
      ["check", "--label", "a"],
      ["service", "plan", "--label", "a"],
      ["service", "status"],
      ["service", "install", "--label", "a"],
    ] as const) {
      const command = readKeychainPipeCommand(argv);
      expect(command).toBe("readiness");
      const { pipe, sentFrames } = buildPipeDouble({ command });
      const token = await pipe.readToken({
        service: "svc",
        account: "token",
        timeoutMilliseconds: 1_000,
        maxBytes: 64,
      });
      expect(token).toEqual({ kind: "secret", value: "ok" });
      const probe = await pipe.probeSecret({
        service: "svc",
        account: "item",
        timeoutMilliseconds: 1_000,
      });
      expect(probe).toEqual({ kind: "ready" });
      const framesBeforeValueRead = sentFrames();
      const valueRead = await pipe.readSecret({
        service: "svc",
        account: "item",
        timeoutMilliseconds: 1_000,
        maxBytes: 64,
      });
      expect(valueRead).toEqual({
        kind: "unavailable",
        reason: "keychain-pipe-budget-exceeded",
      });
      expect(sentFrames()).toBe(framesBeforeValueRead);
    }
  });

  test("readKeychainPipeCommand distinguishes every command including service subcommands", () => {
    expect(readKeychainPipeCommand(["exec", "--label", "a"])).toBe("exec");
    expect(readKeychainPipeCommand(["ssh", "--label", "a"])).toBe("ssh");
    expect(readKeychainPipeCommand(["check", "--label", "a"])).toBe(
      "readiness",
    );
    expect(readKeychainPipeCommand(["service", "launch", "--label", "a"])).toBe(
      "service-launch",
    );
    expect(readKeychainPipeCommand(["service", "plan", "--label", "a"])).toBe(
      "readiness",
    );
    expect(readKeychainPipeCommand(["service", "status"])).toBe("readiness");
    expect(
      readKeychainPipeCommand(["service", "install", "--label", "a"]),
    ).toBe("readiness");
    expect(readKeychainPipeCommand(["pending"])).toBe("none");
    expect(readKeychainPipeCommand(["--help"])).toBe("none");
  });

  test.skipIf(cCompiler === null)(
    "native C route classifier uses explicit command enum and distinguishes exec from service launch",
    () => {
      const cc = cCompiler;
      if (cc === null) return;
      const tempDir = testFolder("ac101-native-route-");
      try {
        const driverPath = join(tempDir, "driver.c");
        const binaryPath = join(tempDir, "driver");
        const driverSource = `
#include "keychain-pipe-frame.h"
#include <assert.h>
#include <stddef.h>

int main(void) {
  const char *exec_args[] = { "credentials", "exec", "--label", "a" };
  const char *ssh_args[] = { "credentials", "ssh", "--label", "a" };
  const char *check_args[] = { "credentials", "check", "--label", "a" };
  const char *launch_args[] = { "credentials", "service", "launch", "--label", "a" };
  const char *plan_args[] = { "credentials", "service", "plan", "--label", "a" };
  const char *status_args[] = { "credentials", "service", "status" };
  const char *install_args[] = { "credentials", "service", "install", "--label", "a" };
  const char *pending_args[] = { "credentials", "pending" };

  KeychainPipeLimits exec_l = keychain_pipe_command_limits(4, exec_args);
  assert(exec_l.command == KEYCHAIN_PIPE_COMMAND_EXEC);
  assert(exec_l.read_limit == KEYCHAIN_PIPE_EXEC_LIMIT);
  assert(exec_l.token_limit == KEYCHAIN_PIPE_TOKEN_LIMIT);
  assert(exec_l.readiness_limit == 0U);
  assert(!exec_l.allow_launch_plan);
  assert(!keychain_pipe_service_launch(4, exec_args));

  KeychainPipeLimits launch_l = keychain_pipe_command_limits(5, launch_args);
  assert(launch_l.command == KEYCHAIN_PIPE_COMMAND_SERVICE_LAUNCH);
  assert(launch_l.read_limit == KEYCHAIN_PIPE_SERVICE_LAUNCH_LIMIT);
  assert(launch_l.token_limit == KEYCHAIN_PIPE_TOKEN_LIMIT);
  assert(launch_l.readiness_limit == 0U);
  assert(launch_l.allow_launch_plan);
  assert(keychain_pipe_service_launch(5, launch_args));

  KeychainPipeLimits ssh_l = keychain_pipe_command_limits(4, ssh_args);
  assert(ssh_l.command == KEYCHAIN_PIPE_COMMAND_SSH);
  assert(ssh_l.read_limit == 1U);
  assert(ssh_l.token_limit == 1U);
  assert(ssh_l.readiness_limit == 0U);
  assert(!ssh_l.allow_launch_plan);

  KeychainPipeLimits check_l = keychain_pipe_command_limits(4, check_args);
  assert(check_l.command == KEYCHAIN_PIPE_COMMAND_READINESS);
  assert(check_l.read_limit == 0U);
  assert(check_l.token_limit == KEYCHAIN_PIPE_READINESS_TOKEN_LIMIT);
  assert(check_l.readiness_limit == KEYCHAIN_PIPE_READINESS_LIMIT);
  assert(!check_l.allow_launch_plan);

  KeychainPipeLimits plan_l = keychain_pipe_command_limits(5, plan_args);
  assert(plan_l.command == KEYCHAIN_PIPE_COMMAND_READINESS);
  assert(plan_l.read_limit == 0U);

  KeychainPipeLimits status_l = keychain_pipe_command_limits(3, status_args);
  assert(status_l.command == KEYCHAIN_PIPE_COMMAND_READINESS);
  assert(status_l.read_limit == 0U);

  KeychainPipeLimits install_l = keychain_pipe_command_limits(5, install_args);
  assert(install_l.command == KEYCHAIN_PIPE_COMMAND_READINESS);
  assert(install_l.read_limit == 0U);

  KeychainPipeLimits pending_l = keychain_pipe_command_limits(2, pending_args);
  assert(pending_l.command == KEYCHAIN_PIPE_COMMAND_NONE);
  assert(pending_l.read_limit == 0U);
  assert(pending_l.token_limit == 0U);
  assert(pending_l.readiness_limit == 0U);
  assert(!pending_l.allow_launch_plan);

  KeychainPipeRecord exec_rec = keychain_pipe_record(exec_l);
  assert(keychain_pipe_record_safe(&exec_rec, false));
  for (uint32_t index = 0U; index < KEYCHAIN_PIPE_EXEC_LIMIT; index += 1U) {
    assert(keychain_pipe_record_read(&exec_rec, KEYCHAIN_PIPE_OP_READ));
  }
  assert(!keychain_pipe_record_read(&exec_rec, KEYCHAIN_PIPE_OP_READ));
  assert(!keychain_pipe_record_read(&exec_rec, KEYCHAIN_PIPE_OP_READINESS));
  for (uint32_t index = 0U; index < KEYCHAIN_PIPE_TOKEN_LIMIT; index += 1U) {
    assert(keychain_pipe_record_read(&exec_rec, KEYCHAIN_PIPE_OP_TOKEN));
  }
  assert(!keychain_pipe_record_read(&exec_rec, KEYCHAIN_PIPE_OP_TOKEN));
  assert(!keychain_pipe_record_safe(&exec_rec, false));

  KeychainPipeRecord launch_rec = keychain_pipe_record(launch_l);
  assert(keychain_pipe_record_safe(&launch_rec, true));
  for (uint32_t index = 0U; index < KEYCHAIN_PIPE_SERVICE_LAUNCH_LIMIT; index += 1U) {
    assert(keychain_pipe_record_read(&launch_rec, KEYCHAIN_PIPE_OP_READ));
  }
  assert(!keychain_pipe_record_read(&launch_rec, KEYCHAIN_PIPE_OP_READ));
  assert(!keychain_pipe_record_read(&launch_rec, KEYCHAIN_PIPE_OP_READINESS));
  assert(keychain_pipe_record_safe(&launch_rec, true));

  KeychainPipeRecord ssh_rec = keychain_pipe_record(ssh_l);
  assert(keychain_pipe_record_read(&ssh_rec, KEYCHAIN_PIPE_OP_READ));
  assert(!keychain_pipe_record_read(&ssh_rec, KEYCHAIN_PIPE_OP_READ));

  KeychainPipeLimits readiness_routes[4] = { check_l, plan_l, status_l, install_l };
  for (size_t index = 0U; index < 4U; index += 1U) {
    KeychainPipeRecord ready_rec = keychain_pipe_record(readiness_routes[index]);
    assert(keychain_pipe_record_safe(&ready_rec, false));
    assert(keychain_pipe_record_read(&ready_rec, KEYCHAIN_PIPE_OP_TOKEN));
    assert(keychain_pipe_record_read(&ready_rec, KEYCHAIN_PIPE_OP_READINESS));
    assert(!keychain_pipe_record_read(&ready_rec, KEYCHAIN_PIPE_OP_READ));
  }

  KeychainPipeRecord none_rec = keychain_pipe_record(pending_l);
  assert(!keychain_pipe_record_safe(&none_rec, false));
  assert(!keychain_pipe_record_read(&none_rec, KEYCHAIN_PIPE_OP_READ));
  return 0;
}
`;
        writeFileSync(driverPath, driverSource, "utf8");
        const compiled = Bun.spawnSync(
          [
            cc,
            ...openSsfC17Flags,
            "-I",
            join(repoRoot, "native"),
            join(repoRoot, "native", "keychain-pipe-frame.c"),
            driverPath,
            "-o",
            binaryPath,
          ],
          { stdout: "pipe", stderr: "pipe" },
        );
        expect(compiled.exitCode).toBe(0);
        const ran = Bun.spawnSync([binaryPath], {
          stdout: "pipe",
          stderr: "pipe",
        });
        expect(ran.exitCode).toBe(0);
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    },
  );
});
