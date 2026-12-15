import { chmodSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { openSsfC17Flags } from "../../scripts/check-native.ts";
import { testFolder } from "./test-folder.ts";

export const launchPlanField = {
  outcome: 0x01,
  serviceUser: 0x02,
  log: 0x03,
  pid: 0x04,
  workingFolder: 0x05,
  executable: 0x06,
  argument: 0x07,
  delivery: 0x08,
  secret: 0x09,
  end: 0x0a,
} as const;

export const launchPlanLimit = {
  cause: 64,
  serviceUser: 32,
  path: 1023,
  argument: 4096,
  argumentCount: 64,
  argumentText: 16_384,
  delivery: 64,
  secretCount: 1,
  secret: 49_152,
} as const;

export type RawLaunchPlan = {
  readonly serviceUser: Uint8Array;
  readonly log: Uint8Array;
  readonly pid: Uint8Array;
  readonly workingFolder: Uint8Array;
  readonly executable: Uint8Array;
  readonly args: readonly Uint8Array[];
  readonly deliveries: readonly {
    readonly name: Uint8Array;
    readonly secret: Uint8Array;
  }[];
};

export type RawFrame = {
  readonly field: number;
  readonly body: Uint8Array;
};

export type Randomness = {
  readonly integer: (low: number, high: number) => number;
  readonly pick: <T>(items: readonly T[]) => T;
};

export function seededRandomness(seed: number): Randomness {
  let state = seed >>> 0;
  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let mixed = state;
    mixed = Math.imul(mixed ^ (mixed >>> 15), mixed | 1);
    mixed ^= mixed + Math.imul(mixed ^ (mixed >>> 7), mixed | 61);
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4_294_967_296;
  };
  const integer = (low: number, high: number): number =>
    low + Math.floor(next() * (high - low + 1));
  return {
    integer,
    pick: <T>(items: readonly T[]): T => {
      const item = items[integer(0, items.length - 1)];
      if (item === undefined) throw new Error("pick needs a non-empty list.");
      return item;
    },
  };
}

const lowerAndDigit = "abcdefghijklmnopqrstuvwxyz0123456789";
const upperAndDigit = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

function textFrom(
  random: Randomness,
  length: number,
  first: string,
  rest: string,
): string {
  let text = "";
  for (let index = 0; index < length; index += 1) {
    const alphabet = index === 0 ? first : rest;
    text += alphabet.charAt(random.integer(0, alphabet.length - 1));
  }
  return text;
}

export function bytesWithoutNul(
  random: Randomness,
  length: number,
): Uint8Array {
  const bytes = new Uint8Array(length);
  for (let index = 0; index < length; index += 1) {
    bytes[index] = random.integer(1, 255);
  }
  return bytes;
}

function rawPath(random: Randomness, length: number): Uint8Array {
  const bytes = bytesWithoutNul(random, length);
  bytes[0] = 0x2f;
  return bytes;
}

function boundaryLength(random: Randomness, low: number, high: number): number {
  return random.pick([low, high, random.integer(low, high)]);
}

export function generateDeliveryName(
  random: Randomness,
  length: number,
): string {
  const name = textFrom(
    random,
    length,
    upperAndDigit.slice(0, 26),
    `${upperAndDigit}_`,
  );
  return name === "PATH" ? "PATHS" : name;
}

function generateServiceUser(random: Randomness, length: number): string {
  return `_ac-${textFrom(random, length - 4, lowerAndDigit, `${lowerAndDigit}-`)}`;
}

export function generateRawLaunchPlan(random: Randomness): RawLaunchPlan {
  const argumentCount = random.pick([0, 1, random.integer(0, 12)]);
  const args: Uint8Array[] = [];
  for (let index = 0; index < argumentCount; index += 1) {
    args.push(
      bytesWithoutNul(random, random.pick([0, 1, random.integer(0, 300)])),
    );
  }
  return {
    serviceUser: Buffer.from(
      generateServiceUser(
        random,
        boundaryLength(random, 5, launchPlanLimit.serviceUser),
      ),
      "ascii",
    ),
    log: rawPath(random, boundaryLength(random, 2, 200)),
    pid: rawPath(random, boundaryLength(random, 2, 200)),
    workingFolder: rawPath(random, boundaryLength(random, 2, 200)),
    executable: rawPath(random, boundaryLength(random, 2, 200)),
    args,
    deliveries: [
      {
        name: Buffer.from(
          generateDeliveryName(
            random,
            boundaryLength(random, 1, launchPlanLimit.delivery),
          ),
          "ascii",
        ),
        secret: bytesWithoutNul(random, boundaryLength(random, 1, 300)),
      },
    ],
  };
}

export function framesOf(plan: RawLaunchPlan): RawFrame[] {
  const frames: RawFrame[] = [
    { field: launchPlanField.outcome, body: Uint8Array.of(0x00) },
    { field: launchPlanField.serviceUser, body: plan.serviceUser },
    { field: launchPlanField.log, body: plan.log },
    { field: launchPlanField.pid, body: plan.pid },
    { field: launchPlanField.workingFolder, body: plan.workingFolder },
    { field: launchPlanField.executable, body: plan.executable },
    ...plan.args.map((body) => ({ field: launchPlanField.argument, body })),
    ...plan.deliveries.map(({ name }) => ({
      field: launchPlanField.delivery,
      body: name,
    })),
    ...plan.deliveries.map(({ secret }) => ({
      field: launchPlanField.secret,
      body: secret,
    })),
  ];
  return [...frames, endFrame(frames.length)];
}

export function endFrame(count: number): RawFrame {
  const body = new Uint8Array(4);
  new DataView(body.buffer).setUint32(0, count, false);
  return { field: launchPlanField.end, body };
}

export function refusedFrames(cause: string): RawFrame[] {
  return [
    {
      field: launchPlanField.outcome,
      body: Buffer.concat([Uint8Array.of(0x01), Buffer.from(cause, "ascii")]),
    },
    endFrame(1),
  ];
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function expectedStartLine(plan: RawLaunchPlan): string {
  const environment = plan.deliveries.map(({ name, secret }) =>
    hex(Buffer.concat([name, Buffer.from("="), secret])),
  );
  return [
    "start",
    `user=${hex(plan.serviceUser)}`,
    `log=${hex(plan.log)}`,
    `pid=${hex(plan.pid)}`,
    `folder=${hex(plan.workingFolder)}`,
    `executable=${hex(plan.executable)}`,
    `arguments=[${plan.args.map(hex).join(",")}]`,
    `environment=[${environment.join(",")}]`,
  ].join(" ");
}

export function expectedRefusedOutcomeLine(cause: string): string {
  return `refused-outcome cause=${hex(Buffer.from(cause, "ascii"))}`;
}

function payloadOf(frame: RawFrame): Uint8Array {
  return Buffer.concat([Uint8Array.of(frame.field), frame.body]);
}

function encodeCases(cases: readonly (readonly Uint8Array[])[]): Uint8Array {
  const parts: Uint8Array[] = [];
  const word = (value: number): Uint8Array => {
    const bytes = new Uint8Array(4);
    new DataView(bytes.buffer).setUint32(0, value, false);
    return bytes;
  };
  for (const payloads of cases) {
    parts.push(word(payloads.length));
    for (const payload of payloads) {
      parts.push(word(payload.length), payload);
    }
  }
  return Buffer.concat(parts);
}

export function splitWireFrames(wire: Uint8Array): Uint8Array[] {
  const payloads: Uint8Array[] = [];
  const view = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
  let offset = 0;
  while (offset < wire.length) {
    if (view.getUint8(offset) !== 0x03) {
      throw new Error(`Frame at ${String(offset)} is not a launch-plan frame.`);
    }
    const length = view.getUint32(offset + 1, false);
    payloads.push(wire.subarray(offset + 5, offset + 5 + length));
    offset += 5 + length;
  }
  return payloads;
}

const launchPlanHarnessSource = `#include "keychain-pipe-frame.h"
#include "launch-plan-frame.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static LaunchPlan plan;

static bool read_word(uint32_t *output) {
  uint8_t bytes[4];
  if (fread(bytes, 1U, sizeof(bytes), stdin) != sizeof(bytes)) return false;
  *output = keychain_pipe_read_limit(bytes);
  return true;
}

static void print_hex(const char *text, size_t limit) {
  for (size_t index = 0U; index < limit; index += 1U) printf("%02x", (unsigned char)text[index]);
}

static void print_entries(const char *entries, uint32_t count) {
  const char *entry = entries;
  for (uint32_t index = 0U; index < count; index += 1U) {
    if (index > 0U) printf(",");
    print_hex(entry, strlen(entry));
    entry += strlen(entry) + 1U;
  }
}

static void print_plan(void) {
  if (plan.refused) {
    printf("refused-outcome cause=");
    print_hex(plan.cause, strlen(plan.cause));
    printf("\\n");
    return;
  }
  printf("start user=");
  print_hex(plan.service_user, strlen(plan.service_user));
  printf(" log=");
  print_hex(plan.log_path, strlen(plan.log_path));
  printf(" pid=");
  print_hex(plan.pid_path, strlen(plan.pid_path));
  printf(" folder=");
  print_hex(plan.working_folder, strlen(plan.working_folder));
  printf(" executable=");
  print_hex(plan.executable, strlen(plan.executable));
  printf(" arguments=[");
  print_entries(plan.arguments, plan.argument_count);
  printf("] environment=[");
  print_entries(plan.environment, plan.secret_count);
  printf("]\\n");
}

static int run_cases(void) {
  uint32_t frame_count = 0U;
  while (read_word(&frame_count)) {
    memset(&plan, 0, sizeof(plan));
    long refused_at = -1;
    for (uint32_t index = 0U; index < frame_count; index += 1U) {
      uint32_t length = 0U;
      if (!read_word(&length)) return 2;
      uint8_t *block = malloc(length == 0U ? 8U : length);
      if (block == NULL) return 2;
      if (length > 0U && fread(block, 1U, length, stdin) != length) return 2;
      const uint8_t *payload = length == 0U ? block + 8U : block;
      bool accepted = launch_plan_read(&plan, payload, length);
      free(block);
      if (!accepted && refused_at < 0) refused_at = (long)index;
    }
    if (refused_at >= 0) {
      printf("refused %ld\\n", refused_at);
    } else if (!plan.complete) {
      printf("incomplete\\n");
    } else {
      print_plan();
    }
  }
  return 0;
}

int main(int argc, char **argv) {
  if (argc >= 2 && strcmp(argv[1], "route") == 0) {
    printf("%u\\n", keychain_pipe_command_limits(argc - 2, (const char *const *)(argv + 2)).read_limit);
    return 0;
  }
  return run_cases();
}
`;

export type LaunchPlanHarness = {
  readonly parse: (cases: readonly (readonly RawFrame[])[]) => string[];
  readonly parsePayloads: (
    cases: readonly (readonly Uint8Array[])[],
  ) => string[];
  readonly routeLimit: (argv: readonly string[]) => number;
  readonly remove: () => void;
};

export function buildLaunchPlanHarness(
  repoRoot: string,
  compiler: string,
): LaunchPlanHarness {
  const root = testFolder("ac8-launch-plan-");
  const sourcePath = join(root, "harness.c");
  const binPath = join(root, "harness");
  writeFileSync(sourcePath, launchPlanHarnessSource);
  const compiled = Bun.spawnSync(
    [
      compiler,
      ...openSsfC17Flags,
      "-fsanitize=address,undefined",
      "-fno-omit-frame-pointer",
      `-I${join(repoRoot, "native")}`,
      join(repoRoot, "native", "keychain-pipe-frame.c"),
      join(repoRoot, "native", "launch-plan-frame.c"),
      sourcePath,
      "-o",
      binPath,
    ],
    { cwd: root, stdout: "pipe", stderr: "pipe", timeout: 60_000 },
  );
  if (compiled.exitCode !== 0) {
    rmSync(root, { recursive: true, force: true });
    throw new Error(
      `launch-plan harness failed to compile: ${compiled.stderr.toString()}`,
    );
  }
  chmodSync(binPath, 0o755);
  const run = (args: readonly string[], stdin: Uint8Array): string => {
    const ran = Bun.spawnSync([binPath, ...args], {
      cwd: root,
      stdin,
      stdout: "pipe",
      stderr: "pipe",
      timeout: 60_000,
    });
    if (ran.exitCode !== 0 || ran.stderr.length > 0) {
      throw new Error(
        `launch-plan harness exited ${String(ran.exitCode)}: ${ran.stderr.toString()}`,
      );
    }
    return ran.stdout.toString();
  };
  const parsePayloads = (
    cases: readonly (readonly Uint8Array[])[],
  ): string[] => {
    const lines = run([], encodeCases(cases)).split("\n");
    lines.pop();
    return lines;
  };
  return {
    parse: (cases) =>
      parsePayloads(cases.map((frames) => frames.map(payloadOf))),
    parsePayloads,
    routeLimit: (argv) =>
      Number(run(["route", ...argv], new Uint8Array(0)).trim()),
    remove: () => {
      rmSync(root, { recursive: true, force: true });
    },
  };
}
