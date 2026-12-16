import { chmodSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { openSsfC17Flags } from "../../scripts/check-native.ts";
import type { Randomness } from "./launch-plan-fixtures.ts";
import { testFolder } from "./test-folder.ts";

const windowSeconds = 15 * 60;
const ledgerByteLimit = 4_096;
const rowKinds = [
  "launch",
  "restart",
  "started",
  "failed",
  "refused",
  "unavailable",
] as const;

const harnessSource = `#include "launch-ledger.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
  static uint8_t text[8192];
  if (argc != 2) return 64;
  size_t used = 0U;
  for (;;) {
    ssize_t chunk = read(STDIN_FILENO, text + used, sizeof(text) - used);
    if (chunk <= 0) break;
    used += (size_t)chunk;
  }
  uint32_t launch_count = 0U;
  if (launch_ledger_window(text, used, strtoll(argv[1], NULL, 10), &launch_count)) {
    printf("%u\\n", launch_count);
  } else {
    printf("invalid\\n");
  }
  return 0;
}
`;

export type LedgerWindowHarness = {
  readonly count: (text: Uint8Array, nowSeconds: number) => string;
  readonly remove: () => void;
};

export function buildLedgerWindowHarness(
  repoRoot: string,
): LedgerWindowHarness {
  const root = testFolder("ac102-ledger-window-");
  const sourcePath = join(root, "harness.c");
  const binPath = join(root, "harness");
  writeFileSync(sourcePath, harnessSource);
  const compiled = Bun.spawnSync(
    [
      "clang",
      ...openSsfC17Flags,
      "-fsanitize=address,undefined",
      "-fno-omit-frame-pointer",
      `-I${join(repoRoot, "native")}`,
      join(repoRoot, "native", "root-chain.c"),
      join(repoRoot, "native", "launch-ledger.c"),
      sourcePath,
      "-o",
      binPath,
    ],
    { cwd: root, stdout: "pipe", stderr: "pipe", timeout: 60_000 },
  );
  if (compiled.exitCode !== 0) {
    rmSync(root, { recursive: true, force: true });
    throw new Error(
      `The ledger window harness failed to compile: ${compiled.stderr.toString()}`,
    );
  }
  chmodSync(binPath, 0o755);
  return {
    count: (text, nowSeconds) => {
      const ran = Bun.spawnSync([binPath, String(nowSeconds)], {
        cwd: root,
        stdin: text,
        stdout: "pipe",
        stderr: "pipe",
        timeout: 30_000,
      });
      if (ran.exitCode !== 0 || ran.stderr.length > 0) {
        throw new Error(
          `The ledger window harness exited ${String(ran.exitCode)}: ${ran.stderr.toString()}`,
        );
      }
      return ran.stdout.toString().trim();
    },
    remove: () => {
      rmSync(root, { recursive: true, force: true });
    },
  };
}

export function expectedWindowCount(text: string, nowSeconds: number): string {
  if (Buffer.byteLength(text, "latin1") > ledgerByteLimit) return "invalid";
  if (text.length === 0) return "0";
  if (!text.endsWith("\n")) return "invalid";
  let counted = 0;
  for (const row of text.slice(0, -1).split("\n")) {
    const matched = /^([a-z]+) (0|[1-9][0-9]{0,14})$/.exec(row);
    const kind = matched?.[1];
    if (kind === undefined || !rowKinds.some((known) => known === kind)) {
      return "invalid";
    }
    if (kind === "restart") counted = 0;
    if (
      kind === "launch" &&
      Number(matched?.[2]) > nowSeconds - windowSeconds
    ) {
      counted += 1;
    }
  }
  return String(counted);
}

const rowFaults: readonly ((row: string) => string)[] = [
  (row) => row.replace(" ", "  "),
  (row) => row.replace(" ", ""),
  (row) => row.replace(/^[a-z]+/, "launched"),
  (row) => row.replace(/ \d+$/, " 0123"),
  (row) => row.replace(/ \d+$/, " 1234567890123456"),
  (row) => row.replace(/ \d+$/, " 12a4"),
  (row) => row.replace(/ \d+$/, " -5"),
  (row) => `${row} `,
  (row) => row.toUpperCase(),
  () => "",
];

export function generateLedgerText(
  random: Randomness,
  nowSeconds: number,
): string {
  const rows: string[] = [];
  const rowCount = random.integer(0, 14);
  for (let index = 0; index < rowCount; index += 1) {
    const kind = random.pick([...rowKinds, "launch", "launch", "launch"]);
    const offset = random.pick([
      0,
      1,
      windowSeconds - 1,
      windowSeconds,
      windowSeconds + 1,
      random.integer(-50, 2 * windowSeconds),
    ]);
    rows.push(`${kind} ${String(nowSeconds - offset)}`);
  }
  if (rows.length > 0 && random.integer(1, 4) === 1) {
    const at = random.integer(0, rows.length - 1);
    rows[at] = random.pick(rowFaults)(rows[at] ?? "");
  }
  const text = rows.map((row) => `${row}\n`).join("");
  return random.integer(1, 12) === 1 ? text.slice(0, -1) : text;
}
