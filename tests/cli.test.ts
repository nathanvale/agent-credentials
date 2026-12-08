import { expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { testFolder } from "./support/test-folder.ts";

const cli = join(import.meta.dir, "../src/cli.ts");

test("credentials --help reports check, exec, and pending from any folder", () => {
  const elsewhere = testFolder("cli-");
  try {
    const child = Bun.spawnSync([process.execPath, "run", cli, "--help"], {
      cwd: elsewhere,
      stdout: "pipe",
      stderr: "pipe",
    });
    expect({
      exitCode: child.exitCode,
      stderr: child.stderr.toString(),
    }).toEqual({ exitCode: 0, stderr: "" });
    const stdout = child.stdout.toString();
    expect(stdout).toContain("check");
    expect(stdout).toContain("exec");
    expect(stdout).toContain("pending");
  } finally {
    rmSync(elsewhere, { recursive: true, force: true });
  }
});
