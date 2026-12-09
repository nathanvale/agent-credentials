import { expect, test } from "bun:test";
import { existsSync, rmSync } from "node:fs";
import { join } from "node:path";
import { releaseTrustAnchorPath } from "../src/policy/trust-anchor.ts";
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

test("credentials empty args, discovery, and version flags exit 0 unconfigured while operational args refuse credentials.unconfigured", () => {
  const elsewhere = testFolder("cli-unconfigured-");
  try {
    const bare = Bun.spawnSync([process.execPath, "run", cli], {
      cwd: elsewhere,
      stdout: "pipe",
      stderr: "pipe",
    });
    expect({
      exitCode: bare.exitCode,
      stderr: bare.stderr.toString(),
    }).toEqual({ exitCode: 0, stderr: "" });
    const bareStdout = bare.stdout.toString();
    expect(bareStdout).toContain("check");
    expect(bareStdout).toContain("exec");
    expect(bareStdout).toContain("pending");

    for (const args of [
      ["--version"],
      ["--discover"],
      ["--discover-all"],
      ["--discover-command", "credentials.check"],
    ]) {
      const child = Bun.spawnSync([process.execPath, "run", cli, ...args], {
        cwd: elsewhere,
        stdout: "pipe",
        stderr: "pipe",
      });
      expect(child.exitCode).toBe(0);
    }

    if (!existsSync(releaseTrustAnchorPath().value)) {
      for (const args of [
        ["--json"],
        ["check", "--json"],
        ["pending", "--json"],
      ]) {
        const operational = Bun.spawnSync(
          [process.execPath, "run", cli, ...args],
          {
            cwd: elsewhere,
            stdout: "pipe",
            stderr: "pipe",
          },
        );
        expect(operational.exitCode).toBe(3);
        const stdout = operational.stdout.toString();
        expect(stdout).toContain("credentials.unconfigured");
        expect(stdout).toContain("DOMAIN_CREDENTIALS_POLICY_INVALID");
      }
    }
  } finally {
    rmSync(elsewhere, { recursive: true, force: true });
  }
});
