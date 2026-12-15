import { describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import {
  createWorkspaceDirs,
  testBuildWithRootChain,
  writeExecutableWithSha256,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("secret binding readiness via check --label", () => {
  test("credentials check --label prints one line per key plus summary for ready and partial failure", async () => {
    const root = testFolder("ac101-check-label-");
    try {
      const dirs = createWorkspaceDirs(root);
      const childPath = writeExecutableWithSha256(
        join(root, "noop-child.ts"),
        `#!${process.execPath}\nprocess.exit(0);\n`,
      ).path;
      const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
        scopes: { "mem-scope": { adapter: "in-memory-test" } },
        rules: [
          {
            label: "three-keys",
            name: "Three keys",
            program: childPath,
            args: [],
            cwd: dirs.workingFolder,
            secrets: [
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k1",
                delivery: { kind: "env", variable: "KEY_ONE" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k2",
                delivery: { kind: "env", variable: "KEY_TWO" },
              },
              {
                scope: "mem-scope",
                reference: "memory://mem-scope/k3",
                delivery: { kind: "env", variable: "KEY_THREE" },
              },
            ],
          },
        ],
      });

      const allReadyBuilt = testBuildWithRootChain({
        policyPath,
        stateRoot: dirs.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: dirs.userHome,
        callerFolder: () => dirs.callerFolder,
        inMemorySecrets: new Map([
          ["memory://mem-scope/k1", "v1"],
          ["memory://mem-scope/k2", "v2"],
          ["memory://mem-scope/k3", "v3"],
        ]),
      });
      const allReady = await runInProcess(
        allReadyBuilt.contract,
        allReadyBuilt.setup,
      )(["check", "--label", "three-keys", "--json"]);
      expect(allReady.kind).toBe("envelope");
      if (allReady.kind !== "envelope") return;
      const readyLines = allReady.envelope.message.split("\n");
      expect(readyLines).toHaveLength(4);
      expect(readyLines[0]).toContain("position 1");
      expect(readyLines[1]).toContain("position 2");
      expect(readyLines[2]).toContain("position 3");
      expect(readyLines[3]).toContain("all 3 keys readable");

      const partialBuilt = testBuildWithRootChain({
        policyPath,
        stateRoot: dirs.stateRoot,
        opPath: join("/", "bin", "false"),
        opSha256: "0".repeat(64),
        userHome: dirs.userHome,
        callerFolder: () => dirs.callerFolder,
        inMemorySecrets: new Map([
          ["memory://mem-scope/k1", "v1"],
          ["memory://mem-scope/k3", "v3"],
        ]),
      });
      const partial = await runInProcess(
        partialBuilt.contract,
        partialBuilt.setup,
      )(["check", "--label", "three-keys", "--json"]);
      expect(partial.kind).toBe("envelope");
      if (partial.kind !== "envelope") return;
      const partialLines = partial.envelope.message.split("\n");
      expect(partialLines).toHaveLength(4);
      expect(partialLines[1]).toContain("position 2");
      expect(partialLines[1]).toContain("missing");
      expect(partialLines[3]).toContain("2 of 3");
      expect(partialLines[3]).toContain("position 2");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
