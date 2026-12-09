import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { buildInMemoryTestAdapter } from "../../src/adapters/in-memory-test-adapter.ts";
import { readCredentialPolicy } from "../../src/policy/credential-policy.ts";
import { validateRootChain } from "../../src/policy/root-chain.ts";
import { buildHostSeam } from "../../src/shared/host-seam.ts";
import {
  readPolicyDigest,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  buildRootChainFixtureCli,
  createRootChainFixture,
  expectPolicyInvalidWithZeroAdapterCalls,
  generateInvalidDirModes,
  generateInvalidFileModes,
  makeRootChainOwnership,
} from "../support/root-chain-fixtures.ts";

describe("root chain policy custody contracts (spec 3 check 2)", () => {
  test("accepts all four allowlisted policy modes (0400, 0600, 0440, 0640) inside a valid Root chain", async () => {
    for (const mode of [0o400, 0o600, 0o440, 0o640]) {
      const fx = createRootChainFixture(`ac26-mode-${mode.toString(8)}-`, {
        policyMode: mode,
      });
      try {
        expect(
          validateRootChain(requireAbsolutePath(fx.policyPath, "policyPath"), {
            chainTop: requireAbsolutePath(fx.chainTop, "chainTop"),
            ownerUidForPath: fx.ownerUidForPath,
          }),
        ).toBe(true);
        const built = buildRootChainFixtureCli(fx);
        const result = await runInProcess(
          built.contract,
          built.setup,
        )(["check", "--json"]);
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: {
              causeCode: "SUCCESS_UNCHANGED",
              data: {
                scopes: [{ scope: "mem-scope", readiness: "ready" }],
              },
            },
          },
        });
      } finally {
        chmodSync(fx.policyPath, 0o600);
        rmSync(fx.root, { recursive: true, force: true });
      }
    }
  });

  test("refuses 0775 immediate parent alone with zero adapter calls", async () => {
    const fx = createRootChainFixture("ac26-parent-0775-");
    try {
      chmodSync(fx.parentDir, 0o775);
      await expectPolicyInvalidWithZeroAdapterCalls(fx);
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("refuses 0775 grandparent alone with zero adapter calls", async () => {
    const fx = createRootChainFixture("ac26-grandparent-0775-");
    try {
      chmodSync(fx.grandparentDir, 0o775);
      await expectPolicyInvalidWithZeroAdapterCalls(fx);
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("refuses non-root immediate parent alone with zero adapter calls", async () => {
    const fx = createRootChainFixture("ac26-parent-uid-");
    try {
      await expectPolicyInvalidWithZeroAdapterCalls(fx, {
        ownerUidForPath: makeRootChainOwnership(
          fx.chainTop,
          fx.policyPath,
          new Map([[fx.parentDir, 501]]),
        ),
      });
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("refuses non-root grandparent alone with zero adapter calls", async () => {
    const fx = createRootChainFixture("ac26-grandparent-uid-");
    try {
      await expectPolicyInvalidWithZeroAdapterCalls(fx, {
        ownerUidForPath: makeRootChainOwnership(
          fx.chainTop,
          fx.policyPath,
          new Map([[fx.grandparentDir, 501]]),
        ),
      });
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("refuses symlinked immediate parent alone with zero adapter calls", async () => {
    const fx = createRootChainFixture("ac26-parent-symlink-");
    try {
      const linkParent = join(fx.grandparentDir, "link-agent-credentials");
      symlinkSync(fx.parentDir, linkParent);
      const linkedPolicyPath = join(linkParent, "policy.json");
      await expectPolicyInvalidWithZeroAdapterCalls(fx, {
        policyPath: linkedPolicyPath,
        ownerUidForPath: makeRootChainOwnership(fx.chainTop, linkedPolicyPath),
      });
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("refuses symlinked grandparent alone with zero adapter calls", async () => {
    const fx = createRootChainFixture("ac26-grandparent-symlink-");
    try {
      const linkGrandparent = join(fx.chainTop, "link-etc");
      symlinkSync(fx.grandparentDir, linkGrandparent);
      const linkedPolicyPath = join(
        linkGrandparent,
        "agent-credentials",
        "policy.json",
      );
      await expectPolicyInvalidWithZeroAdapterCalls(fx, {
        policyPath: linkedPolicyPath,
        ownerUidForPath: makeRootChainOwnership(fx.chainTop, linkedPolicyPath),
      });
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("refuses 0660 policy file alone with zero adapter calls", async () => {
    const fx = createRootChainFixture("ac26-file-0660-");
    try {
      chmodSync(fx.policyPath, 0o660);
      await expectPolicyInvalidWithZeroAdapterCalls(fx);
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("refuses 0644 policy file alone with zero adapter calls", async () => {
    const fx = createRootChainFixture("ac26-file-0644-");
    try {
      chmodSync(fx.policyPath, 0o644);
      await expectPolicyInvalidWithZeroAdapterCalls(fx);
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("refuses non-root policy file alone with zero adapter calls", async () => {
    const fx = createRootChainFixture("ac26-file-uid-");
    try {
      await expectPolicyInvalidWithZeroAdapterCalls(fx, {
        ownerUidForPath: makeRootChainOwnership(
          fx.chainTop,
          fx.policyPath,
          new Map([[fx.policyPath, 501]]),
        ),
      });
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("refuses policy inside a git work tree alone with zero adapter calls", async () => {
    const fx = createRootChainFixture("ac26-git-tree-");
    try {
      mkdirSync(join(fx.grandparentDir, ".git"), {
        recursive: true,
        mode: 0o755,
      });
      await expectPolicyInvalidWithZeroAdapterCalls(fx);
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("accepts exact 256 KiB policy and refuses 256 KiB + 1 byte policy", async () => {
    const maxBytes = 256 * 1024;
    const fx = createRootChainFixture("ac26-size-cap-");
    try {
      const baseBytes = Buffer.byteLength(
        JSON.stringify(fx.policyPayload),
        "utf8",
      );
      const exactPad = "a".repeat(maxBytes - baseBytes);
      const exactJson = JSON.stringify({
        ...fx.policyPayload,
        rules: [
          {
            ...fx.policyPayload.rules[0],
            name: `Root chain rule${exactPad}`,
          },
        ],
      });
      expect(Buffer.byteLength(exactJson, "utf8")).toBe(maxBytes);
      writeFileSync(fx.policyPath, exactJson, { mode: 0o600 });
      chmodSync(fx.policyPath, 0o600);

      const exactBuilt = buildRootChainFixtureCli(fx);
      const exactResult = await runInProcess(
        exactBuilt.contract,
        exactBuilt.setup,
      )(["check", "--json"]);
      expect(exactResult).toMatchObject({ kind: "envelope", exitCode: 0 });

      const overJson = JSON.stringify({
        ...fx.policyPayload,
        rules: [
          {
            ...fx.policyPayload.rules[0],
            name: `Root chain rule${exactPad}b`,
          },
        ],
      });
      expect(Buffer.byteLength(overJson, "utf8")).toBe(maxBytes + 1);
      writeFileSync(fx.policyPath, overJson, { mode: 0o600 });
      chmodSync(fx.policyPath, 0o600);
      await expectPolicyInvalidWithZeroAdapterCalls(fx);
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("accepts matching PolicyDigest, refuses 1-byte tamper, and rejects invalid PolicyDigest inputs", () => {
    for (const badDigest of [
      "",
      "a".repeat(63),
      "a".repeat(65),
      "A".repeat(64),
      `${"a".repeat(63)}g`,
      123,
      null,
      undefined,
    ]) {
      expect(readPolicyDigest(badDigest)).toBeUndefined();
    }
    const fx = createRootChainFixture("ac26-digest-");
    try {
      const exactBytes = readFileSync(fx.policyPath);
      const matchingHex = createHash("sha256").update(exactBytes).digest("hex");
      const digest = readPolicyDigest(matchingHex);
      expect(digest).toBeDefined();
      if (digest === undefined) return;

      const baseHost = buildHostSeam();
      const host = {
        ...baseHost,
        userHome: requireAbsolutePath(fx.userHome, "userHome"),
        chainTop: requireAbsolutePath(fx.chainTop, "chainTop"),
        ownerUidForPath: fx.ownerUidForPath,
      };
      const adapter = buildInMemoryTestAdapter(new Map());
      const adapters = new Map([[adapter.name, adapter]]);
      const policyPath = requireAbsolutePath(fx.policyPath, "policyPath");

      const okRead = readCredentialPolicy(policyPath, adapters, host, {
        expectedDigest: digest,
      });
      expect(okRead.ok).toBe(true);

      const tampered = Buffer.from(exactBytes);
      const targetIndex = tampered.indexOf("Root");
      expect(targetIndex).toBeGreaterThan(-1);
      tampered[targetIndex] = "r".charCodeAt(0);
      writeFileSync(fx.policyPath, tampered, { mode: 0o600 });
      chmodSync(fx.policyPath, 0o600);

      const tamperedRead = readCredentialPolicy(policyPath, adapters, host, {
        expectedDigest: digest,
      });
      expect(tamperedRead).toEqual({
        ok: false,
        reason: "policy-unreadable",
      });
    } finally {
      rmSync(fx.root, { recursive: true, force: true });
    }
  });

  test("property check: refuses every generated group/other-writable directory mode and every non-allowlisted file mode", async () => {
    const fx = createRootChainFixture("ac26-modes-class-");
    try {
      const invalidDirModes = generateInvalidDirModes();
      expect(invalidDirModes.length).toBeGreaterThan(15);
      for (const dirMode of invalidDirModes) {
        chmodSync(fx.parentDir, dirMode);
        await expectPolicyInvalidWithZeroAdapterCalls(fx);
      }
      chmodSync(fx.parentDir, 0o755);

      const invalidFileModes = generateInvalidFileModes();
      expect(invalidFileModes.length).toBeGreaterThan(40);
      for (const fileMode of invalidFileModes) {
        chmodSync(fx.policyPath, fileMode);
        await expectPolicyInvalidWithZeroAdapterCalls(fx);
      }
    } finally {
      chmodSync(fx.parentDir, 0o755);
      chmodSync(fx.policyPath, 0o600);
      rmSync(fx.root, { recursive: true, force: true });
    }
  });
});
