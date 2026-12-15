import { describe, expect, test } from "bun:test";
import {
  existsSync,
  mkdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { testBuild } from "../../src/builds/test.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  readOpRecords,
  rootChainHostForPolicy,
  sha256Hex,
  writeFixtureChild,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

type TripwireHarness = {
  readonly root: string;
  readonly userHome: string;
  readonly workingFolder: string;
  readonly childPath: string;
  readonly policyPath: string;
  readonly stateRoot: string;
  readonly opPath: string;
  readonly opSha256: string;
  readonly recordFile: string;
};

function createTripwireHarness(
  prefix: string,
  options?: { readonly workingFolderRelative?: readonly string[] },
): TripwireHarness {
  const root = testFolder(prefix);
  const userHome = join(root, "home");
  const workingFolder = join(
    root,
    ...(options?.workingFolderRelative ?? ["work"]),
  );
  const stateRoot = join(root, "state");
  const policyFolder = join(root, "policy-dir");
  mkdirSync(userHome, { recursive: true, mode: 0o700 });
  mkdirSync(workingFolder, { recursive: true, mode: 0o700 });

  const tokenPath = join(root, "sa-token");
  writeFileSync(tokenPath, "tok-tripwire\n", { mode: 0o600 });
  const secretValue = "tripwire-secret-value";
  const recordFile = join(root, "op-record.jsonl");
  const opDouble = writeOpDouble(root, { recordFile, secretValue });

  const childPath = writeFixtureChild(root, {
    secretSha256: sha256Hex(secretValue),
    args: [],
    workingFolder,
    home: userHome,
  });

  const policyPath = writePolicyFile(policyFolder, "policy.json", {
    scopes: {
      "fixture-scope": {
        adapter: "service-account",
        vaultId: makeFixtureId("a"),
        tokenSource: { kind: "host-secret-file", path: tokenPath },
      },
    },
    rules: [
      {
        label: "tripwire-rule",
        name: "Tripwire test rule",
        program: childPath,
        args: [],
        cwd: workingFolder,
        secrets: [
          {
            scope: "fixture-scope",
            reference: makeFixtureOpReference("a", "b", "credential"),
          },
        ],
      },
    ],
  });

  return {
    root,
    userHome,
    workingFolder,
    childPath,
    policyPath,
    stateRoot,
    opPath: opDouble.path,
    opSha256: opDouble.sha256,
    recordFile,
  };
}

async function execFromCallerFolder(
  harness: TripwireHarness,
  callerFolder: string,
  extra?: {
    readonly checkTripwire?: () => { readonly ok: true };
  },
) {
  const built = testBuild({
    policyPath: harness.policyPath,
    stateRoot: harness.stateRoot,
    opPath: harness.opPath,
    opSha256: harness.opSha256,
    userHome: harness.userHome,
    ...rootChainHostForPolicy(harness.policyPath),
    callerFolder: () => callerFolder,
    ...(extra?.checkTripwire === undefined
      ? {}
      : { checkTripwire: extra.checkTripwire }),
  });
  return await runInProcess(
    built.contract,
    built.setup,
  )([
    "exec",
    "--label",
    "tripwire-rule",
    "--program",
    harness.childPath,
    "--json",
  ]);
}

describe("caller folder tripwire", () => {
  test("refuses equal, inside, containing, symlinked, and unresolvable caller folders with zero adapter calls and zero state cases", async () => {
    const harness = createTripwireHarness("ac5-tripwire-refuse-", {
      workingFolderRelative: ["parent", "work"],
    });
    try {
      const nestedInside = join(harness.workingFolder, "nested", "deep");
      const inside = join(harness.workingFolder, "sub");
      const parent = dirname(harness.workingFolder);
      const linkToWorking = join(harness.root, "link-to-work");
      const linkToInside = join(harness.root, "link-to-sub");
      const linkToParent = join(harness.root, "link-to-parent");
      const missingFolder = join(harness.root, "does-not-exist");

      mkdirSync(nestedInside, { recursive: true, mode: 0o700 });
      mkdirSync(inside, { recursive: true, mode: 0o700 });
      symlinkSync(harness.workingFolder, linkToWorking);
      symlinkSync(inside, linkToInside);
      symlinkSync(parent, linkToParent);

      const refusedCallers = [
        harness.workingFolder,
        inside,
        nestedInside,
        parent,
        harness.root,
        linkToWorking,
        linkToInside,
        linkToParent,
        missingFolder,
      ];

      for (const caller of refusedCallers) {
        const result = await execFromCallerFolder(harness, caller);
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: {
              commandIdentity: "credentials.exec",
              causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
            },
          },
        });
        expect(readOpRecords(harness.recordFile)).toHaveLength(0);
        expect(existsSync(harness.stateRoot)).toBe(false);
      }
    } finally {
      rmSync(harness.root, { recursive: true, force: true });
    }
  });

  test("accepts /, userHome containing working folder, sibling prefix folders, and unrelated folders", async () => {
    const harness = createTripwireHarness("ac5-tripwire-allow-", {
      workingFolderRelative: ["home", "projects", "work"],
    });
    try {
      const siblingPrefix = join(dirname(harness.workingFolder), "work-other");
      const unrelated = join(harness.root, "unrelated-caller");
      mkdirSync(siblingPrefix, { recursive: true, mode: 0o700 });
      mkdirSync(unrelated, { recursive: true, mode: 0o700 });

      const allowedCallers = ["/", harness.userHome, siblingPrefix, unrelated];

      for (const caller of allowedCallers) {
        rmSync(harness.recordFile, { force: true });
        const result = await execFromCallerFolder(harness, caller);
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: {
              commandIdentity: "credentials.exec",
              causeCode: "SUCCESS_COMPLETED",
            },
          },
        });
        expect(readOpRecords(harness.recordFile)).toHaveLength(1);
      }
    } finally {
      rmSync(harness.root, { recursive: true, force: true });
    }
  });

  test("property-style: tripwire classifies generated folder topologies against an independent path-relation oracle", async () => {
    const harness = createTripwireHarness("ac5-tripwire-prop-", {
      workingFolderRelative: ["home", "area", "work"],
    });
    try {
      const area = dirname(harness.workingFolder);
      const suffixes = ["", "-other", "_extra", "2", ".bak"];
      const cases: Array<{
        readonly path: string;
        readonly expectedAllowed: boolean;
      }> = [
        { path: "/", expectedAllowed: true },
        { path: harness.userHome, expectedAllowed: true },
        { path: area, expectedAllowed: false },
        { path: harness.root, expectedAllowed: false },
        { path: harness.workingFolder, expectedAllowed: false },
      ];

      for (const suffix of suffixes) {
        if (suffix !== "") {
          const sibling = join(area, `work${suffix}`);
          mkdirSync(sibling, { recursive: true, mode: 0o700 });
          cases.push({ path: sibling, expectedAllowed: true });
        }
      }

      for (let depth = 1; depth <= 3; depth += 1) {
        const sub = join(
          harness.workingFolder,
          ...Array.from({ length: depth }, (_, index) => `d${String(index)}`),
        );
        mkdirSync(sub, { recursive: true, mode: 0o700 });
        cases.push({ path: sub, expectedAllowed: false });
      }

      for (const entry of cases) {
        rmSync(harness.recordFile, { force: true });
        const result = await execFromCallerFolder(harness, entry.path);
        expect(result).toMatchObject({
          kind: "envelope",
          exitCode: entry.expectedAllowed ? 0 : 3,
          envelope: {
            result: {
              causeCode: entry.expectedAllowed
                ? "SUCCESS_COMPLETED"
                : "DOMAIN_CREDENTIALS_UNAPPROVED",
            },
          },
        });
      }
    } finally {
      rmSync(harness.root, { recursive: true, force: true });
    }
  });

  test("planted fault 9 (tripwire off): overlapping caller and working folder executes instead of refusing", async () => {
    const harness = createTripwireHarness("ac5-fault9-tripwire-off-");
    try {
      const refused = await execFromCallerFolder(
        harness,
        harness.workingFolder,
      );
      expect(refused).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED" },
        },
      });

      const faulted = await execFromCallerFolder(
        harness,
        harness.workingFolder,
        { checkTripwire: () => ({ ok: true }) },
      );
      expect(faulted).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: {
          result: { causeCode: "SUCCESS_COMPLETED" },
        },
      });
    } finally {
      rmSync(harness.root, { recursive: true, force: true });
    }
  });

  test("refuses with DOMAIN_CREDENTIALS_UNAPPROVED and zero adapter or state activity when callerFolder throws", async () => {
    const harness = createTripwireHarness("ac5-tripwire-throw-");
    try {
      const built = testBuild({
        policyPath: harness.policyPath,
        stateRoot: harness.stateRoot,
        opPath: harness.opPath,
        opSha256: harness.opSha256,
        userHome: harness.userHome,
        ...rootChainHostForPolicy(harness.policyPath),
        callerFolder: () => {
          const error: NodeJS.ErrnoException = new Error(
            "ENOENT: no such file or directory, uv_cwd",
          );
          error.code = "ENOENT";
          throw error;
        },
      });
      const result = await runInProcess(
        built.contract,
        built.setup,
      )([
        "exec",
        "--label",
        "tripwire-rule",
        "--program",
        harness.childPath,
        "--json",
      ]);
      expect(result).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: {
            commandIdentity: "credentials.exec",
            causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
          },
        },
      });
      if (result.kind === "envelope") {
        expect(result.envelope.message).toContain("Repair:");
      }
      expect(readOpRecords(harness.recordFile)).toHaveLength(0);
      expect(existsSync(harness.stateRoot)).toBe(false);
    } finally {
      rmSync(harness.root, { recursive: true, force: true });
    }
  });
});
