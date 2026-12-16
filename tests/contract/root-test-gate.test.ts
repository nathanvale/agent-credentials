import { describe, expect, test } from "bun:test";
import {
  existsSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  listRootTests,
  rootTestGateProblems,
} from "../../scripts/root-test-gate.ts";
import { runRootTestBody } from "../support/root-test.ts";
import { findUncoveredRootContractTests } from "../support/root-test-policy.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const contractFolder = join(repoRoot, "tests", "contract");
const rootWorkflows = ["linux-root.yml", "native-launcher.yml"] as const;

const everyPlatformTitle =
  "as real root, service launch passes the root gate and hands the Service front its launch plan";
const launchdTitle =
  "launchd starts the Service front, which switches to the Service user and becomes the server";
const unknownUserTitle =
  "launchd starts a Service front for a rule whose Service user is absent, and it answers failed";

function contractFiles(): Map<string, string> {
  return new Map(
    readdirSync(contractFolder)
      .filter((name) => name.endsWith(".test.ts"))
      .sort()
      .map((name) => [name, readFileSync(join(contractFolder, name), "utf8")]),
  );
}

function workflowYamls(): string[] {
  return rootWorkflows.map((name) =>
    readFileSync(join(repoRoot, ".github", "workflows", name), "utf8"),
  );
}

function ledgerOf(titles: readonly string[]): string {
  return titles.map((title) => `${JSON.stringify({ title })}\n`).join("");
}

const sampleSource = `
rootTest("runs on both", ["linux", "darwin"], async () => {});
rootTest("runs on darwin only", ["darwin"], async () => {}, 90_000);
test("an ordinary test", () => {});
`;

describe("root-coverage gate: what a root job must have run", () => {
  test("listRootTests reads each rootTest call's literal title and platforms, and reports a call it cannot read", () => {
    expect(listRootTests("sample.test.ts", sampleSource)).toEqual({
      tests: [
        {
          file: "sample.test.ts",
          title: "runs on both",
          platforms: ["linux", "darwin"],
        },
        {
          file: "sample.test.ts",
          title: "runs on darwin only",
          platforms: ["darwin"],
        },
      ],
      problems: [],
    });
    const unreadable = listRootTests(
      "computed.test.ts",
      'const title = "x";\nrootTest(title, ["linux"], async () => {});\nrootTest("fixed", platforms, async () => {});\nrootTest("windows", ["win32"], async () => {});\n',
    );
    expect(unreadable.tests).toEqual([]);
    expect(unreadable.problems).toHaveLength(3);
    for (const problem of unreadable.problems) {
      expect(problem).toContain("computed.test.ts");
      expect(problem).toContain("Repair:");
    }
  });

  const listing = listRootTests("sample.test.ts", sampleSource);

  test("a root run that passed every listed test for its platform has no problem", () => {
    expect(
      rootTestGateProblems({
        uid: 0,
        platform: "linux",
        listing,
        ledgerText: ledgerOf(["runs on both"]),
      }),
    ).toEqual([]);
    expect(
      rootTestGateProblems({
        uid: 0,
        platform: "darwin",
        listing,
        ledgerText: ledgerOf(["runs on darwin only", "runs on both"]),
      }),
    ).toEqual([]);
  });

  test("a job that is not root is refused even with a full ledger", () => {
    const problems = rootTestGateProblems({
      uid: 1001,
      platform: "linux",
      listing,
      ledgerText: ledgerOf(["runs on both"]),
    });
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain("uid 1001");
    expect(problems[0]).toContain("Repair:");
  });

  test("a root job that ran fewer root tests than listed names each missing test", () => {
    const problems = rootTestGateProblems({
      uid: 0,
      platform: "darwin",
      listing,
      ledgerText: ledgerOf(["runs on both"]),
    });
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('"runs on darwin only"');
    expect(problems[0]).toContain("sample.test.ts");
    expect(problems[0]).toContain("Repair:");
  });

  test.each([
    ["no ledger file", undefined],
    ["an empty ledger", ""],
    ["a ledger of lines that are not records", 'not json\n{"title": 7}\n[]\n'],
    ["a ledger naming other tests", ledgerOf(["some other test"])],
  ] as const)("%s leaves the listed test missing", (_title, ledgerText) => {
    const problems = rootTestGateProblems({
      uid: 0,
      platform: "linux",
      listing,
      ledgerText,
    });
    expect(problems.join("\n")).toContain('"runs on both"');
  });

  test("a platform with no listed root test is refused instead of passing on nothing", () => {
    const problems = rootTestGateProblems({
      uid: 0,
      platform: "linux",
      listing: listRootTests(
        "darwin-only.test.ts",
        'rootTest("darwin thing", ["darwin"], async () => {});\n',
      ),
      ledgerText: "",
    });
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain("no root test");
  });

  test("two root tests sharing a title are refused, because the ledger could not tell them apart", () => {
    const twice = listRootTests(
      "twice.test.ts",
      'rootTest("same", ["linux"], async () => {});\nrootTest("same", ["linux"], async () => {});\n',
    );
    const problems = rootTestGateProblems({
      uid: 0,
      platform: "linux",
      listing: twice,
      ledgerText: ledgerOf(["same"]),
    });
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('"same"');
  });

  test("a root test enters the ledger only after its body passes, in the form the gate reads", async () => {
    const folder = testFolder("ac8-root-ledger-");
    try {
      const ledger = join(folder, "ledger.jsonl");
      const failure = await runRootTestBody(
        "runs on both",
        () => Promise.reject(new Error("the body failed")),
        ledger,
      ).then(
        () => "passed",
        (error: unknown) => String(error),
      );
      expect(failure).toContain("the body failed");
      expect(existsSync(ledger)).toBe(false);
      let bodyRan = false;
      await runRootTestBody(
        "runs on both",
        () => {
          bodyRan = true;
          return Promise.resolve();
        },
        ledger,
      );
      expect(bodyRan).toBe(true);
      expect(
        rootTestGateProblems({
          uid: 0,
          platform: "linux",
          listing,
          ledgerText: readFileSync(ledger, "utf8"),
        }),
      ).toEqual([]);
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
  });

  test.skipIf(process.getuid?.() === 0)(
    "the gate script, run by a user who is not root, exits 1 and names the cause and its repair",
    () => {
      const folder = testFolder("ac8-root-gate-");
      try {
        const ledger = join(folder, "ledger.jsonl");
        writeFileSync(ledger, ledgerOf([everyPlatformTitle]));
        const ran = Bun.spawnSync(
          [
            process.execPath,
            join(repoRoot, "scripts", "root-test-gate.ts"),
            "--ledger",
            ledger,
          ],
          { cwd: repoRoot, stdout: "pipe", stderr: "pipe", timeout: 30_000 },
        );
        expect(ran.exitCode).toBe(1);
        expect(ran.stdout.toString()).toBe("");
        expect(ran.stderr.toString()).toContain("not root");
        expect(ran.stderr.toString()).toContain("Repair:");
      } finally {
        rmSync(folder, { recursive: true, force: true });
      }
    },
  );
});

describe("root-coverage gate: this repository's root tests and the jobs that run them", () => {
  test("the listed root tests are exactly these, each on its platforms", () => {
    const listed = [...contractFiles()].flatMap(([name, source]) => {
      const listing = listRootTests(name, source);
      expect(listing.problems).toEqual([]);
      return listing.tests;
    });
    expect(listed).toEqual([
      ...[
        "as real root on Linux, Service front reads service-anchor.json, drops to _ac-<label> with close_range FD closure, delivers 3 secrets, and journals under root-only-private Service state",
        "as real root on Linux, a non-root Service front invocation is refused with DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT and writes no Service state",
        "as real root on Linux, a Service rule whose Service user is absent answers failed and starts nothing",
        "as real root on Linux, a failing Service rule hits the 5-launch crash-loop bound, writes a crash-loop Refused marker, and later starts read nothing",
        "as real root on Linux, a missing secret leaves a secret-missing Refused marker and later starts read nothing",
      ].map((title) => ({
        file: "service-launch-linux-root.test.ts",
        title,
        platforms: ["linux"],
      })),
      {
        file: "service-launch-root.test.ts",
        title: everyPlatformTitle,
        platforms: ["linux", "darwin"],
      },
      {
        file: "service-launch-root.test.ts",
        title: launchdTitle,
        platforms: ["darwin"],
      },
      ...[
        "a Service launch is journalled under a root-only-private Service state folder that holds its ledger",
        "an edited launchd job naming root's group and another user's environment still runs the server as the Service user",
        "an edited launchd job naming another user starts a front that is not root: no server starts and no Service state is written",
        unknownUserTitle,
        "launchd restarts a failing Service rule until its fifth launch, then the Service front writes a crash-loop marker and later starts read nothing",
        "a missing secret is started exactly once: the Service front leaves a secret-missing marker and launchd's restarts read nothing",
        "golden path on macOS: plan, core-dump limit 0, 0640 log rotation across two newsyslog runs, crash-loop restart, and status",
      ].map((title) => ({
        file: "service-launch-root.test.ts",
        title,
        platforms: ["darwin"],
      })),
    ]);
  });

  test("every root test file runs under sudo, followed by the gate, in a job on each of its platforms", () => {
    const files = contractFiles();
    const yamls = workflowYamls();
    expect(findUncoveredRootContractTests(files, yamls)).toEqual([]);

    const withUnlisted = new Map(files);
    withUnlisted.set(
      "synthetic-root.test.ts",
      'rootTest("synthetic", ["linux", "darwin"], async () => {});\n',
    );
    expect(findUncoveredRootContractTests(withUnlisted, yamls)).toEqual([
      "synthetic-root.test.ts (darwin)",
      "synthetic-root.test.ts (linux)",
    ]);
  });

  test.each([
    [
      "sudo removed",
      (yaml: string) =>
        yaml.replaceAll(
          /sudo env "PATH=\$PATH" "ROOT_TEST_LEDGER=\$ROOT_TEST_LEDGER" /g,
          "",
        ),
    ],
    [
      "the root test line commented out",
      (yaml: string) =>
        yaml.replaceAll(
          /sudo env "PATH=\$PATH" "ROOT_TEST_LEDGER/g,
          '# sudo env "PATH=$PATH" "ROOT_TEST_LEDGER',
        ),
    ],
    [
      "the gate command removed",
      (yaml: string) => yaml.replaceAll(/^.*check:root-tests.*\n/gm, ""),
    ],
    [
      "the root test file dropped from the command",
      (yaml: string) =>
        yaml.replaceAll(
          /(ROOT_TEST_LEDGER" bun run test) tests\/contract\/service-launch-root\.test\.ts(?: tests\/contract\/service-launch-linux-root\.test\.ts)?/g,
          "$1 tests/contract/cli.test.ts",
        ),
    ],
  ] as const)("with %s, both platforms are uncovered", (_title, damage) => {
    const damaged = workflowYamls().map(damage);
    expect(damaged).not.toEqual(workflowYamls());
    expect(findUncoveredRootContractTests(contractFiles(), damaged)).toEqual([
      "service-launch-linux-root.test.ts (linux)",
      "service-launch-root.test.ts (darwin)",
      "service-launch-root.test.ts (linux)",
    ]);
  });

  test("a darwin root test that only an ubuntu job runs is still uncovered on darwin", () => {
    const [linuxRoot] = workflowYamls();
    expect(
      findUncoveredRootContractTests(contractFiles(), [linuxRoot ?? ""]),
    ).toEqual(["service-launch-root.test.ts (darwin)"]);
  });
});
