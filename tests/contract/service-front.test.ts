import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import {
  closeSync,
  constants,
  existsSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { runBuildRelease } from "../../scripts/build-release.ts";
import { checkSecretZeroization } from "../../scripts/native-source-scan.ts";
import {
  frontDeliveryVariable,
  frontLabel,
  frontServerArguments,
  mustRun,
  removeServiceFrontWorkspace,
  type ServiceFrontWorkspace,
  setupServiceFrontWorkspace,
  startServiceFront,
  stopServiceFront,
} from "../support/service-front-fixtures.ts";
import { fnv1a64, readServerReport } from "../support/service-front-report.ts";
import {
  readJournalEntries,
  startedServiceLaunches,
} from "../support/service-launch-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repoRoot = join(import.meta.dir, "../..");
const runsAsRoot = process.getuid?.() === 0;
const fixedServicePath = [join("/", "usr", "bin"), join("/", "bin")].join(":");

function envelopeOf(standardOutput: string): {
  readonly message: string;
  readonly result: Readonly<Record<string, unknown>>;
} {
  const parsed: unknown = JSON.parse(standardOutput);
  const fields = new Map<string, unknown>(
    typeof parsed === "object" && parsed !== null ? Object.entries(parsed) : [],
  );
  const result = fields.get("result");
  if (typeof result !== "object" || result === null) {
    throw new Error(`No result in the command's output: ${standardOutput}`);
  }
  return {
    message: String(fields.get("message")),
    result: Object.fromEntries(Object.entries(result)),
  };
}

function resultOf(standardOutput: string): Readonly<Record<string, unknown>> {
  return envelopeOf(standardOutput).result;
}

describe.if(process.platform === "darwin" && !runsAsRoot)(
  "Service front hand-off",
  () => {
    let workspace: ServiceFrontWorkspace | undefined;

    function requireWorkspace(): ServiceFrontWorkspace {
      if (workspace === undefined) throw new Error("No workspace was built.");
      return workspace;
    }

    beforeAll(() => {
      workspace = setupServiceFrontWorkspace(repoRoot);
    }, 180_000);

    afterAll(() => {
      removeServiceFrontWorkspace(workspace);
    });

    test("the front becomes the server: the secret only in its environment, no descriptor 3, a fixed PATH, default signals, an appended log, a pid file and one started launch", async () => {
      const ws = requireWorkspace();
      const label = frontLabel.starts;
      const logFile = join(ws.logFolder, `${label}.log`);
      const pidFile = join(ws.runFolder, `${label}.pid`);
      const startedBefore = startedServiceLaunches(ws.stateRoot).length;

      const run = startServiceFront(ws, ws.frontBin, label);
      try {
        const report = await readServerReport(ws, label, run);
        expect(report).toEqual({
          pid: run.pid,
          uid: ws.uid,
          euid: ws.uid,
          gid: ws.gid,
          egid: ws.gid,
          groups: report.groups,
          workingFolder: ws.workingFolder,
          argv: [
            ws.serverBin,
            ws.reportPath(label),
            frontDeliveryVariable,
            ...frontServerArguments,
          ],
          environmentNames: ["PATH", frontDeliveryVariable],
          path: fixedServicePath,
          secretPresent: true,
          secretLength: Buffer.byteLength(ws.secretValue),
          secretHash: fnv1a64(ws.secretValue),
          openDescriptors: [0, 1, 2],
          standardOutputAppends: true,
          blockedSignals: [],
          ignoredSignals: [],
          parentPid: process.pid,
        });
        expect([...report.groups].sort()).toEqual(
          [...new Set(process.getgroups?.() ?? [])].sort(),
        );
        expect(readFileSync(pidFile, "utf8")).toBe(`${String(run.pid)}\n`);
        const output = await run.standardOutput;
        expect(resultOf(output)).toMatchObject({
          causeCode: "SUCCESS_COMPLETED",
          data: { label, serviceUser: `_ac-${label}` },
        });
        expect(output).not.toContain(ws.secretValue);
        expect(await run.standardError).toBe("");
        expect(startedServiceLaunches(ws.stateRoot)).toHaveLength(
          startedBefore + 1,
        );
      } finally {
        expect(await stopServiceFront(run)).toBe(0);
      }
      expect(readFileSync(logFile, "utf8")).toBe(
        "SERVER_STANDARD_OUTPUT_LINE\nSERVER_STANDARD_ERROR_LINE\n",
      );

      rmSync(ws.reportPath(label));
      const again = startServiceFront(ws, ws.frontBin, label);
      try {
        const report = await readServerReport(ws, label, again);
        expect(report.pid).toBe(again.pid);
        expect(readFileSync(pidFile, "utf8")).toBe(`${String(again.pid)}\n`);
      } finally {
        await stopServiceFront(again);
      }
      expect(readFileSync(logFile, "utf8")).toBe(
        "SERVER_STANDARD_OUTPUT_LINE\nSERVER_STANDARD_ERROR_LINE\n".repeat(2),
      );
    }, 60_000);

    const refusedStarts: readonly (readonly [
      string,
      string,
      (ws: ServiceFrontWorkspace, label: string) => () => void,
    ])[] = [
      [frontLabel.noExecutable, "executable-missing", () => () => undefined],
      [
        frontLabel.noWorkingFolder,
        "working-folder-unavailable",
        () => () => undefined,
      ],
      [
        frontLabel.linkedLog,
        "log-unavailable",
        (ws, label) => {
          const target = join(ws.root, "linked-log-target");
          writeFileSync(target, "");
          symlinkSync(target, join(ws.logFolder, `${label}.log`));
          return () => {
            expect(readFileSync(target, "utf8")).toBe("");
          };
        },
      ],
      [
        frontLabel.twiceLinkedLog,
        "log-unavailable",
        (ws, label) => {
          const log = join(ws.logFolder, `${label}.log`);
          writeFileSync(log, "");
          linkSync(log, join(ws.root, "second-name-for-the-log"));
          return () => {
            expect(readFileSync(log, "utf8")).toBe("");
          };
        },
      ],
      [
        frontLabel.pipeLog,
        "log-unavailable",
        (ws, label) => {
          const log = join(ws.logFolder, `${label}.log`);
          mustRun([join("/", "usr", "bin", "mkfifo"), log], ws.root);
          const reader = openSync(log, constants.O_RDWR);
          return () => {
            closeSync(reader);
          };
        },
      ],
      [
        frontLabel.blockedPid,
        "pid-file-unavailable",
        (ws, label) => {
          mkdirSync(join(ws.runFolder, `${label}.pid`), { recursive: true });
          return () => undefined;
        },
      ],
      [
        frontLabel.linkedPid,
        "pid-file-unavailable",
        (ws, label) => {
          const target = join(ws.root, "linked-pid-target");
          writeFileSync(target, "untouched");
          symlinkSync(target, join(ws.runFolder, `${label}.pid`));
          return () => {
            expect(readFileSync(target, "utf8")).toBe("untouched");
          };
        },
      ],
    ];

    test.each(refusedStarts)(
      "a front that cannot start %s answers failed (%s) over the pipe, exits non-zero, and no started launch is journalled",
      async (label, cause, plant) => {
        const ws = requireWorkspace();
        const pidFile = join(ws.runFolder, `${label}.pid`);
        const check = plant(ws, label);
        const startedBefore = startedServiceLaunches(ws.stateRoot).length;

        const run = startServiceFront(ws, ws.frontBin, label);
        try {
          expect(await run.exited).toBe(3);
          const envelope = envelopeOf(await run.standardOutput);
          expect(envelope.result).toMatchObject({
            causeCode: "DOMAIN_CREDENTIALS_SERVICE_HANDOFF_FAILED",
            outcome: "failed",
            transactionState: "unknown",
          });
          expect(envelope.message).toContain(
            `could not start the program (${cause})`,
          );
          const standardError = await run.standardError;
          expect(standardError).toContain(`(${cause})`);
          expect(standardError).toContain("Repair:");
          expect(standardError).not.toContain(ws.secretValue);
          expect(existsSync(ws.reportPath(label))).toBe(false);
          expect(startedServiceLaunches(ws.stateRoot)).toHaveLength(
            startedBefore,
          );
          if (cause !== "pid-file-unavailable" && existsSync(pidFile)) {
            expect(readFileSync(pidFile, "utf8")).toBe("");
          }
          check();
        } finally {
          await stopServiceFront(run);
        }
      },
      60_000,
    );

    test("a missing secret reaches the front as a refused outcome: it answers failed (secret-missing), starts nothing and the command reports the secret missing", async () => {
      const ws = requireWorkspace();
      const label = frontLabel.missingSecret;
      const run = startServiceFront(ws, ws.frontBin, label);
      try {
        expect(await run.exited).toBe(3);
        expect(resultOf(await run.standardOutput)).toMatchObject({
          causeCode: "DOMAIN_CREDENTIALS_MISSING",
          outcome: "refused",
          transactionState: "unchanged",
        });
        expect(await run.standardError).toContain("(secret-missing)");
        expect(existsSync(ws.reportPath(label))).toBe(false);
        expect(existsSync(join(ws.logFolder, `${label}.log`))).toBe(false);
        expect(existsSync(join(ws.runFolder, `${label}.pid`))).toBe(false);
      } finally {
        await stopServiceFront(run);
      }
    }, 60_000);

    test("a non-root caller of the real binaries is refused with DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT and nothing is started, logged or journalled", async () => {
      const ws = requireWorkspace();
      const label = frontLabel.starts;
      rmSync(ws.reportPath(label), { force: true });
      const logFile = join(ws.logFolder, `${label}.log`);
      const logBefore = existsSync(logFile)
        ? readFileSync(logFile, "utf8")
        : "";
      const journalBefore = readJournalEntries(ws.stateRoot).length;

      const run = startServiceFront(ws, ws.agentFrontBin, label);
      try {
        expect(await run.exited).toBe(3);
      } finally {
        await stopServiceFront(run);
      }
      expect(resultOf(await run.standardOutput)).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT",
        outcome: "refused",
        exitCode: 3,
      });
      expect(String(resultOf(await run.standardOutput).repairAction)).toContain(
        "run-as-root",
      );
      expect(await run.standardError).toBe("");
      expect(existsSync(ws.reportPath(label))).toBe(false);
      expect(existsSync(logFile) ? readFileSync(logFile, "utf8") : "").toBe(
        logBefore,
      );
      expect(readJournalEntries(ws.stateRoot)).toHaveLength(journalBefore);
    }, 60_000);

    test("a release-shaped launcher carries no test seam, and each test build carries its own", async () => {
      const ws = requireWorkspace();
      const outDir = testFolder("ac8-release-shaped-");
      try {
        const built = await runBuildRelease(
          [
            "--out-dir",
            outDir,
            "--expect-uid",
            String(ws.uid),
            "--allow-non-root-for-tests",
          ],
          repoRoot,
        );
        expect(built).toMatchObject({ ok: true });
        const release = readFileSync(join(outDir, "credentials"));
        const selfSwitchMark = "test-user-switch-as-root";
        const pauseMark = ".resume";
        expect(release.includes(selfSwitchMark)).toBe(false);
        expect(release.includes(pauseMark)).toBe(false);
        expect(release.includes("front-not-root")).toBe(true);
        expect(readFileSync(ws.frontBin).includes(selfSwitchMark)).toBe(true);
        expect(readFileSync(ws.frontBin).includes(pauseMark)).toBe(false);
        expect(readFileSync(ws.pausingFrontBin).includes(pauseMark)).toBe(true);
      } finally {
        rmSync(outDir, { recursive: true, force: true });
      }
    }, 120_000);
  },
);

describe("Service front source gates", () => {
  const forbiddenLaunchdHelpers = [
    "compileTestBinary",
    "compileServiceFront",
    "compileReleaseShapedBin",
    "buildPauseControl",
  ] as const;

  const forbiddenLaunchdTokens = [
    "CRED_TEST_PAUSE_FOLDER",
    "CRED_TEST_SERVICE_USER_SELF",
    "CRED_TEST_KEYCHAIN_PATH",
    "BUILD_KEYCHAIN_SECRET_VALUE",
    "in-memory-test",
  ] as const;

  function findTestOnlyLaunchdWiring(
    sourceText: string,
    options: { readonly requireReleaseBuild: boolean },
  ): string[] {
    const sourceFile = ts.createSourceFile(
      "launchd-fixture.ts",
      sourceText,
      ts.ScriptTarget.Latest,
      true,
    );
    const findings: string[] = [];
    let callsRunBuildRelease = false;

    const visit = (node: ts.Node): void => {
      if (
        ts.isCallExpression(node) &&
        ts.isIdentifier(node.expression) &&
        node.expression.text === "runBuildRelease"
      ) {
        callsRunBuildRelease = true;
      }
      if (ts.isIdentifier(node)) {
        for (const helper of forbiddenLaunchdHelpers) {
          if (node.text === helper) findings.push(`helper:${helper}`);
        }
      }
      if (
        ts.isStringLiteral(node) ||
        ts.isNoSubstitutionTemplateLiteral(node) ||
        ts.isTemplateHead(node) ||
        ts.isTemplateMiddle(node) ||
        ts.isTemplateTail(node)
      ) {
        for (const token of forbiddenLaunchdTokens) {
          if (node.text.includes(token)) findings.push(`token:${token}`);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sourceFile);

    if (options.requireReleaseBuild && !callsRunBuildRelease) {
      findings.push("missing:runBuildRelease");
    }
    return [...new Set(findings)].sort();
  }

  test("native/service-front.c wipes its launch plan with memset_s, and the gate notices when the wipe is gone", () => {
    const source = readFileSync(
      join(repoRoot, "native", "service-front.c"),
      "utf8",
    );
    expect(checkSecretZeroization(source, "launch_plan")).toBe(true);
    expect(checkSecretZeroization(source)).toBe(false);
    const withoutWipe = source.replaceAll(
      /memset_s\(&launch_plan,[^;]*;/g,
      ";",
    );
    expect(withoutWipe).not.toBe(source);
    expect(checkSecretZeroization(withoutWipe, "launch_plan")).toBe(false);
  });

  test("launchd root fixture uses build:release with zero test-only defines or baked-in secrets, and each seeded fault fails", () => {
    const cleanSource =
      'import { runBuildRelease } from "../../scripts/build-release.ts";\nawait runBuildRelease(["--out-dir", "/tmp/out"], "/repo");\n';
    expect(
      findTestOnlyLaunchdWiring(cleanSource, { requireReleaseBuild: true }),
    ).toEqual([]);
    expect(
      findTestOnlyLaunchdWiring("export const empty = 1;\n", {
        requireReleaseBuild: true,
      }),
    ).toEqual(["missing:runBuildRelease"]);

    for (const helper of forbiddenLaunchdHelpers) {
      expect(
        findTestOnlyLaunchdWiring(`${cleanSource}${helper}();\n`, {
          requireReleaseBuild: true,
        }),
      ).toEqual([`helper:${helper}`]);
    }
    for (const token of forbiddenLaunchdTokens) {
      expect(
        findTestOnlyLaunchdWiring(
          `${cleanSource}const flag = \`-D${token}=\${value}\`;\n`,
          { requireReleaseBuild: true },
        ),
      ).toEqual([`token:${token}`]);
    }

    const launchdFixtureSource = readFileSync(
      join(repoRoot, "tests", "support", "service-launch-root-fixtures.ts"),
      "utf8",
    );
    expect(
      findTestOnlyLaunchdWiring(launchdFixtureSource, {
        requireReleaseBuild: true,
      }),
    ).toEqual([]);

    const launchdTestSource = readFileSync(
      join(repoRoot, "tests", "contract", "service-launch-root.test.ts"),
      "utf8",
    );
    expect(
      findTestOnlyLaunchdWiring(launchdTestSource, {
        requireReleaseBuild: false,
      }),
    ).toEqual([]);

    const frontFixtureSource = readFileSync(
      join(repoRoot, "tests", "support", "service-front-fixtures.ts"),
      "utf8",
    );
    const frontFixtureAst = ts.createSourceFile(
      "service-front-fixtures.ts",
      frontFixtureSource,
      ts.ScriptTarget.Latest,
      true,
    );
    const claimsReleaseShaped: string[] = [];
    const checkFrontNames = (node: ts.Node): void => {
      if (ts.isIdentifier(node) && node.text === "compileReleaseShapedBin") {
        claimsReleaseShaped.push(node.text);
      }
      ts.forEachChild(node, checkFrontNames);
    };
    checkFrontNames(frontFixtureAst);
    expect(claimsReleaseShaped).toEqual([]);
  });
});
