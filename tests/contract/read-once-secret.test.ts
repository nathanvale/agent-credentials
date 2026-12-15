import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { inspect } from "node:util";
import { ReadOnceSecret } from "../../src/shared/read-once-secret.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  sha256Hex,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import {
  collectFilesRecursively,
  createSecretScanWorkspace,
  type ObservableSinks,
  readLeakyOpMarkers,
  runCredentialsSubprocess,
  scanCapturedRun,
  scanSinksForLeaks,
  setupPrintingChildSuite,
  writeCliRunner,
  writeDiagnosticsProbeRecord,
  writeLeakyOpDouble,
  writePrintingChild,
} from "../support/read-once-secret-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("spec check 7: ReadOnceSecret redaction and five-sink secret leak scan", () => {
  test("ReadOnceSecret redacts across all string, JSON, and inspect forms for a generated class of secret shapes", () => {
    const secretShapes: readonly string[] = [
      `ascii-secret-${randomBytes(8).toString("hex")}`,
      '{"token":"quoted-json-secret-987"}',
      "multiline-secret\nsecond-line\r\nthird-line",
      "regex-meta-secret-[a-z]+(foo|bar)$^.*",
      "unicode-secret-café-東京-🔐",
      `long-token-${"k9".repeat(64)}`,
    ];

    for (const secretValue of secretShapes) {
      const holder = new ReadOnceSecret(secretValue);

      const coercedTemplate = [holder].join("");
      expect(String(holder)).toBe("[REDACTED]");
      expect(holder.toString()).toBe("[REDACTED]");
      expect(coercedTemplate).toBe("[REDACTED]");
      expect(JSON.stringify(holder)).toBe('"[REDACTED]"');
      expect(JSON.stringify({ secret: holder })).toBe(
        '{"secret":"[REDACTED]"}',
      );
      expect(inspect(holder)).toBe("[REDACTED]");
      expect(Bun.inspect(holder)).toBe("[REDACTED]");
      expect(Object.keys(holder)).toEqual([]);

      const serializedForms = [
        String(holder),
        holder.toString(),
        coercedTemplate,
        JSON.stringify(holder),
        JSON.stringify({ secret: holder }),
        inspect(holder),
        Bun.inspect(holder),
      ];
      for (const rendered of serializedForms) {
        expect(rendered).not.toContain(secretValue);
      }

      expect(holder.consume()).toBe(secretValue);

      let thrownMessage = "";
      try {
        holder.consume();
      } catch (error) {
        thrownMessage = error instanceof Error ? error.message : String(error);
      }
      expect(thrownMessage).toContain("READ_ONCE_SECRET_CONSUMED");
      expect(thrownMessage).not.toContain(secretValue);

      expect(String(holder)).toBe("[REDACTED]");
      expect(JSON.stringify(holder)).toBe('"[REDACTED]"');
      expect(inspect(holder)).toBe("[REDACTED]");
      expect(Bun.inspect(holder)).toBe("[REDACTED]");
    }
  });

  test("approved program printing secret and args to stdout and stderr leaves zero bytes across all five sinks", async () => {
    const root = testFolder("ac6-check7-child-");
    try {
      const ws = createSecretScanWorkspace(root);
      const secretValue = `SECRET_SENTINEL_${randomBytes(10).toString("hex")}`;
      const argOne = `ARG_ALPHA_${randomBytes(6).toString("hex")}`;
      const argTwo = `ARG_BETA_${randomBytes(6).toString("hex")}`;
      const expectedArgs: readonly string[] = [argOne, argTwo];
      const forbiddenValues = [secretValue, argOne, argTwo];

      const suite = setupPrintingChildSuite(
        root,
        ws,
        secretValue,
        expectedArgs,
      );

      for (const entry of suite.cases) {
        rmSync(entry.markerFile, { force: true });
        const ran = runCredentialsSubprocess(
          suite.runnerPath,
          [
            "exec",
            "--label",
            entry.label,
            "--program",
            entry.program,
            "--arg",
            argOne,
            "--arg",
            argTwo,
            "--json",
          ],
          ws.callerFolder,
        );
        expect(ran.exitCode).toBe(entry.expectedExit);
        expect(existsSync(entry.markerFile)).toBe(true);
        expect(readFileSync(entry.markerFile, "utf8")).toBe("printed");
        const envelope: unknown = JSON.parse(ran.stdout);
        expect(envelope).toMatchObject({
          result: { causeCode: entry.expectedCause },
        });
        expect(
          scanCapturedRun(ran, JSON.stringify(envelope), ws, forbiddenValues),
        ).toEqual({ clean: true, hits: [] });
      }

      expect(collectFilesRecursively(ws.stateRoot).length).toBeGreaterThan(0);

      const probeMarker = `DIAG_PROBE_${randomBytes(6).toString("hex")}`;
      const diagnosticsFile = await writeDiagnosticsProbeRecord(
        ws.diagnosticsStateHome,
        probeMarker,
      );
      expect(diagnosticsFile).not.toBeNull();
      if (diagnosticsFile === null) return;
      expect(collectFilesRecursively(ws.diagnosticsStateHome)).toContain(
        diagnosticsFile,
      );
      expect(
        scanCapturedRun({ stdout: "", stderr: "" }, "", ws, [probeMarker]),
      ).toEqual({
        clean: false,
        hits: [{ sink: `diagnostics:${diagnosticsFile}`, needle: probeMarker }],
      });
      expect(
        scanCapturedRun({ stdout: "", stderr: "" }, "", ws, forbiddenValues),
      ).toEqual({ clean: true, hits: [] });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("op double leaking secret in stdout and stderr errors leaves zero bytes across all five sinks for exec, check, and check --label", () => {
    const root = testFolder("ac6-check7-op-");
    try {
      const ws = createSecretScanWorkspace(root);
      const secretValue = `OP_ERROR_SECRET_${randomBytes(10).toString("hex")}`;
      const argSentinel = `OP_ARG_VALUE_${randomBytes(6).toString("hex")}`;
      const forbiddenValues = [secretValue, argSentinel];
      const opMarkerFile = join(root, "op-leak-marker.jsonl");

      const opDouble = writeLeakyOpDouble(root, {
        fileName: "op-leaky-error.ts",
        secretValue,
        failWithLeak: true,
        markerFile: opMarkerFile,
      });

      const unusedChildMarker = join(root, "unused-child.marker");
      const unusedChild = writePrintingChild(root, {
        fileName: "unused-child.ts",
        delivery: { kind: "stdin" },
        expectedSecretSha256: sha256Hex(secretValue),
        expectedArgs: [argSentinel],
        markerFile: unusedChildMarker,
        exitCode: 0,
      });

      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              vaultId: makeFixtureId("a"),
              tokenSource: { kind: "host-secret-file", path: ws.tokenPath },
            },
          },
          rules: [
            {
              label: "leaky-op-rule",
              name: "Leaky op error rule",
              program: unusedChild,
              args: [argSentinel],
              cwd: ws.workingFolder,
              secrets: [
                {
                  scope: "fixture-scope",
                  reference: makeFixtureOpReference("a", "b", "credential"),
                },
              ],
            },
          ],
        },
      );

      const runnerPath = writeCliRunner(root, {
        policyPath,
        stateRoot: ws.stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome: ws.userHome,
        diagnosticsStateHome: ws.diagnosticsStateHome,
      });

      rmSync(opMarkerFile, { force: true });
      const execRan = runCredentialsSubprocess(
        runnerPath,
        [
          "exec",
          "--label",
          "leaky-op-rule",
          "--program",
          unusedChild,
          "--arg",
          argSentinel,
          "--json",
        ],
        ws.callerFolder,
      );
      expect(execRan.exitCode).toBe(3);
      expect(readLeakyOpMarkers(opMarkerFile)).toEqual([
        { subcommand: "read", wroteStdout: true, wroteStderr: true },
      ]);
      expect(existsSync(unusedChildMarker)).toBe(false);
      const execEnvelope: unknown = JSON.parse(execRan.stdout);
      expect(execEnvelope).toMatchObject({
        result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
      });
      expect(
        scanCapturedRun(
          execRan,
          JSON.stringify(execEnvelope),
          ws,
          forbiddenValues,
        ),
      ).toEqual({ clean: true, hits: [] });

      rmSync(opMarkerFile, { force: true });
      const checkRan = runCredentialsSubprocess(
        runnerPath,
        ["check", "--json"],
        ws.callerFolder,
      );
      expect(checkRan.exitCode).toBe(0);
      expect(readLeakyOpMarkers(opMarkerFile)).toEqual([
        { subcommand: "vault get", wroteStdout: true, wroteStderr: true },
      ]);
      const checkEnvelope: unknown = JSON.parse(checkRan.stdout);
      expect(checkEnvelope).toMatchObject({
        result: {
          causeCode: "SUCCESS_UNCHANGED",
          data: {
            scopes: [{ scope: "fixture-scope", readiness: "unavailable" }],
          },
        },
      });
      expect(
        scanCapturedRun(
          checkRan,
          JSON.stringify(checkEnvelope),
          ws,
          forbiddenValues,
        ),
      ).toEqual({ clean: true, hits: [] });

      rmSync(opMarkerFile, { force: true });
      const checkLabelRan = runCredentialsSubprocess(
        runnerPath,
        ["check", "--label", "leaky-op-rule", "--json"],
        ws.callerFolder,
      );
      expect(checkLabelRan.exitCode).toBe(0);
      expect(readLeakyOpMarkers(opMarkerFile)).toEqual([
        { subcommand: "item get", wroteStdout: true, wroteStderr: true },
      ]);
      const checkLabelEnvelope: unknown = JSON.parse(checkLabelRan.stdout);
      expect(checkLabelEnvelope).toMatchObject({
        result: {
          causeCode: "SUCCESS_UNCHANGED",
          data: { label: "leaky-op-rule", readiness: "unavailable" },
        },
      });
      expect(
        scanCapturedRun(
          checkLabelRan,
          JSON.stringify(checkLabelEnvelope),
          ws,
          forbiddenValues,
        ),
      ).toEqual({ clean: true, hits: [] });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("negative control: planted debug print leaking secret or arg through real subprocess capture and file sinks fails the leak scan", () => {
    const root = testFolder("ac6-check7-nc-");
    try {
      const ws = createSecretScanWorkspace(root);
      const diagnosticsRoot = join(root, "diagnostics");
      const stateRoot = join(root, "state-nc");
      mkdirSync(diagnosticsRoot, { recursive: true, mode: 0o700 });
      mkdirSync(stateRoot, { recursive: true, mode: 0o700 });

      const secretValue = `PLANTED_SECRET_${randomBytes(8).toString("hex")}`;
      const argValue = `PLANTED_ARG_${randomBytes(6).toString("hex")}`;
      const forbidden = [secretValue, argValue];

      const opDouble = writeLeakyOpDouble(root, {
        fileName: "op-nc.ts",
        secretValue,
        failWithLeak: false,
      });
      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              vaultId: makeFixtureId("a"),
              tokenSource: { kind: "host-secret-file", path: ws.tokenPath },
            },
          },
          rules: [],
        },
      );

      const stderrLeakRunner = writeCliRunner(root, {
        fileName: "run-planted-stderr.ts",
        policyPath,
        stateRoot: ws.stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome: ws.userHome,
        diagnosticsStateHome: ws.diagnosticsStateHome,
        plantedLeak: { stderr: `debug secret=${secretValue}\n` },
      });
      const stderrRan = runCredentialsSubprocess(
        stderrLeakRunner,
        ["check", "--json"],
        ws.callerFolder,
      );
      expect(stderrRan.exitCode).toBe(0);
      const stderrEnvelope: unknown = JSON.parse(stderrRan.stdout);
      const stderrSubprocessLeak = scanCapturedRun(
        stderrRan,
        JSON.stringify(stderrEnvelope),
        ws,
        forbidden,
      );
      expect(stderrSubprocessLeak.clean).toBe(false);
      expect(stderrSubprocessLeak.hits).toEqual([
        { sink: "stderr", needle: secretValue },
      ]);

      const stdoutLeakRunner = writeCliRunner(root, {
        fileName: "run-planted-stdout.ts",
        policyPath,
        stateRoot: ws.stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome: ws.userHome,
        diagnosticsStateHome: ws.diagnosticsStateHome,
        plantedLeak: { stdout: `debug arg=${argValue}\n` },
      });
      const stdoutRan = runCredentialsSubprocess(
        stdoutLeakRunner,
        ["check", "--json"],
        ws.callerFolder,
      );
      expect(stdoutRan.exitCode).toBe(0);
      const stdoutSubprocessLeak = scanCapturedRun(
        stdoutRan,
        "",
        ws,
        forbidden,
      );
      expect(stdoutSubprocessLeak.clean).toBe(false);
      expect(stdoutSubprocessLeak.hits).toEqual([
        { sink: "stdout", needle: argValue },
      ]);

      const cleanBase: ObservableSinks = {
        stdout: '{"result":{"causeCode":"SUCCESS_COMPLETED"}}',
        stderr: "",
        envelopeJson: '{"result":{"causeCode":"SUCCESS_COMPLETED"}}',
        diagnosticsRoot,
        stateRoot,
      };
      expect(scanSinksForLeaks(cleanBase, forbidden)).toEqual({
        clean: true,
        hits: [],
      });

      const diagnosticsFile = join(diagnosticsRoot, "run.jsonl");
      writeFileSync(diagnosticsFile, `{"debug":"${secretValue}"}\n`, {
        mode: 0o600,
      });
      const diagnosticsLeak = scanSinksForLeaks(cleanBase, forbidden);
      expect(diagnosticsLeak.clean).toBe(false);
      expect(diagnosticsLeak.hits).toEqual([
        { sink: `diagnostics:${diagnosticsFile}`, needle: secretValue },
      ]);
      rmSync(diagnosticsFile);

      const journalFile = join(stateRoot, "case.jsonl");
      writeFileSync(journalFile, `{"arg":"${argValue}"}\n`, { mode: 0o600 });
      const journalLeak = scanSinksForLeaks(cleanBase, forbidden);
      expect(journalLeak.clean).toBe(false);
      expect(journalLeak.hits).toEqual([
        { sink: `journal:${journalFile}`, needle: argValue },
      ]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
