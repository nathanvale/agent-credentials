import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { inspect } from "node:util";
import { ReadOnceSecret } from "../../src/shared/read-once-secret.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
import {
  collectFilesRecursively,
  type ObservableSinks,
  runCredentialsSubprocess,
  scanSinksForLeaks,
  writeCliRunner,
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

  test("approved program printing secret and args to stdout and stderr leaves zero bytes across all five sinks", () => {
    const root = testFolder("ac6-check7-child-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const callerFolder = join(root, "caller");
      const stateRoot = join(root, "state");
      const diagnosticsStateHome = join(root, "xdg-state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
      mkdirSync(callerFolder, { recursive: true, mode: 0o700 });
      mkdirSync(diagnosticsStateHome, { recursive: true, mode: 0o700 });
      chmodSync(diagnosticsStateHome, 0o700);

      const secretValue = `SECRET_SENTINEL_${randomBytes(10).toString("hex")}`;
      const argOne = `ARG_ALPHA_${randomBytes(6).toString("hex")}`;
      const argTwo = `ARG_BETA_${randomBytes(6).toString("hex")}`;
      const forbiddenValues = [secretValue, argOne, argTwo];

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, `ops_tok_${randomBytes(8).toString("hex")}\n`, {
        mode: 0o600,
      });
      const opDouble = writeLeakyOpDouble(root, {
        fileName: "op-normal.ts",
        secretValue,
        failWithLeak: false,
      });

      const stdinOkChild = writePrintingChild(root, {
        fileName: "stdin-ok.ts",
        delivery: { kind: "stdin" },
        exitCode: 0,
      });
      const stdinFailChild = writePrintingChild(root, {
        fileName: "stdin-fail.ts",
        delivery: { kind: "stdin" },
        exitCode: 7,
      });
      const envOkChild = writePrintingChild(root, {
        fileName: "env-ok.ts",
        delivery: { kind: "env", variable: "APP_API_TOKEN" },
        exitCode: 0,
      });
      const envFailChild = writePrintingChild(root, {
        fileName: "env-fail.ts",
        delivery: { kind: "env", variable: "APP_API_TOKEN" },
        exitCode: 9,
      });

      const opRef = makeFixtureOpReference("a", "b", "credential");
      const policyPath = writePolicyFile(
        join(root, "policy-dir"),
        "policy.json",
        {
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              vaultId: makeFixtureId("a"),
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "stdin-ok",
              name: "Stdin printing child exit 0",
              scope: "fixture-scope",
              reference: opRef,
              program: stdinOkChild,
              args: [argOne, argTwo],
              cwd: workingFolder,
              delivery: { kind: "stdin" },
            },
            {
              label: "stdin-fail",
              name: "Stdin printing child exit 7",
              scope: "fixture-scope",
              reference: opRef,
              program: stdinFailChild,
              args: [argOne, argTwo],
              cwd: workingFolder,
              delivery: { kind: "stdin" },
            },
            {
              label: "env-ok",
              name: "Env printing child exit 0",
              scope: "fixture-scope",
              reference: opRef,
              program: envOkChild,
              args: [argOne, argTwo],
              cwd: workingFolder,
              delivery: { kind: "env", variable: "APP_API_TOKEN" },
            },
            {
              label: "env-fail",
              name: "Env printing child exit 9",
              scope: "fixture-scope",
              reference: opRef,
              program: envFailChild,
              args: [argOne, argTwo],
              cwd: workingFolder,
              delivery: { kind: "env", variable: "APP_API_TOKEN" },
            },
          ],
        },
      );

      const runnerPath = writeCliRunner(root, {
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
        diagnosticsStateHome,
      });

      const cases = [
        {
          label: "stdin-ok",
          program: stdinOkChild,
          expectedExit: 0,
          expectedCause: "SUCCESS_COMPLETED",
        },
        {
          label: "stdin-fail",
          program: stdinFailChild,
          expectedExit: 3,
          expectedCause: "DOMAIN_CREDENTIALS_CHILD_FAILED",
        },
        {
          label: "env-ok",
          program: envOkChild,
          expectedExit: 0,
          expectedCause: "SUCCESS_COMPLETED",
        },
        {
          label: "env-fail",
          program: envFailChild,
          expectedExit: 3,
          expectedCause: "DOMAIN_CREDENTIALS_CHILD_FAILED",
        },
      ] as const;

      for (const entry of cases) {
        const ran = runCredentialsSubprocess(
          runnerPath,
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
          callerFolder,
        );
        expect(ran.exitCode).toBe(entry.expectedExit);
        const envelope: unknown = JSON.parse(ran.stdout);
        expect(envelope).toMatchObject({
          result: { causeCode: entry.expectedCause },
        });

        const scan = scanSinksForLeaks(
          {
            stdout: ran.stdout,
            stderr: ran.stderr,
            envelopeJson: JSON.stringify(envelope),
            diagnosticsRoot: diagnosticsStateHome,
            stateRoot,
          },
          forbiddenValues,
        );
        expect(scan).toEqual({ clean: true, hits: [] });
      }

      expect(collectFilesRecursively(stateRoot).length).toBeGreaterThan(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("op double leaking secret in stdout and stderr errors leaves zero bytes across all five sinks for exec, check, and check --label", () => {
    const root = testFolder("ac6-check7-op-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const callerFolder = join(root, "caller");
      const stateRoot = join(root, "state");
      const diagnosticsStateHome = join(root, "xdg-state");
      mkdirSync(userHome, { recursive: true, mode: 0o700 });
      mkdirSync(workingFolder, { recursive: true, mode: 0o700 });
      mkdirSync(callerFolder, { recursive: true, mode: 0o700 });
      mkdirSync(diagnosticsStateHome, { recursive: true, mode: 0o700 });
      chmodSync(diagnosticsStateHome, 0o700);

      const secretValue = `OP_ERROR_SECRET_${randomBytes(10).toString("hex")}`;
      const argSentinel = `OP_ARG_VALUE_${randomBytes(6).toString("hex")}`;
      const forbiddenValues = [secretValue, argSentinel];

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, `ops_tok_${randomBytes(8).toString("hex")}\n`, {
        mode: 0o600,
      });
      const opDouble = writeLeakyOpDouble(root, {
        fileName: "op-leaky-error.ts",
        secretValue,
        failWithLeak: true,
      });

      const unusedChild = writePrintingChild(root, {
        fileName: "unused-child.ts",
        delivery: { kind: "stdin" },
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
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "leaky-op-rule",
              name: "Leaky op error rule",
              scope: "fixture-scope",
              reference: makeFixtureOpReference("a", "b", "credential"),
              program: unusedChild,
              args: [argSentinel],
              cwd: workingFolder,
            },
          ],
        },
      );

      const runnerPath = writeCliRunner(root, {
        policyPath,
        stateRoot,
        opPath: opDouble.path,
        opSha256: opDouble.sha256,
        userHome,
        diagnosticsStateHome,
      });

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
        callerFolder,
      );
      expect(execRan.exitCode).toBe(3);
      const execEnvelope: unknown = JSON.parse(execRan.stdout);
      expect(execEnvelope).toMatchObject({
        result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
      });
      expect(
        scanSinksForLeaks(
          {
            stdout: execRan.stdout,
            stderr: execRan.stderr,
            envelopeJson: JSON.stringify(execEnvelope),
            diagnosticsRoot: diagnosticsStateHome,
            stateRoot,
          },
          forbiddenValues,
        ),
      ).toEqual({ clean: true, hits: [] });

      const checkRan = runCredentialsSubprocess(
        runnerPath,
        ["check", "--json"],
        callerFolder,
      );
      expect(checkRan.exitCode).toBe(0);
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
        scanSinksForLeaks(
          {
            stdout: checkRan.stdout,
            stderr: checkRan.stderr,
            envelopeJson: JSON.stringify(checkEnvelope),
            diagnosticsRoot: diagnosticsStateHome,
            stateRoot,
          },
          forbiddenValues,
        ),
      ).toEqual({ clean: true, hits: [] });

      const checkLabelRan = runCredentialsSubprocess(
        runnerPath,
        ["check", "--label", "leaky-op-rule", "--json"],
        callerFolder,
      );
      expect(checkLabelRan.exitCode).toBe(0);
      const checkLabelEnvelope: unknown = JSON.parse(checkLabelRan.stdout);
      expect(checkLabelEnvelope).toMatchObject({
        result: {
          causeCode: "SUCCESS_UNCHANGED",
          data: { label: "leaky-op-rule", readiness: "unavailable" },
        },
      });
      expect(
        scanSinksForLeaks(
          {
            stdout: checkLabelRan.stdout,
            stderr: checkLabelRan.stderr,
            envelopeJson: JSON.stringify(checkLabelEnvelope),
            diagnosticsRoot: diagnosticsStateHome,
            stateRoot,
          },
          forbiddenValues,
        ),
      ).toEqual({ clean: true, hits: [] });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("negative control: planted debug print leaking secret or arg into any sink fails the leak scan", () => {
    const root = testFolder("ac6-check7-nc-");
    try {
      const diagnosticsRoot = join(root, "diagnostics");
      const stateRoot = join(root, "state");
      mkdirSync(diagnosticsRoot, { recursive: true, mode: 0o700 });
      mkdirSync(stateRoot, { recursive: true, mode: 0o700 });

      const secretValue = `PLANTED_SECRET_${randomBytes(8).toString("hex")}`;
      const argValue = `PLANTED_ARG_${randomBytes(6).toString("hex")}`;
      const forbidden = [secretValue, argValue];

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

      const stdoutLeak = scanSinksForLeaks(
        { ...cleanBase, stdout: `debug: ${secretValue}` },
        forbidden,
      );
      expect(stdoutLeak.clean).toBe(false);
      expect(stdoutLeak.hits).toEqual([
        { sink: "stdout", needle: secretValue },
      ]);

      const stderrLeak = scanSinksForLeaks(
        { ...cleanBase, stderr: `debug arg=${argValue}` },
        forbidden,
      );
      expect(stderrLeak.clean).toBe(false);
      expect(stderrLeak.hits).toEqual([{ sink: "stderr", needle: argValue }]);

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
