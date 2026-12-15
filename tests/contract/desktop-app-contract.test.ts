import { describe, expect, test } from "bun:test";
import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { inspect } from "node:util";
import {
  type ProgramRequest,
  type ProgramResult,
  type ProgramsCapability,
  runInProcess,
} from "agent-cli-kernel";
import { buildDesktopAppAdapter } from "../../src/adapters/desktop-app-adapter.ts";
import { readOpMilliseconds } from "../../src/adapters/one-password-cli.ts";
import {
  readAbsolutePath,
  readMilliseconds,
  readOnePasswordAccount,
  readOnePasswordId,
  readOnePasswordSecretReference,
  readSecretScope,
} from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  readOpRecords,
  releaseAdapterNames,
  sha256Hex,
} from "../support/credentials-fixtures.ts";
import {
  assertDesktopCheckRecord,
  assertDesktopReadRecord,
  createReleaseSuiteWorkspace,
  makeRandomFixtureAccount,
  readAdapterReportsMissingOnCheck,
  siblingReleaseAdapter,
} from "../support/desktop-app-fixtures.ts";
import {
  assertSecurityCheckReferenceRecord,
  readSecurityRecords,
} from "../support/keychain-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

describe("spec 2 check 5 and carried round-4: ReadOnceSecret and stall budget", () => {
  test("carried round-4: desktop-app readSecret returns ReadOnceSecret matching double SHA-256 and redacts all representations", async () => {
    const opPath = readAbsolutePath(join("/", "opt", "homebrew", "bin", "op"));
    const userHome = readAbsolutePath(join("/", "Users", "fixture-user"));
    const scope = readSecretScope("desktop-scope");
    const vaultId = readOnePasswordId(makeFixtureId("a"));
    const account = readOnePasswordAccount(makeRandomFixtureAccount());
    const parsedRef = readOnePasswordSecretReference(
      makeFixtureOpReference("a", "b", "credential"),
    );
    if (
      opPath === undefined ||
      userHome === undefined ||
      scope === undefined ||
      vaultId === undefined ||
      account === undefined ||
      parsedRef === undefined
    ) {
      throw new Error("Fixture values failed to parse.");
    }

    const secretValue = `desktop-read-once-${makeRandomFixtureAccount()}`;
    const requests: ProgramRequest[] = [];
    const capability: ProgramsCapability = {
      inspect: (request: ProgramRequest): Promise<ProgramResult> => {
        requests.push(request);
        return Promise.resolve({
          stdout: `${secretValue}\n`,
          stderr: "",
          exitCode: 0,
          terminationConfirmed: true,
          outputTruncated: false,
        });
      },
      supplied: () => Promise.reject(new Error("supplied not used")),
      domain: () => {
        throw new Error("domain not used");
      },
    };

    const adapter = buildDesktopAppAdapter({
      opPath,
      opVerifier: () => Promise.resolve({ ok: true }),
      userHome,
    });
    expect(adapter.reportsMissingOnCheck).toBe(false);

    const read = await adapter.readSecret(
      parsedRef.reference,
      { scope, adapter: "desktop-app", vaultId, account },
      capability,
    );
    expect(read.kind).toBe("secret");
    if (read.kind !== "secret") return;

    expect(String(read.secret)).not.toContain(secretValue);
    expect(JSON.stringify(read.secret)).not.toContain(secretValue);
    expect(inspect(read.secret)).not.toContain(secretValue);

    const consumed = read.secret.consume();
    expect(sha256Hex(consumed)).toBe(sha256Hex(secretValue));
    expect(() => read.secret.consume()).toThrow("READ_ONCE_SECRET_CONSUMED");
    expect(requests).toHaveLength(1);
    expect(requests[0]?.args).toEqual([
      "read",
      "--account",
      account.value,
      parsedRef.reference.value,
    ]);
  });

  test("stall budget clamps helper timeout so timeoutMilliseconds + shutdownMilliseconds never exceeds 15_000 ms", () => {
    const huge = readMilliseconds(60_000);
    expect(huge).toBeDefined();
    if (huge === undefined) return;
    const bounded = readOpMilliseconds(huge);
    expect(bounded.totalMilliseconds).toBeLessThanOrEqual(15_000);
    const defaultBounded = readOpMilliseconds();
    expect(defaultBounded.totalMilliseconds).toBeLessThanOrEqual(15_000);
  });
});

describe.each(releaseAdapterNames)(
  "spec 1 checks 1, 2, 3, and 4 for %s adapter (all release adapters registered)",
  (adapterName) => {
    test("checks 1 and 4: stdin, omitted-delivery, env delivery, failing child exit 7, and truncated op output", async () => {
      const root = testFolder(`ac9-c14-${adapterName}-`);
      try {
        const ws = createReleaseSuiteWorkspace(root, adapterName, "normal");
        const run = runInProcess(ws.built.contract, ws.built.setup);

        const deliveryCases = [
          {
            label: "rule-stdin",
            program: ws.stdinChild,
            args: ["--arg", "--mode", "--arg", "stdin"],
          },
          {
            label: "rule-default",
            program: ws.stdinChild,
            args: ["--arg", "--mode", "--arg", "stdin"],
          },
          {
            label: "rule-env",
            program: ws.envChild,
            args: ["--arg", "--mode", "--arg", "env"],
          },
        ];

        for (const entry of deliveryCases) {
          rmSync(ws.recordFile, { force: true });
          ws.keychainCalls.length = 0;
          const ran = await run([
            "exec",
            "--label",
            entry.label,
            "--program",
            entry.program,
            ...entry.args,
            "--json",
          ]);
          expect(ran).toMatchObject({
            kind: "envelope",
            exitCode: 0,
            envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
          });
          expect(JSON.stringify(ran)).not.toContain(ws.secretValue);

          if (adapterName === "keychain") {
            expect(ws.keychainCalls).toEqual([
              { service: ws.keychainService, account: ws.keychainAccount },
            ]);
          } else {
            const records = readOpRecords(ws.recordFile);
            expect(records).toHaveLength(1);
            if (records[0] !== undefined) {
              if (adapterName === "desktop-app") {
                assertDesktopReadRecord(
                  records[0],
                  ws.account,
                  ws.opRef,
                  ws.userHome,
                );
              } else {
                expect(records[0].argv).toEqual(["read", ws.opRef]);
                expect(records[0].env.OP_SERVICE_ACCOUNT_TOKEN).toBe(
                  ws.tokenValue,
                );
              }
            }
          }
        }

        const childFailed = await run([
          "exec",
          "--label",
          "rule-fail",
          "--program",
          ws.failingChild,
          "--json",
        ]);
        expect(childFailed).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: { causeCode: "DOMAIN_CREDENTIALS_CHILD_FAILED" },
          },
        });
        if (childFailed.kind === "envelope") {
          expect(childFailed.envelope.message).toContain("7");
        }
        expect(JSON.stringify(childFailed)).not.toContain(ws.secretValue);

        const oversizedWs = createReleaseSuiteWorkspace(
          join(root, "oversized"),
          adapterName,
          "oversized",
        );
        const oversizedExec = await runInProcess(
          oversizedWs.built.contract,
          oversizedWs.built.setup,
        )([
          "exec",
          "--label",
          "rule-stdin",
          "--program",
          oversizedWs.stdinChild,
          "--arg",
          "--mode",
          "--arg",
          "stdin",
          "--json",
        ]);
        expect(oversizedExec).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: {
            result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
          },
        });
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    test("check 2: unknown label, swapped rule/program, /bin/cat, mutated args, and malformed labels refuse with obtain-approval and zero op calls", async () => {
      const root = testFolder(`ac9-c2-${adapterName}-`);
      try {
        const ws = createReleaseSuiteWorkspace(root, adapterName, "normal");
        const run = runInProcess(ws.built.contract, ws.built.setup);
        const catPath = join("/", "bin", "cat");

        const execWith = (
          label: string,
          program: string,
          ...extraArgs: readonly string[]
        ): readonly string[] => [
          "exec",
          "--label",
          label,
          "--program",
          program,
          ...extraArgs,
          "--json",
        ];
        const modeStdin = ["--arg", "--mode", "--arg", "stdin"] as const;
        const refusals: readonly (readonly string[])[] = [
          execWith("unknown-label", ws.stdinChild),
          execWith("rule-other", ws.stdinChild, ...modeStdin),
          execWith("rule-stdin", catPath, ...modeStdin),
          execWith("rule-stdin", ws.stdinChild, ...modeStdin, "--arg", "extra"),
          execWith("rule-stdin", ws.stdinChild, "--arg", "--mode"),
          execWith(
            "rule-stdin",
            ws.stdinChild,
            "--arg",
            "--mode",
            "--arg",
            "changed",
          ),
          execWith(
            "rule-stdin",
            ws.stdinChild,
            "--arg",
            "stdin",
            "--arg",
            "--mode",
          ),
        ];
        const cases: readonly (readonly [readonly string[], boolean])[] = [
          ...refusals.map((argv) => [argv, false] as const),
          ...[
            "UpperCase",
            "bad/slash",
            "bad\x01ctrl",
            "a".repeat(65),
            ws.opRef,
          ].map((label) => [execWith(label, ws.stdinChild), true] as const),
        ];
        for (const [argv, isMalformed] of cases) {
          const result = await run(argv);
          const causeCode = isMalformed
            ? "USAGE_CREDENTIALS_INVALID_LABEL"
            : "DOMAIN_CREDENTIALS_UNAPPROVED";
          expect(result).toMatchObject({
            kind: "envelope",
            exitCode: isMalformed ? 2 : 3,
            envelope: {
              result: { commandIdentity: "credentials.exec", causeCode },
            },
          });
          expect(JSON.stringify(result)).toContain(
            isMalformed ? "pass-valid-label" : "obtain-approval",
          );
        }
        expect(readOpRecords(ws.recordFile)).toEqual([]);
        expect(readSecurityRecords(ws.securityRecordFile)).toEqual([]);
        expect(ws.keychainCalls).toEqual([]);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    test("check 3: check and check --label branch on adapter.reportsMissingOnCheck, verify op double, and write no state", async () => {
      const root = testFolder(`ac9-c3-${adapterName}-`);
      try {
        const reportsMissing = readAdapterReportsMissingOnCheck(adapterName);
        const ws = createReleaseSuiteWorkspace(root, adapterName, "normal");
        const run = runInProcess(ws.built.contract, ws.built.setup);

        const allScopes = await run(["check", "--json"]);
        expect(allScopes).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: {
              commandIdentity: "credentials.check",
              causeCode: "SUCCESS_UNCHANGED",
              data: {
                scopes: [
                  {
                    scope: "primary-scope",
                    adapter: adapterName,
                    readiness: "ready",
                  },
                  {
                    scope: "ruleless-scope",
                    adapter: adapterName,
                    readiness: "ready",
                  },
                  {
                    scope: "sibling-scope",
                    adapter: siblingReleaseAdapter(adapterName),
                    readiness: "ready",
                  },
                ],
              },
            },
          },
        });
        expect(existsSync(ws.stateRoot)).toBe(false);

        rmSync(ws.recordFile, { force: true });
        rmSync(ws.securityRecordFile, { force: true });
        const presentLabel = await run([
          "check",
          "--label",
          "rule-stdin",
          "--json",
        ]);
        expect(presentLabel).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: {
              data: {
                label: "rule-stdin",
                scope: "primary-scope",
                adapter: adapterName,
                readiness: "ready",
              },
            },
          },
        });
        expect(JSON.stringify(presentLabel)).not.toContain(ws.secretValue);
        if (adapterName === "keychain") {
          const securityRecords = readSecurityRecords(ws.securityRecordFile);
          expect(securityRecords).toHaveLength(1);
          if (securityRecords[0] !== undefined) {
            assertSecurityCheckReferenceRecord(
              securityRecords[0],
              ws.keychainService,
              ws.keychainAccount,
              ws.userHome,
            );
          }
          expect(ws.keychainCalls).toEqual([]);
        } else {
          const labelRecords = readOpRecords(ws.recordFile);
          expect(labelRecords).toHaveLength(1);
          if (labelRecords[0] !== undefined && adapterName === "desktop-app") {
            assertDesktopCheckRecord(labelRecords[0], ws.userHome);
          }
        }

        const missingWs = createReleaseSuiteWorkspace(
          join(root, "missing"),
          adapterName,
          "missing",
        );
        const runMissing = runInProcess(
          missingWs.built.contract,
          missingWs.built.setup,
        );
        const absentCheck = await runMissing([
          "check",
          "--label",
          "rule-stdin",
          "--json",
        ]);
        const expectedAbsentReadiness = reportsMissing ? "missing" : "ready";
        expect(absentCheck).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: {
              data: {
                label: "rule-stdin",
                adapter: adapterName,
                readiness: expectedAbsentReadiness,
              },
            },
          },
        });
        if (!reportsMissing) {
          expect(JSON.stringify(absentCheck)).not.toContain('"missing"');
        }
        expect(existsSync(missingWs.stateRoot)).toBe(false);

        const absentExec = await runMissing([
          "exec",
          "--label",
          "rule-stdin",
          "--program",
          missingWs.stdinChild,
          "--arg",
          "--mode",
          "--arg",
          "stdin",
          "--json",
        ]);
        expect(absentExec).toMatchObject({
          kind: "envelope",
          exitCode: 3,
          envelope: { result: { causeCode: "DOMAIN_CREDENTIALS_MISSING" } },
        });
        expect(JSON.stringify(absentExec)).toContain("provision-secret");

        rmSync(ws.recordFile, { force: true });
        rmSync(ws.securityRecordFile, { force: true });
        const targetExecutable =
          adapterName === "keychain"
            ? ws.securityDouble.path
            : ws.opDouble.path;
        writeFileSync(targetExecutable, "#!/bin/sh\necho tampered\n", {
          mode: 0o700,
        });
        const tamperedCheck = await run([
          "check",
          "--label",
          "rule-stdin",
          "--json",
        ]);
        expect(tamperedCheck).toMatchObject({
          kind: "envelope",
          exitCode: 0,
          envelope: {
            result: { data: { label: "rule-stdin", readiness: "unavailable" } },
          },
        });
        expect(readOpRecords(ws.recordFile)).toEqual([]);
        expect(readSecurityRecords(ws.securityRecordFile)).toEqual([]);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  },
);
