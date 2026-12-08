import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  type ProgramRequest,
  type ProgramResult,
  type ProgramsCapability,
  runInProcess,
} from "agent-cli-kernel";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import {
  buildCodesignVerifier,
  buildServiceAccountAdapter,
} from "../../src/adapters/service-account-adapter.ts";
import { testBuild } from "../../src/builds/test.ts";
import {
  readAbsolutePath,
  readOnePasswordSecretReference,
  readSecretScope,
} from "../../src/shared/secret-references.ts";
import {
  makeFixtureOpReference,
  sha256Hex,
  writeFixtureChild,
  writeOpDouble,
} from "../support/credentials-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const expectedRequirement =
  '=identifier "com.1password.op" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "2BUA8C4S2C"';

const codesignExecutable = join("/", "usr", "bin", "codesign");
const securityExecutable = join("/", "usr", "bin", "security");
const homebrewOpExecutable = join("/", "opt", "homebrew", "bin", "op");
const systemLsExecutable = join("/", "bin", "ls");

function buildRecordingPrograms(
  responder: (request: ProgramRequest) => ProgramResult,
): {
  readonly requests: ProgramRequest[];
  readonly capability: ProgramsCapability;
} {
  const requests: ProgramRequest[] = [];
  const capability: ProgramsCapability = {
    inspect: (request: ProgramRequest): Promise<ProgramResult> => {
      requests.push(request);
      return Promise.resolve(responder(request));
    },
    supplied: () => Promise.reject(new Error("supplied not used")),
    domain: () => {
      throw new Error("domain not used");
    },
  };
  return { requests, capability };
}

describe("service-account adapter contracts", () => {
  test("buildCodesignVerifier passes exact --test-requirement args to /usr/bin/codesign and handles exit codes", async () => {
    const opPath = readAbsolutePath(homebrewOpExecutable);
    expect(opPath).toBeDefined();
    if (opPath === undefined) return;

    const passFake = buildRecordingPrograms(() => ({
      stdout: "",
      stderr: "",
      exitCode: 0,
      terminationConfirmed: true,
      outputTruncated: false,
    }));
    const verifier = buildCodesignVerifier();
    const okResult = await verifier(opPath, passFake.capability);
    expect(okResult).toEqual({ ok: true });
    expect(passFake.requests).toHaveLength(1);
    expect(passFake.requests[0]).toMatchObject({
      executable: codesignExecutable,
      args: [
        "--verify",
        "--strict",
        "--test-requirement",
        expectedRequirement,
        opPath.value,
      ],
      workingFolder: "/",
    });

    const failFake = buildRecordingPrograms(() => ({
      stdout: "",
      stderr: "code failed to satisfy specified code requirement(s)",
      exitCode: 3,
      terminationConfirmed: true,
      outputTruncated: false,
    }));
    const failResult = await verifier(opPath, failFake.capability);
    expect(failResult).toEqual({ ok: false, reason: "codesign-failed" });
  });

  const canRunMacOsCodesign =
    process.platform === "darwin" && existsSync(homebrewOpExecutable);

  test.skipIf(!canRunMacOsCodesign)(
    "macOS: buildCodesignVerifier accepts /opt/homebrew/bin/op and refuses /bin/ls",
    async () => {
      const opPath = readAbsolutePath(homebrewOpExecutable);
      const lsPath = readAbsolutePath(systemLsExecutable);
      expect(opPath).toBeDefined();
      expect(lsPath).toBeDefined();
      if (opPath === undefined || lsPath === undefined) return;

      const controller = new AbortController();
      const attached = programsAddon().attach({
        runId: "codesign-macos-test",
        commandIdentity: "credentials.exec",
        summary: "macOS codesign verification",
        signal: controller.signal,
        now: () => Date.now(),
      });
      try {
        const verifier = buildCodesignVerifier();
        const opCheck = await verifier(opPath, attached.capability);
        expect(opCheck).toEqual({ ok: true });

        const lsCheck = await verifier(lsPath, attached.capability);
        expect(lsCheck).toEqual({ ok: false, reason: "codesign-failed" });
      } finally {
        await attached.settle();
      }
    },
  );

  test("macos-keychain token source invokes /usr/bin/security with HOME set to settings.userHome, never '/'", async () => {
    const opPath = readAbsolutePath(homebrewOpExecutable);
    const scope = readSecretScope("agent-credentials-playground");
    const parsedRef = readOnePasswordSecretReference(
      makeFixtureOpReference("a", "b", "credential"),
    );
    expect(opPath).toBeDefined();
    expect(scope).toBeDefined();
    expect(parsedRef).toBeDefined();
    if (
      opPath === undefined ||
      scope === undefined ||
      parsedRef === undefined
    ) {
      return;
    }

    const userHome = join("/", "Users", "fixture-user");
    const fake = buildRecordingPrograms((request) => {
      if (request.executable === securityExecutable) {
        return {
          stdout: "keychain-token-value\n",
          stderr: "",
          exitCode: 0,
          terminationConfirmed: true,
          outputTruncated: false,
        };
      }
      return {
        stdout: "resolved-secret-value\n",
        stderr: "",
        exitCode: 0,
        terminationConfirmed: true,
        outputTruncated: false,
      };
    });

    const adapter = buildServiceAccountAdapter({ opPath, userHome });
    const result = await adapter.readSecret(
      parsedRef.reference,
      {
        scope,
        adapter: "service-account",
        tokenSource: {
          kind: "macos-keychain",
          service: "agent-credentials-playground",
          account: "service-account",
        },
      },
      fake.capability,
    );

    expect(result.kind).toBe("secret");
    if (result.kind === "secret") {
      expect(result.secret.consume()).toBe("resolved-secret-value");
    }

    expect(fake.requests).toHaveLength(2);
    expect(fake.requests[0]).toMatchObject({
      executable: securityExecutable,
      args: [
        "find-generic-password",
        "-w",
        "-s",
        "agent-credentials-playground",
        "-a",
        "service-account",
      ],
      workingFolder: "/",
      environment: {
        HOME: userHome,
        LANG: "C",
      },
    });
    expect(fake.requests[0]?.environment?.HOME).toBe(userHome);
    expect(fake.requests[0]?.environment?.HOME).not.toBe("/");

    expect(fake.requests[1]).toMatchObject({
      executable: opPath.value,
      args: ["read", parsedRef.reference.value],
      workingFolder: "/",
      environment: {
        HOME: userHome,
        OP_SERVICE_ACCOUNT_TOKEN: "keychain-token-value",
      },
    });
  });

  test("preserves trailing CR in secret and refuses empty op output without spawning child", async () => {
    const root = testFolder("ac3-cr-empty-");
    try {
      const userHome = join(root, "home");
      const workingFolder = join(root, "work");
      const stateRoot = join(root, "state");
      mkdirSync(userHome, { recursive: true });
      mkdirSync(workingFolder, { recursive: true });

      const tokenPath = join(root, "sa-token");
      writeFileSync(tokenPath, `ops_host_${randomBytes(8).toString("hex")}\n`, {
        mode: 0o600,
      });

      const crSecret = "secret-ending-with-cr\r";
      const crRecord = join(root, "op-cr-record.json");
      const crOp = writeOpDouble(root, {
        recordFile: crRecord,
        secretValue: crSecret,
      });
      const crChild = writeFixtureChild(root, {
        secretSha256: sha256Hex(crSecret),
        args: [],
        workingFolder,
        home: userHome,
      });

      const crPolicyPath = join(root, "policy-cr.json");
      writeFileSync(
        crPolicyPath,
        JSON.stringify({
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "cr-secret",
              name: "CR secret",
              scope: "fixture-scope",
              reference: makeFixtureOpReference("a", "b", "credential"),
              program: crChild,
              args: [],
              cwd: workingFolder,
            },
          ],
        }),
        { mode: 0o600 },
      );

      const crBuilt = testBuild({
        policyPath: crPolicyPath,
        stateRoot,
        opPath: crOp.path,
        opSha256: crOp.sha256,
        userHome,
      });
      const crResult = await runInProcess(
        crBuilt.contract,
        crBuilt.setup,
      )(["exec", "--label", "cr-secret", "--program", crChild, "--json"]);
      expect(crResult).toMatchObject({
        kind: "envelope",
        exitCode: 0,
        envelope: { result: { causeCode: "SUCCESS_COMPLETED" } },
      });

      const emptyRoot = join(root, "empty-case");
      mkdirSync(emptyRoot, { recursive: true });
      const emptyRecord = join(emptyRoot, "op-empty-record.json");
      const emptyOp = writeOpDouble(emptyRoot, {
        recordFile: emptyRecord,
        secretValue: "",
        mode: "empty",
      });
      const childMarker = join(emptyRoot, "child-ran.txt");
      const markerChild = join(emptyRoot, "marker-child.ts");
      writeFileSync(
        markerChild,
        `#!${process.execPath}
import { writeFileSync } from "node:fs";
writeFileSync(${JSON.stringify(childMarker)}, "spawned");
process.exit(0);
`,
        { mode: 0o700 },
      );
      chmodSync(markerChild, 0o700);

      const emptyPolicyPath = join(emptyRoot, "policy-empty.json");
      writeFileSync(
        emptyPolicyPath,
        JSON.stringify({
          scopes: {
            "fixture-scope": {
              adapter: "service-account",
              tokenSource: { kind: "host-secret-file", path: tokenPath },
            },
          },
          rules: [
            {
              label: "empty-secret",
              name: "Empty secret",
              scope: "fixture-scope",
              reference: makeFixtureOpReference("a", "b", "credential"),
              program: markerChild,
              args: [],
              cwd: workingFolder,
            },
          ],
        }),
        { mode: 0o600 },
      );

      const emptyBuilt = testBuild({
        policyPath: emptyPolicyPath,
        stateRoot: join(emptyRoot, "state"),
        opPath: emptyOp.path,
        opSha256: emptyOp.sha256,
        userHome,
      });
      const emptyResult = await runInProcess(
        emptyBuilt.contract,
        emptyBuilt.setup,
      )([
        "exec",
        "--label",
        "empty-secret",
        "--program",
        markerChild,
        "--json",
      ]);
      expect(emptyResult).toMatchObject({
        kind: "envelope",
        exitCode: 3,
        envelope: {
          result: { causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE" },
        },
      });
      expect(existsSync(childMarker)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
