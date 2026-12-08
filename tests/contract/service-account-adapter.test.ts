import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type {
  ProgramRequest,
  ProgramResult,
  ProgramsCapability,
} from "agent-cli-kernel";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import {
  buildCodesignVerifier,
  buildServiceAccountAdapter,
} from "../../src/adapters/service-account-adapter.ts";
import {
  readAbsolutePath,
  readOnePasswordSecretReference,
  readSecretScope,
} from "../../src/shared/secret-references.ts";
import { makeFixtureOpReference } from "../support/credentials-fixtures.ts";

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
});
