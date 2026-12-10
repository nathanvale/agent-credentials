const appleTeamIdBrand: unique symbol = Symbol("AppleTeamId");

export type AppleTeamId = {
  readonly [appleTeamIdBrand]: "AppleTeamId";
  readonly value: string;
};

export type SignedReleaseBinary =
  | "credentials"
  | "credentials-bin"
  | "credentials-provisioner";

type SignAndVerifyOptions = {
  readonly codesignPath: string;
  readonly binaryPath: string;
  readonly sign: string;
  readonly identifier: string;
  readonly timestamp: boolean;
  readonly cwd: string;
};

type SignAndVerifyResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly code: "codesign-failed";
      readonly message: string;
    };

type ToolRunResult = {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
};

const appleTeamIdPattern = /^[A-Z0-9]{10}$/;
const runtimeFlagPattern = /flags=0x[0-9a-f]+\([^)]*\bruntime\b[^)]*\)/i;

export const pinnedSigningIdentifierPrefix = "com.nathanvale.agent-credentials";

export function readAppleTeamId(raw: unknown): AppleTeamId | undefined {
  if (typeof raw !== "string" || !appleTeamIdPattern.test(raw)) {
    return undefined;
  }
  return Object.freeze({
    [appleTeamIdBrand]: "AppleTeamId" as const,
    value: raw,
  });
}

function requirePinnedAppleTeamId(raw: string): AppleTeamId {
  const parsed = readAppleTeamId(raw);
  if (parsed === undefined) {
    throw new Error(`Invalid pinned AppleTeamId: ${raw}`);
  }
  return parsed;
}

export const pinnedAppleTeamId: AppleTeamId =
  requirePinnedAppleTeamId("6428AK7884");

export function releaseSigningIdentifier(binary: SignedReleaseBinary): string {
  switch (binary) {
    case "credentials": {
      return pinnedSigningIdentifierPrefix;
    }
    case "credentials-bin": {
      return `${pinnedSigningIdentifierPrefix}.bin`;
    }
    case "credentials-provisioner": {
      return `${pinnedSigningIdentifierPrefix}.provisioner`;
    }
    default: {
      const unhandled: never = binary;
      return unhandled;
    }
  }
}

export function buildDeveloperIdRequirement(
  identifier: string,
  teamId: AppleTeamId = pinnedAppleTeamId,
): string {
  return `=identifier "${identifier}" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "${teamId.value}"`;
}

export function runToolSync(
  command: readonly string[],
  cwd: string,
  timeoutMs = 60_000,
): ToolRunResult {
  const ran = Bun.spawnSync([...command], {
    cwd,
    env: { ...process.env },
    stdout: "pipe",
    stderr: "pipe",
    timeout: timeoutMs,
    killSignal: "SIGKILL",
  });
  let exitCode: number;
  if (ran.exitedDueToTimeout) {
    exitCode = 124;
  } else if (ran.signalCode !== undefined && ran.signalCode !== null) {
    exitCode = 128;
  } else if (ran.exitCode === null) {
    exitCode = 128;
  } else {
    exitCode = ran.exitCode;
  }
  return {
    exitCode,
    stdout: ran.stdout.toString(),
    stderr: ran.stderr.toString(),
  };
}

function buildCodesignArgs(options: SignAndVerifyOptions): string[] {
  const args = [
    options.codesignPath,
    "--force",
    "--options",
    "runtime",
    "--sign",
    options.sign,
  ];
  if (options.timestamp) {
    args.push("--timestamp");
  }
  args.push("--identifier", options.identifier, options.binaryPath);
  return args;
}

function hasExactIdentifierLine(
  detailsOutput: string,
  expectedIdentifier: string,
): boolean {
  const expectedLine = `Identifier=${expectedIdentifier}`;
  for (const line of detailsOutput.split(/\r?\n/)) {
    if (line.trim() === expectedLine) {
      return true;
    }
  }
  return false;
}

function failCodesign(message: string): SignAndVerifyResult {
  return { ok: false, code: "codesign-failed", message };
}

function verifyCodesignDetails(
  options: SignAndVerifyOptions,
): SignAndVerifyResult {
  const details = runToolSync(
    [options.codesignPath, "-dv", options.binaryPath],
    options.cwd,
  );
  const detailsOutput = `${details.stdout}\n${details.stderr}`;
  if (details.exitCode !== 0 || !runtimeFlagPattern.test(detailsOutput)) {
    return failCodesign(
      `${options.binaryPath} is missing the hardened runtime flag. Repair: sign with --options runtime using bun run build:release.`,
    );
  }
  if (!hasExactIdentifierLine(detailsOutput, options.identifier)) {
    return failCodesign(
      `${options.binaryPath} does not report Identifier=${options.identifier}. Repair: rebuild and re-sign with bun run build:release.`,
    );
  }
  return { ok: true };
}

function verifyZeroEntitlements(
  options: SignAndVerifyOptions,
): SignAndVerifyResult {
  const entitlements = runToolSync(
    [options.codesignPath, "-d", "--entitlements", "-", options.binaryPath],
    options.cwd,
  );
  if (entitlements.exitCode !== 0) {
    return failCodesign(
      `codesign -d --entitlements failed for ${options.binaryPath}: ${entitlements.stderr.trim()}. Repair: rebuild and re-sign with bun run build:release.`,
    );
  }
  if (entitlements.stdout.trim() !== "") {
    return failCodesign(
      `${options.binaryPath} carries non-empty entitlements. Repair: sign with zero entitlements using bun run build:release.`,
    );
  }
  return { ok: true };
}

export function signAndVerifyReleaseBinary(
  options: SignAndVerifyOptions,
): SignAndVerifyResult {
  const signed = runToolSync(buildCodesignArgs(options), options.cwd);
  if (signed.exitCode !== 0) {
    return failCodesign(
      `codesign failed for ${options.binaryPath}: ${signed.stderr.trim()}. Repair: verify signing identity "${options.sign}" and rerun bun run build:release.`,
    );
  }
  const verified = runToolSync(
    [
      options.codesignPath,
      "--verify",
      "--deep",
      "--strict",
      options.binaryPath,
    ],
    options.cwd,
  );
  if (verified.exitCode !== 0) {
    return failCodesign(
      `codesign --verify failed for ${options.binaryPath}: ${verified.stderr.trim()}. Repair: rebuild and re-sign with bun run build:release.`,
    );
  }
  if (options.sign !== "-") {
    const requirement = buildDeveloperIdRequirement(options.identifier);
    const reqVerified = runToolSync(
      [
        options.codesignPath,
        "--verify",
        "--strict",
        "--test-requirement",
        requirement,
        options.binaryPath,
      ],
      options.cwd,
    );
    if (reqVerified.exitCode !== 0) {
      return failCodesign(
        `codesign --test-requirement failed for ${options.binaryPath} (expected team ${pinnedAppleTeamId.value}): ${reqVerified.stderr.trim()}. Repair: sign with a Developer ID Application certificate for team ${pinnedAppleTeamId.value} and rerun bun run build:release.`,
      );
    }
  }
  const detailsCheck = verifyCodesignDetails(options);
  if (!detailsCheck.ok) {
    return detailsCheck;
  }
  return verifyZeroEntitlements(options);
}
