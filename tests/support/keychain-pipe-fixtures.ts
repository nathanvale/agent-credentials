import { join } from "node:path";
import type {
  ProgramRequest,
  ProgramResult,
  ProgramsCapability,
  RunAddon,
} from "agent-cli-kernel";
import { programsAddon } from "agent-cli-kernel/addons/programs";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import type { ReadKeychainSecret } from "../../src/shared/credential-adapter.ts";
import { buildHostSeam, type HostSeam } from "../../src/shared/host-seam.ts";
import {
  type AbsolutePath,
  readAbsolutePath,
  readKeychainSecretReference,
  readKeychainService,
  readOnePasswordId,
  readOnePasswordSecretReference,
  readSecretScope,
} from "../../src/shared/secret-references.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
} from "./credentials-fixtures.ts";

export function buildKeychainPipeTestFixtures() {
  const opPath = readAbsolutePath(join("/", "opt", "homebrew", "bin", "op"));
  const securityPath = readAbsolutePath(join("/", "usr", "bin", "security"));
  const userHome = readAbsolutePath(join("/", "Users", "fixture-user"));
  const scope = readSecretScope("sa-keychain-scope");
  const vaultId = readOnePasswordId(makeFixtureId("a"));
  const opRef = readOnePasswordSecretReference(
    makeFixtureOpReference("a", "b", "credential"),
  );
  const kcScope = readSecretScope("kc-pipe-scope");
  const kcService = readKeychainService("com.example.keychain.pipe");
  const kcRef = readKeychainSecretReference(
    "keychain://com.example.keychain.pipe/token-account",
  );
  if (
    !opPath ||
    !securityPath ||
    !userHome ||
    !scope ||
    !vaultId ||
    !opRef ||
    !kcScope ||
    !kcService ||
    !kcRef
  ) {
    throw new Error("Failed to construct test fixtures.");
  }
  return {
    opPath,
    securityPath,
    userHome,
    scope,
    vaultId,
    opRef,
    kcScope,
    kcService,
    kcRef,
  };
}

export function encodePipeResponse(tag: number, body: Uint8Array): Buffer {
  const frame = Buffer.allocUnsafe(5 + body.length);
  frame.writeUInt8(tag, 0);
  frame.writeUInt32BE(body.length, 1);
  if (body.length > 0) {
    Buffer.from(body).copy(frame, 5);
  }
  return frame;
}

function decodePipeRequest(frame: Uint8Array): {
  readonly op: number;
  readonly service: string;
  readonly account: string;
} {
  const view = Buffer.from(frame);
  const op = view.readUInt8(0);
  const payloadLen = view.readUInt32BE(1);
  if (view.length !== 5 + payloadLen) {
    throw new Error("Invalid request frame length.");
  }
  const serviceLen = view.readUInt16BE(5);
  const service = view.subarray(7, 7 + serviceLen).toString("utf8");
  const accountLen = view.readUInt16BE(7 + serviceLen);
  const account = view
    .subarray(9 + serviceLen, 9 + serviceLen + accountLen)
    .toString("utf8");
  if (4 + serviceLen + accountLen !== payloadLen) {
    throw new Error("Invalid request payload length.");
  }
  return { op, service, account };
}

export function buildKeychainPipeFixtureSeam(options: {
  readonly platform?: NodeJS.Platform;
  readonly isSocket?: boolean;
  readonly greeting?: Uint8Array;
  readonly onRequest?: (request: {
    readonly op: number;
    readonly service: string;
    readonly account: string;
  }) => Promise<Buffer> | Buffer;
  readonly greetingHangs?: boolean;
  readonly greetingGate?: Promise<void>;
  readonly onGreetingReadStarted?: () => void;
}) {
  const incoming: number[] = [...(options.greeting ?? Buffer.from("ACLP0001"))];
  const recordedRequests: Array<{
    readonly op: number;
    readonly service: string;
    readonly account: string;
  }> = [];
  let closedCount = 0;
  let readWaiter: (() => void) | undefined;
  let firstRead = true;

  const pushBytes = (bytes: Uint8Array): void => {
    for (const byte of bytes) incoming.push(byte);
    const wake = readWaiter;
    readWaiter = undefined;
    wake?.();
  };

  const seam = {
    platform: options.platform ?? ("darwin" as const),
    isSocketFd: (): boolean => options.isSocket ?? true,
    readFd: async (
      _fd: number,
      buffer: Uint8Array,
      offset: number,
      length: number,
    ): Promise<number> => {
      if (firstRead && options.greetingHangs === true) {
        firstRead = false;
        options.onGreetingReadStarted?.();
        return await new Promise<number>(() => undefined);
      }
      if (firstRead && options.greetingGate !== undefined) {
        firstRead = false;
        options.onGreetingReadStarted?.();
        await options.greetingGate;
      }
      firstRead = false;
      while (incoming.length === 0) {
        await new Promise<void>((resolve) => {
          readWaiter = resolve;
        });
      }
      const count = Math.min(length, incoming.length);
      for (let index = 0; index < count; index += 1) {
        buffer[offset + index] = incoming.shift() ?? 0;
      }
      return count;
    },
    writeFd: async (
      _fd: number,
      buffer: Uint8Array,
      offset: number,
      length: number,
    ): Promise<number> => {
      const slice = buffer.subarray(offset, offset + length);
      const decoded = decodePipeRequest(slice);
      recordedRequests.push(decoded);
      if (options.onRequest !== undefined) {
        const response = await options.onRequest(decoded);
        pushBytes(response);
      }
      return length;
    },
    closeFd: (): void => {
      closedCount += 1;
    },
  };

  return {
    seam,
    recordedRequests,
    closedCount: (): number => closedCount,
  };
}

export function buildNoSecurityPrograms(
  opResponder: (request: ProgramRequest) => ProgramResult,
): {
  readonly requests: ProgramRequest[];
  readonly capability: ProgramsCapability;
} {
  const requests: ProgramRequest[] = [];
  const capability: ProgramsCapability = {
    inspect: (request) => {
      if (request.executable.includes("security")) {
        throw new Error(
          `Forbidden /usr/bin/security spawn: ${request.executable}`,
        );
      }
      requests.push(request);
      return Promise.resolve(opResponder(request));
    },
    supplied: () => Promise.reject(new Error("supplied unused")),
    domain: () => {
      throw new Error("domain unused");
    },
  };
  return { requests, capability };
}

export function buildFixtureHost(
  platform: NodeJS.Platform,
  userHome: AbsolutePath,
): HostSeam {
  return {
    ...buildHostSeam(),
    platform,
    userHome,
    uid: 501,
    ownerUidForPath: (_path: string, statUid: number): number => statUid,
  };
}

export function buildOkOpResult(stdout: string): ProgramResult {
  return {
    stdout,
    stderr: "",
    exitCode: 0,
    terminationConfirmed: true,
    outputTruncated: false,
  };
}

export function createDeferredGate(): {
  readonly promise: Promise<void>;
  readonly release: () => void;
} {
  let release: (() => void) | undefined;
  const promise = new Promise<void>((resolve) => {
    release = resolve;
  });
  return {
    promise,
    release: () => {
      release?.();
    },
  };
}

export function extractSocketFd(socket: object): number {
  const handle: unknown = Reflect.get(socket, "_handle");
  const fd: unknown =
    typeof handle === "object" && handle !== null
      ? Reflect.get(handle, "fd")
      : undefined;
  if (typeof fd !== "number") {
    throw new Error("Could not obtain socket fd for negative control.");
  }
  return fd;
}

export function buildFd3ProbeChildScript(
  repoRoot: string,
  shouldClose: boolean,
): string {
  const pipeModule = join(repoRoot, "src/adapters/keychain-pipe.ts");
  const adapterModule = join(repoRoot, "src/shared/credential-adapter.ts");
  return `
import { fstatSync } from "node:fs";
import { buildKeychainPipe, closeKeychainPipe } from ${JSON.stringify(pipeModule)};
import { recordKeychainPipeClose } from ${JSON.stringify(adapterModule)};
const pipe = buildKeychainPipe({ platform: "darwin" });
recordKeychainPipeClose(() => { pipe.close(); });
const probe = await pipe.probeSecret({ service: "svc", account: "acct", timeoutMilliseconds: 2000 });
if (probe.kind !== "ready") process.exit(2);
if (${String(shouldClose)}) closeKeychainPipe();
let fdState = "open";
try { fstatSync(3); } catch (error) {
  fdState = error && typeof error === "object" && "code" in error ? String(error.code) : "error";
}
console.log(fdState);
`;
}

export async function readServiceAccountKeychainSecret(options: {
  readonly platform?: NodeJS.Platform;
  readonly service?: string;
  readonly account?: string;
  readonly readKeychainSecret: ReadKeychainSecret;
}) {
  const fx = buildKeychainPipeTestFixtures();
  const strict = buildNoSecurityPrograms(() => buildOkOpResult("op-secret\n"));
  const platform = options.platform ?? "darwin";
  const adapter = buildServiceAccountAdapter({
    opPath: fx.opPath,
    opVerifier: () => Promise.resolve({ ok: true }),
    userHome: fx.userHome,
    host: buildFixtureHost(platform, fx.userHome),
    platform,
    readKeychainSecret: options.readKeychainSecret,
  });
  const result = await adapter.readSecret(
    fx.opRef.reference,
    {
      scope: fx.scope,
      adapter: "service-account",
      vaultId: fx.vaultId,
      tokenSource: {
        kind: "macos-keychain",
        service: options.service ?? "svc",
        account: options.account ?? "acct",
      },
    },
    strict.capability,
  );
  return { result, requests: strict.requests, opPath: fx.opPath };
}

export function buildKeychainDedupeScopes(
  count: number,
): Record<string, unknown> {
  const scopes: Record<string, unknown> = {};
  for (let index = 0; index < count; index += 1) {
    const char = String.fromCharCode(97 + (index % count));
    scopes[`sa-scope-${String(index)}`] = {
      adapter: "service-account",
      vaultId: makeFixtureId(char),
      tokenSource: {
        kind: "macos-keychain",
        service: "shared-service-account",
        account: "shared-account",
      },
    };
  }
  return scopes;
}

export function buildObservedProgramsAddon(
  events: string[],
): RunAddon<ProgramsCapability> {
  const basePrograms = programsAddon();
  return {
    attach(run) {
      const attached = basePrograms.attach(run);
      return {
        ...attached,
        capability: {
          ...attached.capability,
          domain: (recorded) => {
            const domain = attached.capability.domain(recorded);
            return {
              ...domain,
              start: (request) => {
                events.push(`start:${String(request.executable)}`);
                return domain.start({
                  executable: request.executable,
                  args: request.args,
                  workingFolder: request.workingFolder,
                  environment: request.environment,
                  ...(request.input === undefined
                    ? {}
                    : { input: request.input }),
                  timeoutMilliseconds: request.timeoutMilliseconds,
                  outputLimitBytes: request.outputLimitBytes,
                  shutdownMilliseconds: request.shutdownMilliseconds,
                });
              },
            };
          },
        },
      };
    },
  };
}
