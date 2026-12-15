import { secretBindingLimit } from "../shared/credential-policy.ts";

export type KeychainPipeCommand =
  | "none"
  | "exec"
  | "ssh"
  | "readiness"
  | "service-launch";

type KeychainPipeLimits = {
  readonly readLimit: number;
  readonly tokenLimit: number;
  readonly readinessLimit: number;
  readonly allowLaunchPlan: boolean;
};

export const keychainPipeCommandLimits = {
  none: Object.freeze({
    readLimit: 0,
    tokenLimit: 0,
    readinessLimit: 0,
    allowLaunchPlan: false,
  }),
  exec: Object.freeze({
    readLimit: secretBindingLimit,
    tokenLimit: secretBindingLimit,
    readinessLimit: 0,
    allowLaunchPlan: false,
  }),
  ssh: Object.freeze({
    readLimit: 1,
    tokenLimit: 1,
    readinessLimit: 0,
    allowLaunchPlan: false,
  }),
  readiness: Object.freeze({
    readLimit: 0,
    tokenLimit: 64,
    readinessLimit: 64,
    allowLaunchPlan: false,
  }),
  "service-launch": Object.freeze({
    readLimit: secretBindingLimit,
    tokenLimit: secretBindingLimit,
    readinessLimit: 0,
    allowLaunchPlan: true,
  }),
} as const satisfies Record<KeychainPipeCommand, KeychainPipeLimits>;

const discoverySwitches = new Set([
  "--help",
  "-h",
  "--version",
  "--discover",
  "--discover-all",
  "--discover-command",
]);

function isDiscoveryOrInvalidSwitch(token: string): boolean {
  if (discoverySwitches.has(token)) return true;
  return (
    token.startsWith("--discover-command=") ||
    token.startsWith("--json=") ||
    token.startsWith("--help=") ||
    token.startsWith("-h=") ||
    token.startsWith("--version=") ||
    token.startsWith("--discover=") ||
    token.startsWith("--discover-all=")
  );
}

function isSafePositiveDeadline(value: string): boolean {
  if (!/^[1-9][0-9]*$/.test(value)) return false;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed > 0;
}

function classifyServiceAction(
  action: string | undefined,
): KeychainPipeCommand {
  if (action === undefined) return "none";
  switch (action) {
    case "launch":
      return "service-launch";
    case "plan":
    case "status":
    case "install":
      return "readiness";
    default:
      return "none";
  }
}

function classifySubcommand(
  subcommand: string | undefined,
  action: string | undefined,
): KeychainPipeCommand {
  if (subcommand === undefined) return "none";
  switch (subcommand) {
    case "exec":
      return "exec";
    case "ssh":
      return "ssh";
    case "check":
      return "readiness";
    case "service":
      return classifyServiceAction(action);
    default:
      return "none";
  }
}

type ArgvStep =
  | { readonly kind: "stop" }
  | { readonly kind: "invalid" }
  | { readonly kind: "continue"; readonly advance: number }
  | { readonly kind: "deadline"; readonly advance: number }
  | { readonly kind: "positional"; readonly token: string };

function inspectArgvToken(
  argv: readonly string[],
  index: number,
  deadlineSeen: boolean,
): ArgvStep {
  const token = argv[index];
  if (token === undefined) return { kind: "invalid" };
  if (token === "--") return { kind: "stop" };
  if (isDiscoveryOrInvalidSwitch(token)) return { kind: "invalid" };
  if (token === "--json") return { kind: "continue", advance: 0 };
  if (token === "--deadline-ms") {
    const next = argv[index + 1];
    return deadlineSeen || next === undefined || !isSafePositiveDeadline(next)
      ? { kind: "invalid" }
      : { kind: "deadline", advance: 1 };
  }
  if (token.startsWith("--deadline-ms=")) {
    return deadlineSeen || !isSafePositiveDeadline(token.slice(14))
      ? { kind: "invalid" }
      : { kind: "deadline", advance: 0 };
  }
  return { kind: "positional", token };
}

export function readKeychainPipeCommand(
  argv: readonly string[],
): KeychainPipeCommand {
  let subcommand: string | undefined;
  let subcommandAction: string | undefined;
  let deadlineSeen = false;

  for (let index = 0; index < argv.length; index += 1) {
    const step = inspectArgvToken(argv, index, deadlineSeen);
    if (step.kind === "stop") break;
    if (step.kind === "invalid") return "none";
    if (step.kind === "continue") continue;
    if (step.kind === "deadline") {
      deadlineSeen = true;
      index += step.advance;
      continue;
    }
    if (subcommand === undefined) {
      if (step.token.startsWith("-")) return "none";
      subcommand = step.token;
      subcommandAction = argv[index + 1];
    }
  }

  return classifySubcommand(subcommand, subcommandAction);
}

const keychainPipeGreeting = Buffer.from("ACLP0001", "ascii");
export const keychainPipeAdoptBytes = 8;
const keychainPipeHeaderBytes = 5;
const keychainPipeCallerLimit = 1_024;
export const keychainPipeOutputLimit = 65_536;

const keychainPipeOpRead = 0x01;
const keychainPipeOpReadiness = 0x02;
const keychainPipeOpToken = 0x04;
const keychainPipeOpSystemToken = 0x05;

const keychainPipeOps = {
  read: keychainPipeOpRead,
  token: keychainPipeOpToken,
  "system-token": keychainPipeOpSystemToken,
  readiness: keychainPipeOpReadiness,
} as const;

const keychainPipeTagReady = 0x00;
const keychainPipeTagMissing = 0x01;
const keychainPipeTagUnavailable = 0x02;

const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export type KeychainPipeSecretRead =
  | { readonly kind: "secret"; readonly value: string }
  | { readonly kind: "missing" }
  | { readonly kind: "unavailable"; readonly reason: string };

export type KeychainPipeReadiness =
  | { readonly kind: "ready" }
  | { readonly kind: "missing" }
  | { readonly kind: "unavailable"; readonly reason: string };

export type KeychainPipeFrameRequest = {
  readonly frame: Uint8Array;
  readonly timeoutMilliseconds: number;
  readonly maxBodyBytes: number;
  readonly bodyTag: number;
  readonly emptyTags: readonly number[];
};

export type KeychainPipeFrameResult =
  | { readonly kind: "ok"; readonly tag: number; readonly body: Uint8Array }
  | { readonly kind: "unavailable"; readonly reason: string };

function encodeRequestFrame(
  op: number,
  service: string,
  account: string,
): Uint8Array | undefined {
  const serviceBytes = Buffer.from(service, "utf8");
  const accountBytes = Buffer.from(account, "utf8");
  if (
    serviceBytes.length === 0 ||
    accountBytes.length === 0 ||
    serviceBytes.includes(0) ||
    accountBytes.includes(0)
  ) {
    return undefined;
  }
  const payloadLength = 4 + serviceBytes.length + accountBytes.length;
  if (payloadLength > keychainPipeCallerLimit) return undefined;
  const frame = Buffer.allocUnsafe(keychainPipeHeaderBytes + payloadLength);
  frame.writeUInt8(op, 0);
  frame.writeUInt32BE(payloadLength, 1);
  frame.writeUInt16BE(serviceBytes.length, 5);
  serviceBytes.copy(frame, 7);
  frame.writeUInt16BE(accountBytes.length, 7 + serviceBytes.length);
  accountBytes.copy(frame, 9 + serviceBytes.length);
  return frame;
}

export function buildKeychainPipeRequest(
  opKind: "read" | "token" | "system-token" | "readiness",
  input: {
    readonly service: string;
    readonly account: string;
    readonly timeoutMilliseconds: number;
  },
): Omit<KeychainPipeFrameRequest, "maxBodyBytes"> | undefined {
  const frame = encodeRequestFrame(
    keychainPipeOps[opKind],
    input.service,
    input.account,
  );
  if (frame === undefined) return undefined;
  return {
    frame,
    timeoutMilliseconds: input.timeoutMilliseconds,
    bodyTag: keychainPipeTagReady,
    emptyTags: [keychainPipeTagMissing, keychainPipeTagUnavailable],
  };
}

export function checkKeychainPipeAdopt(bytes: Uint8Array): boolean {
  if (bytes.length !== keychainPipeAdoptBytes) return false;
  for (let index = 0; index < keychainPipeAdoptBytes; index += 1) {
    if (bytes[index] !== keychainPipeGreeting[index]) return false;
  }
  return true;
}

export function readKeychainPipeSecretFrame(
  response: KeychainPipeFrameResult,
  effectiveMaxBytes: number,
): KeychainPipeSecretRead {
  if (response.kind === "unavailable") return response;
  if (response.tag === keychainPipeTagMissing) return { kind: "missing" };
  if (response.tag === keychainPipeTagUnavailable) {
    return { kind: "unavailable", reason: "keychain-unavailable" };
  }
  let decoded: string;
  try {
    decoded = utf8Decoder.decode(response.body);
  } catch {
    return { kind: "unavailable", reason: "keychain-pipe-invalid-utf8" };
  }
  if (Buffer.byteLength(decoded, "utf8") > effectiveMaxBytes) {
    return { kind: "unavailable", reason: "keychain-pipe-oversized" };
  }
  return { kind: "secret", value: decoded };
}

export function readKeychainPipeReadinessFrame(
  response: KeychainPipeFrameResult,
): KeychainPipeReadiness {
  if (response.kind === "unavailable") return response;
  if (response.tag === keychainPipeTagMissing) return { kind: "missing" };
  if (response.tag === keychainPipeTagUnavailable) {
    return { kind: "unavailable", reason: "keychain-unavailable" };
  }
  return { kind: "ready" };
}

type ExactReadResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: string };

export async function readKeychainPipeFrame(input: {
  readonly readExact: (
    length: number,
    deadlineMs: number,
  ) => Promise<ExactReadResult>;
  readonly deadlineMs: number;
  readonly exchange: KeychainPipeFrameRequest;
  readonly closeAdoptedPipe: () => void;
}): Promise<KeychainPipeFrameResult> {
  const header = await input.readExact(
    keychainPipeHeaderBytes,
    input.deadlineMs,
  );
  if (!header.ok) {
    input.closeAdoptedPipe();
    return { kind: "unavailable", reason: header.reason };
  }
  const headerView = new DataView(
    header.bytes.buffer,
    header.bytes.byteOffset,
    header.bytes.byteLength,
  );
  const tag = headerView.getUint8(0);
  const bodyLength = headerView.getUint32(1, false);
  if (input.exchange.emptyTags.includes(tag)) {
    if (bodyLength !== 0) {
      input.closeAdoptedPipe();
      return { kind: "unavailable", reason: "keychain-pipe-protocol-error" };
    }
    return { kind: "ok", tag, body: new Uint8Array(0) };
  }
  if (tag !== input.exchange.bodyTag) {
    input.closeAdoptedPipe();
    return { kind: "unavailable", reason: "keychain-pipe-protocol-error" };
  }
  if (bodyLength > keychainPipeOutputLimit) {
    input.closeAdoptedPipe();
    return { kind: "unavailable", reason: "keychain-pipe-oversized" };
  }
  if (bodyLength > input.exchange.maxBodyBytes) {
    const drained = await input.readExact(bodyLength, input.deadlineMs);
    if (!drained.ok) {
      input.closeAdoptedPipe();
    }
    return { kind: "unavailable", reason: "keychain-pipe-oversized" };
  }
  if (bodyLength === 0) {
    return { kind: "ok", tag, body: new Uint8Array(0) };
  }
  const body = await input.readExact(bodyLength, input.deadlineMs);
  if (!body.ok) {
    input.closeAdoptedPipe();
    return { kind: "unavailable", reason: body.reason };
  }
  return { kind: "ok", tag, body: body.bytes };
}

type KeychainPipeLimitTracker = {
  readonly consumeRead: () => boolean;
  readonly consumeToken: () => boolean;
  readonly consumeReadiness: () => boolean;
  readonly consumeLaunchPlan: () => boolean;
};

export function buildKeychainPipeLimitTracker(
  command: KeychainPipeCommand | undefined,
): KeychainPipeLimitTracker {
  if (command === undefined) {
    return {
      consumeRead: () => true,
      consumeToken: () => true,
      consumeReadiness: () => true,
      consumeLaunchPlan: () => true,
    };
  }
  const limits = keychainPipeCommandLimits[command];
  let readsServed = 0;
  let tokensServed = 0;
  let readinessServed = 0;
  let launchPlanSent = false;
  return {
    consumeRead: () => {
      if (readsServed >= limits.readLimit) return false;
      readsServed += 1;
      return true;
    },
    consumeToken: () => {
      if (tokensServed >= limits.tokenLimit) return false;
      tokensServed += 1;
      return true;
    },
    consumeReadiness: () => {
      if (readinessServed >= limits.readinessLimit) return false;
      readinessServed += 1;
      return true;
    },
    consumeLaunchPlan: () => {
      if (!limits.allowLaunchPlan || launchPlanSent) return false;
      launchPlanSent = true;
      return true;
    },
  };
}
