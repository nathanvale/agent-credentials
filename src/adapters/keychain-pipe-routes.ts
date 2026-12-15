import { maxSecretBindingsPerRule } from "../shared/credential-policy.ts";

export type KeychainPipeRoute =
  | "none"
  | "exec"
  | "ssh"
  | "check"
  | "service-launch"
  | "service-plan"
  | "service-status"
  | "service-install";

type KeychainPipeLimits = {
  readonly readLimit: number;
  readonly tokenLimit: number;
  readonly readinessLimit: number;
  readonly allowLaunchPlan: boolean;
};

const readinessRouteLimits: KeychainPipeLimits = Object.freeze({
  readLimit: 0,
  tokenLimit: 64,
  readinessLimit: 64,
  allowLaunchPlan: false,
});

export const keychainPipeRouteLimits = {
  none: Object.freeze({
    readLimit: 0,
    tokenLimit: 0,
    readinessLimit: 0,
    allowLaunchPlan: false,
  }),
  exec: Object.freeze({
    readLimit: maxSecretBindingsPerRule,
    tokenLimit: maxSecretBindingsPerRule,
    readinessLimit: 0,
    allowLaunchPlan: false,
  }),
  ssh: Object.freeze({
    readLimit: 1,
    tokenLimit: 1,
    readinessLimit: 0,
    allowLaunchPlan: false,
  }),
  check: readinessRouteLimits,
  "service-launch": Object.freeze({
    readLimit: maxSecretBindingsPerRule,
    tokenLimit: maxSecretBindingsPerRule,
    readinessLimit: 0,
    allowLaunchPlan: true,
  }),
  "service-plan": readinessRouteLimits,
  "service-status": readinessRouteLimits,
  "service-install": readinessRouteLimits,
} as const satisfies Record<KeychainPipeRoute, KeychainPipeLimits>;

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
): KeychainPipeRoute {
  if (action === undefined) return "none";
  switch (action) {
    case "launch":
      return "service-launch";
    case "plan":
      return "service-plan";
    case "status":
      return "service-status";
    case "install":
      return "service-install";
    default:
      return "none";
  }
}

function classifySubcommand(
  subcommand: string | undefined,
  action: string | undefined,
): KeychainPipeRoute {
  if (subcommand === undefined) return "none";
  switch (subcommand) {
    case "exec":
      return "exec";
    case "ssh":
      return "ssh";
    case "check":
      return "check";
    case "service":
      return classifyServiceAction(action);
    default:
      return "none";
  }
}

function parseDeadlineStep(
  argv: readonly string[],
  index: number,
  deadlineSeen: boolean,
): { readonly kind: "skip"; readonly advance: number } | { readonly kind: "invalid" } | { readonly kind: "other" } {
  const token = argv[index];
  if (token === undefined) return { kind: "invalid" };
  if (token === "--deadline-ms") {
    const next = argv[index + 1];
    if (deadlineSeen || next === undefined || !isSafePositiveDeadline(next)) {
      return { kind: "invalid" };
    }
    return { kind: "skip", advance: 1 };
  }
  if (token.startsWith("--deadline-ms=")) {
    if (deadlineSeen || !isSafePositiveDeadline(token.slice(14))) {
      return { kind: "invalid" };
    }
    return { kind: "skip", advance: 0 };
  }
  return { kind: "other" };
}

export function resolveKeychainPipeRoute(
  argv: readonly string[],
): KeychainPipeRoute {
  let subcommand: string | undefined;
  let subcommandAction: string | undefined;
  let deadlineSeen = false;

  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === undefined) return "none";
    if (token === "--") break;
    if (isDiscoveryOrInvalidSwitch(token)) return "none";
    if (token === "--json") continue;
    const deadline = parseDeadlineStep(argv, index, deadlineSeen);
    if (deadline.kind === "invalid") return "none";
    if (deadline.kind === "skip") {
      deadlineSeen = true;
      index += deadline.advance;
      continue;
    }
    if (subcommand === undefined) {
      if (token.startsWith("-")) return "none";
      subcommand = token;
      subcommandAction = argv[index + 1];
    }
  }

  return classifySubcommand(subcommand, subcommandAction);
}

export const keychainPipeGreeting = Buffer.from("ACLP0001", "ascii");
export const keychainPipeGreetingLength = 8;
export const keychainPipeHeaderLength = 5;
const keychainPipeCallerLimit = 1_024;
export const keychainPipeOutputLimit = 65_536;

export const keychainPipeOpRead = 0x01;
export const keychainPipeOpReadiness = 0x02;
export const keychainPipeOpToken = 0x04;

export const keychainPipeTagReady = 0x00;
export const keychainPipeTagMissing = 0x01;
export const keychainPipeTagUnavailable = 0x02;

export function encodePipeRequestFrame(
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
  const frame = Buffer.allocUnsafe(keychainPipeHeaderLength + payloadLength);
  frame.writeUInt8(op, 0);
  frame.writeUInt32BE(payloadLength, 1);
  frame.writeUInt16BE(serviceBytes.length, 5);
  serviceBytes.copy(frame, 7);
  frame.writeUInt16BE(accountBytes.length, 7 + serviceBytes.length);
  accountBytes.copy(frame, 9 + serviceBytes.length);
  return frame;
}

export function matchesPipeGreeting(bytes: Uint8Array): boolean {
  if (bytes.length !== keychainPipeGreetingLength) return false;
  for (let index = 0; index < keychainPipeGreetingLength; index += 1) {
    if (bytes[index] !== keychainPipeGreeting[index]) return false;
  }
  return true;
}

export type PipeBudgetTracker = {
  readonly consumeRead: () => boolean;
  readonly consumeToken: () => boolean;
  readonly consumeReadiness: () => boolean;
  readonly consumeLaunchPlan: () => boolean;
};

export function createPipeBudgetTracker(
  route: KeychainPipeRoute | undefined,
): PipeBudgetTracker {
  if (route === undefined) {
    return {
      consumeRead: () => true,
      consumeToken: () => true,
      consumeReadiness: () => true,
      consumeLaunchPlan: () => true,
    };
  }
  const limits = keychainPipeRouteLimits[route];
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
