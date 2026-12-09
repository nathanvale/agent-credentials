import type { SshAccessRule } from "../shared/credential-policy.ts";

type SshAddressFamily = "-4" | "-6";

export type SshInvocation =
  | { readonly kind: "raw"; readonly remoteArgs: readonly string[] }
  | { readonly kind: "probe" }
  | {
      readonly kind: "git";
      readonly remoteCommand: string;
      readonly sendEnvGitProtocol: boolean;
      readonly addressFamily?: SshAddressFamily;
    };

type SshInvocationRead =
  | { readonly ok: true; readonly invocation: SshInvocation }
  | { readonly ok: false; readonly message: string };

type SshEndpoint = Pick<SshAccessRule, "host" | "port" | "user">;

type GitOptions = {
  readonly probe: boolean;
  readonly sendEnvGitProtocol: boolean;
  readonly portChecked: boolean;
  readonly addressFamily: SshAddressFamily | undefined;
};

type GitOnceOption = "probe" | "sendEnvGitProtocol";

type GitOptionStep =
  | {
      readonly kind: "consumed";
      readonly count: number;
      readonly options: GitOptions;
    }
  | { readonly kind: "target" }
  | { readonly kind: "refused"; readonly message: string };

const sendEnvGitProtocolOption = "SendEnv=GIT_PROTOCOL";
const sendEnvOptionShown = `-o ${sendEnvGitProtocolOption}`;
const gitProtocolVariable = "GIT_PROTOCOL";
const gitProtocolPattern = /^version=[12]$/;
const portPattern = /^[1-9][0-9]{0,4}$/;
const remoteCommandPattern =
  /^git-(upload-pack|receive-pack|upload-archive) '((?:~\/)?[A-Za-z0-9._/:][A-Za-z0-9._/:-]*)'$/;

const repairSuffix =
  "Repair: set GIT_SSH_VARIANT=ssh and let git pass only [-G] [-o SendEnv=GIT_PROTOCOL] [-4|-6] [-p <port>] [user@]host and one git-upload-pack, git-receive-pack, or git-upload-archive command matching the SSH access rule.";

function refuse(cause: string): {
  readonly kind: "refused";
  readonly ok: false;
  readonly message: string;
} {
  return { kind: "refused", ok: false, message: `${cause} ${repairSuffix}` };
}

function consume(count: number, options: GitOptions): GitOptionStep {
  return { kind: "consumed", count, options };
}

function consumeOnce(
  once: GitOnceOption,
  shown: string,
  count: number,
  options: GitOptions,
): GitOptionStep {
  return options[once]
    ? refuse(`The --git arguments repeat ${shown}.`)
    : consume(count, { ...options, [once]: true });
}

function readAddressFamily(
  token: SshAddressFamily,
  options: GitOptions,
): GitOptionStep {
  return options.addressFamily === undefined
    ? consume(1, { ...options, addressFamily: token })
    : refuse("The --git arguments name more than one address family.");
}

function readPortOption(
  raw: string | undefined,
  count: number,
  options: GitOptions,
  rule: SshEndpoint,
): GitOptionStep {
  if (options.portChecked) return refuse("The --git arguments repeat -p.");
  if (
    raw === undefined ||
    !portPattern.test(raw) ||
    Number.parseInt(raw, 10) !== rule.port.value
  ) {
    return refuse(
      "The --git port does not match the SSH access rule's pinned port.",
    );
  }
  return consume(count, { ...options, portChecked: true });
}

function readGitOption(
  tokens: readonly string[],
  index: number,
  options: GitOptions,
  rule: SshEndpoint,
): GitOptionStep {
  const token = tokens[index];
  if (token === undefined || !token.startsWith("-")) return { kind: "target" };
  if (token === "-G") return consumeOnce("probe", "-G", 1, options);
  if (token === "-4" || token === "-6") {
    return readAddressFamily(token, options);
  }
  if (token === `-o${sendEnvGitProtocolOption}`) {
    return consumeOnce("sendEnvGitProtocol", sendEnvOptionShown, 1, options);
  }
  if (token === "-o" && tokens[index + 1] === sendEnvGitProtocolOption) {
    return consumeOnce("sendEnvGitProtocol", sendEnvOptionShown, 2, options);
  }
  if (token === "-p")
    return readPortOption(tokens[index + 1], 2, options, rule);
  if (token.startsWith("-p")) {
    return readPortOption(token.slice(2), 1, options, rule);
  }
  return refuse("The --git arguments carry an SSH option that is not allowed.");
}

function checkGitTarget(
  target: string | undefined,
  rule: SshEndpoint,
): string | undefined {
  if (target === undefined) {
    return "The --git arguments name no host.";
  }
  const parts = target.split("@");
  if (parts.length > 2) {
    return "The --git host carries more than one @.";
  }
  const host = parts.at(-1);
  if (parts.length === 2 && parts[0] !== rule.user.value) {
    return "The --git user does not match the SSH access rule's pinned user.";
  }
  if (host !== rule.host.value) {
    return "The --git host does not match the SSH access rule's pinned host.";
  }
  return undefined;
}

function readGitRemoteCommand(
  remaining: readonly string[],
  options: GitOptions,
): SshInvocationRead {
  const remoteCommand = remaining[0];
  if (remaining.length !== 1 || remoteCommand === undefined) {
    return refuse("The --git arguments need exactly one remote git command.");
  }
  const repositoryPath = remoteCommandPattern.exec(remoteCommand)?.[2];
  if (
    repositoryPath === undefined ||
    repositoryPath.split("/").includes("..")
  ) {
    return refuse("The --git remote command is not an approved git command.");
  }
  return {
    ok: true,
    invocation: {
      kind: "git",
      remoteCommand,
      sendEnvGitProtocol: options.sendEnvGitProtocol,
      ...(options.addressFamily === undefined
        ? {}
        : { addressFamily: options.addressFamily }),
    },
  };
}

function readGitInvocation(
  tokens: readonly string[],
  rule: SshEndpoint,
): SshInvocationRead {
  let options: GitOptions = {
    probe: false,
    sendEnvGitProtocol: false,
    portChecked: false,
    addressFamily: undefined,
  };
  let index = 0;
  for (;;) {
    const step = readGitOption(tokens, index, options, rule);
    if (step.kind === "refused") return { ok: false, message: step.message };
    if (step.kind === "target") break;
    options = step.options;
    index += step.count;
  }
  const targetProblem = checkGitTarget(tokens[index], rule);
  if (targetProblem !== undefined) return refuse(targetProblem);
  const remaining = tokens.slice(index + 1);
  if (!options.probe) return readGitRemoteCommand(remaining, options);
  return remaining.length === 0
    ? { ok: true, invocation: { kind: "probe" } }
    : refuse("The --git -G probe takes no remote command.");
}

export function readSshInvocation(
  gitMode: boolean,
  tokens: readonly string[],
  rule: SshEndpoint,
): SshInvocationRead {
  return gitMode
    ? readGitInvocation(tokens, rule)
    : { ok: true, invocation: { kind: "raw", remoteArgs: tokens } };
}

export function buildGitSshOptions(
  invocation: Extract<SshInvocation, { readonly kind: "git" }>,
): readonly string[] {
  return [
    ...(invocation.addressFamily === undefined
      ? []
      : [invocation.addressFamily]),
    ...(invocation.sendEnvGitProtocol ? ["-o", sendEnvGitProtocolOption] : []),
  ];
}

export function buildGitEnvironment(
  invocation: Extract<SshInvocation, { readonly kind: "git" }>,
  hostEnvironment: Readonly<Record<string, string | undefined>>,
): Readonly<Record<string, string>> {
  const gitProtocol = hostEnvironment[gitProtocolVariable];
  return invocation.sendEnvGitProtocol &&
    gitProtocol !== undefined &&
    gitProtocolPattern.test(gitProtocol)
    ? { [gitProtocolVariable]: gitProtocol }
    : {};
}
