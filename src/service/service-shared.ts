import {
  chmodSync,
  chownSync,
  closeSync,
  constants,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  renameSync,
  rmSync,
  writeSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { emptyInput } from "agent-cli-kernel";
import {
  type CredentialPolicy,
  type CredentialPolicySeam,
  matchRuleLabel,
  type ServiceRule,
} from "../shared/credential-policy.ts";
import type { BuildSettings } from "../shared/host-seam.ts";
import { readServiceUser } from "../shared/launch-plan.ts";
import {
  readSecretLabel,
  type SecretLabel,
} from "../shared/secret-references.ts";
import { serviceSudoArgv } from "./service-marker.ts";
import {
  planService,
  planServiceTargets,
  type ServicePlan,
  type ServiceTargetPlan,
} from "./service-plan.ts";

const requiredLabelOptions = [
  {
    name: "--label",
    aliases: [],
    summary: "Secret label identifying the Service rule.",
    required: true,
    repeatable: false,
    value: {
      kind: "string",
      minLength: 1,
      maxLength: 256,
      choices: null,
      pattern: null,
    },
  },
  {
    name: "--verbose",
    aliases: [],
    summary: "Print full stage, file, and key breakdown.",
    required: false,
    repeatable: false,
    value: null,
  },
] as const;

export function serviceLabelInput() {
  return {
    ...emptyInput,
    options: requiredLabelOptions,
  };
}

export function readServiceLabelInput(rawLabel: string): ParsedServiceLabel {
  const label = readSecretLabel(rawLabel);
  if (label === undefined) {
    return {
      ok: false,
      message:
        "The --label value is not a valid Service rule label. Repair: pass a 1 to 28 character lowercase label of letters, digits, and hyphens starting with a letter or digit (no slashes or path traversal), then rerun.",
    };
  }
  if (readServiceUser(label) === undefined) {
    return {
      ok: false,
      message:
        "Service rule labels may be at most 28 characters so _ac-<label> fits system user-name limits. Repair: pass a 1 to 28 character Service rule label, then rerun.",
    };
  }
  return { ok: true, label };
}

type ServiceRuleLookup =
  | {
      readonly ok: true;
      readonly policy: CredentialPolicy;
      readonly rule: ServiceRule;
    }
  | {
      readonly ok: false;
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_POLICY_INVALID"
        | "DOMAIN_CREDENTIALS_UNAPPROVED";
      readonly message: string;
    };

type ParsedServiceLabel =
  | { readonly ok: true; readonly label: SecretLabel }
  | { readonly ok: false; readonly message: string };

export function readStateRefusalCause(
  kind: string,
):
  | "DOMAIN_CREDENTIALS_HELD"
  | "DOMAIN_CREDENTIALS_UNRESOLVED"
  | "DOMAIN_CREDENTIALS_UNAVAILABLE" {
  if (kind === "held-lock" || kind === "busy") return "DOMAIN_CREDENTIALS_HELD";
  if (kind === "unresolved-case") return "DOMAIN_CREDENTIALS_UNRESOLVED";
  return "DOMAIN_CREDENTIALS_UNAVAILABLE";
}

export function readServicePlanForLabel(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  label: SecretLabel,
):
  | {
      readonly ok: true;
      readonly policy: CredentialPolicy;
      readonly rule: ServiceRule;
      readonly plan: ServicePlan;
    }
  | {
      readonly ok: false;
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_POLICY_INVALID"
        | "DOMAIN_CREDENTIALS_UNAPPROVED"
        | "DOMAIN_CREDENTIALS_UNAVAILABLE";
      readonly message: string;
    } {
  const found = lookupServiceRule(settings, policySeam, label);
  if (!found.ok) return found;
  const planned = planService({
    rule: found.rule,
    host: settings.host,
    ...(settings.serviceFolders === undefined
      ? {}
      : { folders: settings.serviceFolders }),
  });
  if (!planned.ok) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: planned.message,
    };
  }
  return {
    ok: true,
    policy: found.policy,
    rule: found.rule,
    plan: planned.plan,
  };
}

export function readRootServiceTarget(
  settings: BuildSettings,
  subcommand: "restart" | "uninstall",
  rawLabel: string,
):
  | {
      readonly ok: true;
      readonly label: SecretLabel;
      readonly target: ServiceTargetPlan;
    }
  | {
      readonly ok: false;
      readonly causeCode:
        | "USAGE_CREDENTIALS_INVALID_LABEL"
        | "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT"
        | "DOMAIN_CREDENTIALS_UNAVAILABLE";
      readonly message: string;
    } {
  const parsedLabel = readServiceLabelInput(rawLabel);
  if (!parsedLabel.ok) {
    return {
      ok: false,
      causeCode: "USAGE_CREDENTIALS_INVALID_LABEL",
      message: parsedLabel.message,
    };
  }
  if (settings.host.uid !== 0) {
    const sudoArgv = serviceSudoArgv(subcommand, parsedLabel.label);
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT",
      message: `credentials service ${subcommand} runs only as root. Repair: run ${sudoArgv.join(" ")}.`,
    };
  }
  const targeted = planServiceTargets({
    label: parsedLabel.label,
    platform: settings.host.platform,
    ...(settings.serviceFolders === undefined
      ? {}
      : { folders: settings.serviceFolders }),
  });
  if (!targeted.ok) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: targeted.message,
    };
  }
  return { ok: true, label: parsedLabel.label, target: targeted.target };
}

function lookupServiceRule(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  label: SecretLabel,
): ServiceRuleLookup {
  const loaded = policySeam.read(settings.policyPath);
  if (!loaded.ok) {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      message:
        "The host credential policy is invalid. Repair: fix the host credential policy file and permissions, then rerun.",
    };
  }
  const found = matchRuleLabel(loaded.policy, label);
  if (found.kind !== "service") {
    return {
      ok: false,
      causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
      message:
        "No Service rule holds this label. Repair: ask the host owner to add a Service rule for this label to the credential policy.",
    };
  }
  return { ok: true, policy: loaded.policy, rule: found.rule };
}

export function applyRootOwner(path: string, uid: number, gid: number): void {
  if (process.getuid?.() === 0) {
    chownSync(path, uid, gid);
  }
}

export function writeFolderMode(
  path: string,
  mode: number,
  uid: number,
  gid: number,
): void {
  mkdirSync(path, { recursive: true, mode });
  const stat = lstatSync(path);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(`${path} is not a real folder.`);
  }
  applyRootOwner(path, uid, gid);
  chmodSync(path, mode);
}

export function writeMarkedFile(input: {
  readonly path: string;
  readonly content: string;
  readonly mode: number;
  readonly uid: number;
  readonly gid: number;
}): void {
  const folder = dirname(input.path);
  mkdirSync(folder, { recursive: true, mode: 0o755 });
  const next = `${input.path}.next`;
  rmSync(next, { force: true });
  const fd = openSync(
    next,
    constants.O_WRONLY |
      constants.O_CREAT |
      constants.O_EXCL |
      constants.O_NOFOLLOW,
    input.mode,
  );
  try {
    writeSync(fd, input.content);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    applyRootOwner(next, input.uid, input.gid);
    chmodSync(next, input.mode);
    renameSync(next, input.path);
    const dirFd = openSync(folder, constants.O_RDONLY);
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
  } catch (error) {
    rmSync(next, { force: true });
    throw error;
  }
}

export function clearManagedServiceFiles(
  target: ServiceTargetPlan,
  label: SecretLabel,
  removeData: boolean,
  workingFolder: string | null,
): boolean {
  const { paths } = target;
  for (const file of [
    paths.unitFile,
    paths.logRotationFile,
    paths.readinessFile,
    paths.ledgerFile,
    paths.refusedFile,
    paths.pidFile,
  ]) {
    if (file !== null) rmSync(file.value, { force: true });
  }
  if (existsSync(paths.logFolder.value)) {
    const baseName = `${label.value}.log`;
    for (const entry of readdirSync(paths.logFolder.value)) {
      if (entry === baseName || entry.startsWith(`${baseName}.`)) {
        rmSync(join(paths.logFolder.value, entry), { force: true });
      }
    }
  }
  if (!removeData || workingFolder === null) return false;
  rmSync(workingFolder, { recursive: true, force: true });
  return true;
}
