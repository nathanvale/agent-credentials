import type { ProgramsCapability } from "agent-cli-kernel";
import type {
  AdapterRegistry,
  CredentialAdapterName,
} from "../shared/credential-adapter.ts";
import {
  checkRuleAdapters,
  type CredentialPolicy,
  type CredentialPolicySeam,
  matchRuleLabel,
  readPolicyForLabel,
  type ServiceRule,
} from "../shared/credential-policy.ts";
import type { BuildSettings, ServiceFolders } from "../shared/host-seam.ts";
import type { LaunchRefusal, ServiceFrontSeam } from "../shared/launch-plan.ts";
import { checkServiceCustody } from "./custody.ts";
import { readServiceState, readServiceFolders } from "./service-state.ts";
import { readServiceUserId } from "./service-user.ts";

type RefusedServiceLaunch = {
  readonly ok: false;
  readonly causeCode:
    | "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT"
    | "DOMAIN_CREDENTIALS_UNAPPROVED"
    | "DOMAIN_CREDENTIALS_POLICY_INVALID"
    | "DOMAIN_CREDENTIALS_UNAVAILABLE";
  readonly message: string;
} & (
  | { readonly told: "nobody" }
  | { readonly told: "front"; readonly refusal: LaunchRefusal }
);

type MatchedServiceLaunch = {
  readonly ok: true;
  readonly policy: CredentialPolicy;
  readonly rule: ServiceRule;
  readonly adapters: AdapterRegistry;
  readonly adapterNames: readonly CredentialAdapterName[];
  readonly scopeNames: readonly string[];
  readonly serviceFront: ServiceFrontSeam;
  readonly folders: ServiceFolders;
  readonly epochSeconds: () => number;
  readonly now: (() => number) | undefined;
};

const startAgain = "then let launchd or systemd start the Service rule again.";

function readStateRefusal(
  settings: BuildSettings,
  folders: ServiceFolders,
): RefusedServiceLaunch | undefined {
  if (settings.serviceFront === undefined) return undefined;
  const state = readServiceState({ host: settings.host, state: folders.state });
  return state.ok
    ? undefined
    : {
        ok: false,
        told: "front",
        refusal: { kind: "temporary", cause: "state-unavailable" },
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: `The Service state folder failed its custody check at ${state.detail}. Repair: as root, make ${folders.state.value} a mode 0700 root-owned folder under root-owned folders, ${startAgain}`,
      };
}

type ServiceRuleRead =
  | {
      readonly ok: true;
      readonly policy: CredentialPolicy;
      readonly rule: ServiceRule;
    }
  | RefusedServiceLaunch;

function readServiceRule(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  rawLabel: string,
): ServiceRuleRead {
  const policyRead = readPolicyForLabel(
    policySeam,
    settings.policyPath,
    rawLabel,
  );
  if (!policyRead.ok)
    return {
      ...policyRead,
      told: "front",
      refusal:
        policyRead.causeCode === "DOMAIN_CREDENTIALS_POLICY_INVALID"
          ? { kind: "permanent", cause: "policy-invalid" }
          : { kind: "permanent", cause: "rule-unapproved" },
    };
  const found = matchRuleLabel(policyRead.policy, policyRead.label);
  switch (found.kind) {
    case "service":
      return { ok: true, policy: policyRead.policy, rule: found.rule };
    case "access":
    case "ssh-access":
    case "not-found":
      return {
        ok: false,
        told: "front",
        refusal: { kind: "permanent", cause: "rule-unapproved" },
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        message:
          "No Service rule holds this label. Repair: ask the host owner to add a Service rule for this label to the credential policy.",
      };
    default: {
      const unhandled: never = found;
      return unhandled;
    }
  }
}

async function readCustodyRefusal(
  settings: BuildSettings,
  programs: ProgramsCapability,
  policy: CredentialPolicy,
  rule: ServiceRule,
): Promise<RefusedServiceLaunch | undefined> {
  const custody = checkServiceCustody({
    host: settings.host,
    rule,
    serviceUser: await (settings.host.readServiceUser === undefined
      ? readServiceUserId(programs, rule.serviceUser)
      : settings.host.readServiceUser(rule.serviceUser)),
    policy,
    adapters: settings.adapters,
  });
  if (custody.ok) return undefined;
  return custody.refusal === "permanent"
    ? {
        ok: false,
        told: "front",
        refusal: { kind: "permanent", cause: "custody-failed" },
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        message: custody.message,
      }
    : {
        ok: false,
        told: "front",
        refusal: { kind: "temporary", cause: "service-user-unavailable" },
        causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
        message: custody.message,
      };
}

export async function matchServiceLaunch(
  settings: BuildSettings,
  policySeam: CredentialPolicySeam,
  input: { readonly "--label": string },
  programs: ProgramsCapability,
): Promise<MatchedServiceLaunch | RefusedServiceLaunch> {
  if (settings.host.uid !== 0)
    return {
      ok: false,
      told: "nobody",
      causeCode: "DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT",
      message:
        "credentials service launch runs only as root. Repair: ask the host owner to start this Service rule through its root-owned launchd or systemd service.",
    };

  const folders =
    settings.serviceFolders ?? readServiceFolders(settings.host.platform);
  const stateRefusal = readStateRefusal(settings, folders);
  if (stateRefusal !== undefined) return stateRefusal;

  const ruleRead = readServiceRule(settings, policySeam, input["--label"]);
  if (!ruleRead.ok) return ruleRead;
  const { policy, rule } = ruleRead;

  if (settings.serviceFront === undefined)
    return {
      ok: false,
      told: "nobody",
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message:
        "No Service front is waiting on the Keychain pipe. Repair: start this Service rule through its launchd or systemd service, which runs the Service front.",
    };

  const custodyRefusal = await readCustodyRefusal(
    settings,
    programs,
    policy,
    rule,
  );
  if (custodyRefusal !== undefined) return custodyRefusal;

  const checked = await checkRuleAdapters(
    policy,
    rule.secrets,
    settings.adapters,
    programs,
    "Service rule",
  );
  if (!checked.ok)
    return {
      ...checked,
      told: "front",
      refusal:
        checked.causeCode === "DOMAIN_CREDENTIALS_POLICY_INVALID"
          ? { kind: "permanent", cause: "policy-invalid" }
          : { kind: "temporary", cause: "secret-unavailable" },
    };

  return {
    ok: true,
    policy,
    rule,
    adapters: settings.adapters,
    adapterNames: checked.adapterNames,
    scopeNames: checked.scopeNames,
    serviceFront: settings.serviceFront,
    folders,
    epochSeconds: settings.host.epochSeconds,
    now: settings.host.now,
  };
}
