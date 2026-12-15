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

  const policyRead = readPolicyForLabel(
    policySeam,
    settings.policyPath,
    input["--label"],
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
  let rule: ServiceRule;
  switch (found.kind) {
    case "service":
      rule = found.rule;
      break;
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

  if (settings.serviceFront === undefined)
    return {
      ok: false,
      told: "nobody",
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message:
        "No Service front is waiting on the Keychain pipe. Repair: start this Service rule through its launchd or systemd service, which runs the Service front.",
    };

  const custody = checkServiceCustody({
    host: settings.host,
    rule,
    serviceUser: await (settings.host.readServiceUser === undefined
      ? readServiceUserId(programs, rule.serviceUser)
      : settings.host.readServiceUser(rule.serviceUser)),
    policy: policyRead.policy,
    adapters: settings.adapters,
  });
  if (!custody.ok)
    return {
      ok: false,
      told: "front",
      refusal: { kind: "permanent", cause: "custody-failed" },
      causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      message: custody.message,
    };

  const checked = await checkRuleAdapters(
    policyRead.policy,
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

  const folders =
    settings.serviceFolders ?? readServiceFolders(settings.host.platform);
  const state = readServiceState({ host: settings.host, state: folders.state });
  if (!state.ok)
    return {
      ok: false,
      told: "front",
      refusal: { kind: "temporary", cause: "state-unavailable" },
      causeCode: "DOMAIN_CREDENTIALS_UNAVAILABLE",
      message: `The Service state folder failed its custody check at ${state.detail}. Repair: as root, make ${folders.state.value} a mode 0700 root-owned folder under root-owned folders, ${startAgain}`,
    };

  return {
    ok: true,
    policy: policyRead.policy,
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
