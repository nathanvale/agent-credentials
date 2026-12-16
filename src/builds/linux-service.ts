import {
  command,
  contractFor,
  emptyInput,
  stationDefaults,
  unchangedEffects,
} from "agent-cli-kernel";
import type { KeychainPipe } from "../adapters/keychain-pipe.ts";
import { buildSha256Verifier } from "../adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../adapters/service-account-adapter.ts";
import { buildPipeServiceFront } from "../adapters/service-front-pipe.ts";
import { type CredentialsCli, credentialsCli } from "../commands.ts";
import { checkRootOwnedOpCustody } from "../policy/root-chain.ts";
import {
  serviceTrustAnchorPath,
  type TrustAnchor,
} from "../policy/trust-anchor.ts";
import {
  readServiceFolders,
  serviceLaunchStateRoot,
} from "../service/service-state.ts";
import {
  credentialCauses,
  credentialStation,
  credentialsCliName,
} from "../shared/credential-causes.ts";
import type {
  AdapterRegistry,
  CredentialAdapter,
  CredentialAdapterName,
  OpVerifier,
} from "../shared/credential-adapter.ts";
import type { HostSeam, ServiceFolders } from "../shared/host-seam.ts";

export function buildLinuxRootOpVerifier(
  expectedSha256: string,
  host: Pick<HostSeam, "ownerUidForPath" | "chainTop">,
): OpVerifier {
  const sha256Verifier = buildSha256Verifier(expectedSha256);
  return async (opPath, programs) => {
    const custody = checkRootOwnedOpCustody(opPath, host);
    if (!custody.ok) return custody;
    return await sha256Verifier(opPath, programs);
  };
}

export function buildLinuxServiceCli(input: {
  readonly anchor: Extract<
    TrustAnchor,
    { readonly kind: "local-linux-service" }
  >;
  readonly host: HostSeam;
  readonly adapters?: AdapterRegistry;
  readonly keychainPipe?: KeychainPipe;
  readonly serviceFolders?: ServiceFolders;
}): CredentialsCli {
  const serviceFolders = input.serviceFolders ?? readServiceFolders("linux");
  const serviceAccount = buildServiceAccountAdapter({
    opPath: input.anchor.opPath,
    opVerifier: buildLinuxRootOpVerifier(
      input.anchor.opSha256.value,
      input.host,
    ),
    userHome: input.host.userHome,
    host: input.host,
    platform: input.host.platform,
  });
  const linuxAdapters =
    input.adapters ??
    new Map<CredentialAdapterName, CredentialAdapter>([
      [serviceAccount.name, serviceAccount],
    ]);
  return credentialsCli({
    policyPath: input.anchor.policyPath,
    stateRoot: serviceLaunchStateRoot(serviceFolders.state),
    serviceFolders,
    adapters: linuxAdapters,
    host: input.host,
    policyMode: "root-chain",
    ...(input.anchor.policySha256 === undefined
      ? {}
      : { expectedPolicyDigest: input.anchor.policySha256 }),
    ...(input.keychainPipe?.isAdopted() === true
      ? { serviceFront: buildPipeServiceFront(input.keychainPipe) }
      : {}),
  });
}

export function buildBrokerServiceRefusalContract() {
  const commandIdentity = "credentials.service.refused" as const;
  const serviceAnchor = serviceTrustAnchorPath().value;
  const repair = `repair-custody: service commands never run through the Linux credential broker; install root-owned ${serviceAnchor} with kind local-linux-service and run service commands through systemd or the host service Trust anchor.`;
  const refuse = command({
    identity: commandIdentity,
    route: ["service-refused"],
    summary:
      "Refuse service commands invoked in Linux broker-client mode without contacting the credential broker.",
    input: emptyInput,
    capabilities: {},
    stations: [
      credentialStation({
        ...stationDefaults,
        commandIdentity,
        causeCode: "DOMAIN_CREDENTIALS_SERVICE_BROKER_REFUSED",
        trigger:
          "A service command was invoked while configured with a broker-client trust anchor.",
        guidance: {
          next: {
            kind: "instruction",
            text: repair,
          },
        },
        repairAction: repair,
        independentObservable: `${commandIdentity}:broker-client`,
      }),
    ],
    run: (_input, context) =>
      context.result(
        {
          commandIdentity,
          causeCode: "DOMAIN_CREDENTIALS_SERVICE_BROKER_REFUSED",
        },
        {
          message: `Service commands are refused in broker-client mode and never proxy to the credential broker. ${repair}`,
          data: null,
          effects: unchangedEffects,
        },
      ),
  });
  return contractFor({
    cli: credentialsCliName,
    commands: [refuse],
    causes: credentialCauses,
    installedAddons: [],
  });
}
