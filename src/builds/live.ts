import { join } from "node:path";
import {
  buildCodesignVerifier,
  buildServiceAccountAdapter,
} from "../adapters/service-account-adapter.ts";
import { credentialsCli } from "../commands.ts";
import type {
  CredentialAdapter,
  CredentialAdapterName,
} from "../shared/credential-adapter.ts";
import { buildHostSeam, type HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  readAbsolutePath,
} from "../shared/secret-references.ts";
import { runBuild } from "./launch-shim.ts";

declare const BUILD_POLICY_PATH: string | undefined;
declare const BUILD_STATE_ROOT: string | undefined;

type LiveBuildSettings = {
  readonly policyPath: string;
  readonly stateRoot: string;
  readonly host?: HostSeam;
};

function requireAbsolutePath(value: string, label: string): AbsolutePath {
  const parsed = readAbsolutePath(value);
  if (parsed === undefined) {
    throw new Error(`Invalid live build path for ${label}.`);
  }
  return parsed;
}

export function liveBuild(settings: LiveBuildSettings) {
  const host = settings.host ?? buildHostSeam();
  const opPath = requireAbsolutePath(
    join("/", "opt", "homebrew", "bin", "op"),
    "opPath",
  );
  const serviceAccount = buildServiceAccountAdapter({
    opPath,
    userHome: host.userHome,
  });
  const adapters = new Map<CredentialAdapterName, CredentialAdapter>([
    [serviceAccount.name, serviceAccount],
  ]);

  return credentialsCli({
    policyPath: requireAbsolutePath(settings.policyPath, "policyPath"),
    stateRoot: requireAbsolutePath(settings.stateRoot, "stateRoot"),
    opPath,
    adapters,
    opVerifier: buildCodesignVerifier(),
    host,
  });
}

function compiledLiveSettings(): LiveBuildSettings {
  const host = buildHostSeam();
  const policyPath =
    typeof BUILD_POLICY_PATH === "string"
      ? BUILD_POLICY_PATH
      : join(
          host.userHome,
          ".config",
          "my-agent-dojo",
          "agent-credentials",
          "live-policy.json",
        );
  const stateRoot =
    typeof BUILD_STATE_ROOT === "string"
      ? BUILD_STATE_ROOT
      : join(
          host.userHome,
          ".local",
          "state",
          "my-agent-dojo",
          "agent-credentials-live",
        );
  return { policyPath, stateRoot, host };
}

if (import.meta.main) {
  await runBuild(() => liveBuild(compiledLiveSettings()));
}
