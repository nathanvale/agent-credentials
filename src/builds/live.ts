import { join } from "node:path";
import { buildDesktopAppAdapter } from "../adapters/desktop-app-adapter.ts";
import { buildKeychainAdapter } from "../adapters/keychain-adapter.ts";
import { buildCodesignVerifier } from "../adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../adapters/service-account-adapter.ts";
import { type CredentialsCli, credentialsCli } from "../commands.ts";
import type {
  CredentialAdapter,
  CredentialAdapterName,
} from "../shared/credential-adapter.ts";
import { buildHostSeam, type HostSeam } from "../shared/host-seam.ts";
import { requireAbsolutePath } from "../shared/secret-references.ts";
import { runBuild } from "./launch-shim.ts";

declare const BUILD_POLICY_PATH: string | undefined;
declare const BUILD_STATE_ROOT: string | undefined;

type LiveBuildSettings = {
  readonly policyPath: string;
  readonly stateRoot: string;
  readonly host?: HostSeam;
};

export function liveBuild(settings: LiveBuildSettings): CredentialsCli {
  const host = settings.host ?? buildHostSeam();
  const opPath = requireAbsolutePath(
    join("/", "opt", "homebrew", "bin", "op"),
    "opPath",
  );
  const securityPath = requireAbsolutePath(
    join("/", "usr", "bin", "security"),
    "securityPath",
  );
  const opVerifier = buildCodesignVerifier();
  const serviceAccount = buildServiceAccountAdapter({
    opPath,
    opVerifier,
    userHome: host.userHome,
    host,
  });
  const desktopApp = buildDesktopAppAdapter({
    opPath,
    opVerifier,
    userHome: host.userHome,
  });
  const keychain = buildKeychainAdapter({
    securityPath,
    userHome: host.userHome,
  });
  const adapters = new Map<CredentialAdapterName, CredentialAdapter>([
    [serviceAccount.name, serviceAccount],
    [desktopApp.name, desktopApp],
    [keychain.name, keychain],
  ]);

  return credentialsCli({
    policyPath: requireAbsolutePath(settings.policyPath, "policyPath"),
    stateRoot: requireAbsolutePath(settings.stateRoot, "stateRoot"),
    adapters,
    host,
    policyMode: "direct-live-fixture",
  });
}

function compiledLiveSettings(): LiveBuildSettings {
  const host = buildHostSeam();
  const policyPath =
    typeof BUILD_POLICY_PATH === "string"
      ? BUILD_POLICY_PATH
      : join(
          host.userHome.value,
          ".config",
          "my-agent-dojo",
          "agent-credentials",
          "live-policy.json",
        );
  const stateRoot =
    typeof BUILD_STATE_ROOT === "string"
      ? BUILD_STATE_ROOT
      : join(
          host.userHome.value,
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
