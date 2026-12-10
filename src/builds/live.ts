import { join } from "node:path";
import { secrets } from "bun";
import { type CredentialsCli, credentialsCli } from "../commands.ts";
import type { ReadKeychainSecret } from "../shared/credential-adapter.ts";
import { buildHostSeam, type HostSeam } from "../shared/host-seam.ts";
import { requireAbsolutePath } from "../shared/secret-references.ts";
import {
  runBuild,
  runBuildProcess,
  runTrustAnchorCli,
  type TrustAnchorBuildResult,
} from "./launch-shim.ts";
import { buildReleaseAdapters, buildTrustAnchorReleaseCli } from "./release.ts";

declare const BUILD_TRUST_ANCHOR_PATH: string | undefined;
declare const BUILD_POLICY_PATH: string | undefined;
declare const BUILD_STATE_ROOT: string | undefined;

type LiveBuildSettings = {
  readonly policyPath: string;
  readonly stateRoot: string;
  readonly host?: HostSeam;
};

function buildLiveKeychainSecretReader(host: HostSeam): ReadKeychainSecret {
  return (input) => {
    if (host.platform !== "darwin") return Promise.resolve(null);
    return secrets.get({
      service: input.service.value,
      name: input.account.value,
    });
  };
}

export function liveBuild(settings: LiveBuildSettings): CredentialsCli {
  const host = settings.host ?? buildHostSeam();
  const opPath = requireAbsolutePath(
    join("/", "opt", "homebrew", "bin", "op"),
    "opPath",
  );
  const adapters = buildReleaseAdapters(opPath, host, {
    readKeychainSecret: buildLiveKeychainSecretReader(host),
  });

  return credentialsCli({
    policyPath: requireAbsolutePath(settings.policyPath, "policyPath"),
    stateRoot: requireAbsolutePath(settings.stateRoot, "stateRoot"),
    adapters,
    host,
    policyMode: "direct-live-fixture",
  });
}

export function liveTrustAnchorBuild(
  trustAnchorPath: string,
  host: HostSeam = buildHostSeam(),
): TrustAnchorBuildResult {
  return buildTrustAnchorReleaseCli(
    requireAbsolutePath(trustAnchorPath, "trustAnchorPath"),
    host,
    { readKeychainSecret: buildLiveKeychainSecretReader(host) },
  );
}

function compiledLiveSettings(): LiveBuildSettings {
  const host = buildHostSeam();
  const policyPath =
    typeof BUILD_POLICY_PATH === "string"
      ? BUILD_POLICY_PATH
      : join(
          host.userHome.value,
          ".config",
          "agent-credentials",
          "live-policy.json",
        );
  const stateRoot =
    typeof BUILD_STATE_ROOT === "string"
      ? BUILD_STATE_ROOT
      : join(host.userHome.value, ".local", "state", "agent-credentials-live");
  return { policyPath, stateRoot, host };
}

if (import.meta.main) {
  if (typeof BUILD_TRUST_ANCHOR_PATH === "string") {
    const anchorPath = BUILD_TRUST_ANCHOR_PATH;
    await runBuildProcess((argv) =>
      runTrustAnchorCli(argv, () => liveTrustAnchorBuild(anchorPath)),
    );
  } else {
    await runBuild(() => liveBuild(compiledLiveSettings()));
  }
}
