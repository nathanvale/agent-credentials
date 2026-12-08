import { join } from "node:path";
import { buildDesktopAppAdapter } from "../adapters/desktop-app-adapter.ts";
import { buildCodesignVerifier } from "../adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../adapters/service-account-adapter.ts";
import { type CredentialsCli, credentialsCli } from "../commands.ts";
import type {
  CredentialAdapter,
  CredentialAdapterName,
} from "../shared/credential-adapter.ts";
import { buildHostSeam, type HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  requireAbsolutePath,
} from "../shared/secret-references.ts";
import { runBuild } from "./launch-shim.ts";

export function releaseBuildPaths(userHome: AbsolutePath): {
  readonly policyPath: AbsolutePath;
  readonly stateRoot: AbsolutePath;
  readonly opPath: AbsolutePath;
} {
  return {
    policyPath: requireAbsolutePath(
      join(
        userHome.value,
        ".config",
        "my-agent-dojo",
        "agent-credentials",
        "policy.json",
      ),
      "policyPath",
    ),
    stateRoot: requireAbsolutePath(
      join(
        userHome.value,
        ".local",
        "state",
        "my-agent-dojo",
        "agent-credentials",
      ),
      "stateRoot",
    ),
    opPath: requireAbsolutePath(
      join("/", "opt", "homebrew", "bin", "op"),
      "opPath",
    ),
  };
}

export function releaseBuild(host: HostSeam = buildHostSeam()): CredentialsCli {
  const paths = releaseBuildPaths(host.userHome);
  const opVerifier = buildCodesignVerifier();
  const serviceAccount = buildServiceAccountAdapter({
    opPath: paths.opPath,
    opVerifier,
    userHome: host.userHome,
    hostUid: host.uid,
  });
  const desktopApp = buildDesktopAppAdapter({
    opPath: paths.opPath,
    opVerifier,
    userHome: host.userHome,
  });
  const adapters = new Map<CredentialAdapterName, CredentialAdapter>([
    [serviceAccount.name, serviceAccount],
    [desktopApp.name, desktopApp],
  ]);

  return credentialsCli({
    policyPath: paths.policyPath,
    stateRoot: paths.stateRoot,
    adapters,
    host,
  });
}

if (import.meta.main) {
  await runBuild(() => releaseBuild());
}
