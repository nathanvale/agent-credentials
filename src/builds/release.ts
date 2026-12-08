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

function requireAbsolutePath(value: string, label: string): AbsolutePath {
  const parsed = readAbsolutePath(value);
  if (parsed === undefined) {
    throw new Error(`Invalid build path for ${label}.`);
  }
  return parsed;
}

export function releaseBuildPaths(userHome: string): {
  readonly policyPath: AbsolutePath;
  readonly stateRoot: AbsolutePath;
  readonly opPath: AbsolutePath;
} {
  return {
    policyPath: requireAbsolutePath(
      join(
        userHome,
        ".config",
        "my-agent-dojo",
        "agent-credentials",
        "policy.json",
      ),
      "policyPath",
    ),
    stateRoot: requireAbsolutePath(
      join(userHome, ".local", "state", "my-agent-dojo", "agent-credentials"),
      "stateRoot",
    ),
    opPath: requireAbsolutePath(
      join("/", "opt", "homebrew", "bin", "op"),
      "opPath",
    ),
  };
}

export function releaseBuild(host: HostSeam = buildHostSeam()) {
  const paths = releaseBuildPaths(host.userHome);
  const serviceAccount = buildServiceAccountAdapter({
    opPath: paths.opPath,
    userHome: host.userHome,
  });
  const adapters = new Map<CredentialAdapterName, CredentialAdapter>([
    [serviceAccount.name, serviceAccount],
  ]);

  return credentialsCli({
    policyPath: paths.policyPath,
    stateRoot: paths.stateRoot,
    opPath: paths.opPath,
    adapters,
    opVerifier: buildCodesignVerifier(),
    host,
  });
}

if (import.meta.main) {
  await runBuild(() => releaseBuild());
}
