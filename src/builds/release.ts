import { join } from "node:path";
import { buildDesktopAppAdapter } from "../adapters/desktop-app-adapter.ts";
import { buildKeychainAdapter } from "../adapters/keychain-adapter.ts";
import { buildCodesignVerifier } from "../adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../adapters/service-account-adapter.ts";
import { credentialsCli } from "../commands.ts";
import {
  readTrustAnchor,
  releaseTrustAnchorPath,
} from "../policy/trust-anchor.ts";
import type {
  CredentialAdapter,
  CredentialAdapterName,
} from "../shared/credential-adapter.ts";
import { buildHostSeam, type HostSeam } from "../shared/host-seam.ts";
import {
  type AbsolutePath,
  requireAbsolutePath,
} from "../shared/secret-references.ts";
import {
  runBuildProcess,
  runTrustAnchorCli,
  type TrustAnchorBuildResult,
} from "./launch-shim.ts";

export function buildReleaseAdapters(
  opPath: AbsolutePath,
  host: HostSeam,
): ReadonlyMap<CredentialAdapterName, CredentialAdapter> {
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
  return new Map<CredentialAdapterName, CredentialAdapter>([
    [serviceAccount.name, serviceAccount],
    [desktopApp.name, desktopApp],
    [keychain.name, keychain],
  ]);
}

export function buildTrustAnchorReleaseCli(
  trustAnchorPath: AbsolutePath,
  host: HostSeam = buildHostSeam(),
): TrustAnchorBuildResult {
  const anchorRead = readTrustAnchor(trustAnchorPath, host);
  if (!anchorRead.ok) {
    return {
      ok: false,
      reason: anchorRead.reason,
      anchorPath: trustAnchorPath,
    };
  }
  const { anchor } = anchorRead;
  const adapters = buildReleaseAdapters(anchor.opPath, host);
  return {
    ok: true,
    cli: credentialsCli({
      policyPath: anchor.policyPath,
      stateRoot: anchor.stateRoot,
      adapters,
      host,
      policyMode: "root-chain",
      ...(anchor.policySha256 === undefined
        ? {}
        : { expectedPolicyDigest: anchor.policySha256 }),
    }),
  };
}

export function releaseBuild(
  host: HostSeam = buildHostSeam(),
): TrustAnchorBuildResult {
  return buildTrustAnchorReleaseCli(releaseTrustAnchorPath(), host);
}

export async function runReleaseCli(
  argv: readonly string[] = process.argv.slice(2),
  host: HostSeam = buildHostSeam(),
): Promise<void> {
  await runTrustAnchorCli(argv, () => releaseBuild(host), host);
}

if (import.meta.main) {
  await runBuildProcess((argv) => runReleaseCli(argv));
}
