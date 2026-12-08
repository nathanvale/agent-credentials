import { join } from "node:path";
import { buildInMemoryTestAdapter } from "../adapters/in-memory-test-adapter.ts";
import {
  buildServiceAccountAdapter,
  buildSha256Verifier,
} from "../adapters/service-account-adapter.ts";
import { type CredentialsCli, credentialsCli } from "../commands.ts";
import type {
  CredentialAdapter,
  CredentialAdapterName,
} from "../shared/credential-adapter.ts";
import type { CredentialPolicySeam } from "../shared/credential-policy.ts";
import { buildHostSeam, type HostSeam } from "../shared/host-seam.ts";
import {
  type Milliseconds,
  requireAbsolutePath,
} from "../shared/secret-references.ts";
import { runBuild } from "./launch-shim.ts";

declare const BUILD_POLICY_PATH: string | undefined;
declare const BUILD_STATE_ROOT: string | undefined;
declare const BUILD_OP_PATH: string | undefined;
declare const BUILD_OP_SHA256: string | undefined;

type TestBuildSettings = {
  readonly policyPath: string;
  readonly stateRoot: string;
  readonly opPath: string;
  readonly opSha256: string;
  readonly userHome?: string;
  readonly uid?: number;
  readonly ownerUidForPath?: (path: string, statUid: number) => number;
  readonly callerFolder?: () => string;
  readonly environment?: Readonly<Record<string, string | undefined>>;
  readonly inMemorySecrets?: ReadonlyMap<string, string>;
  readonly onInMemoryRead?: () => void;
  readonly matchAccessRule?: CredentialPolicySeam["match"];
  readonly checkTripwire?: CredentialPolicySeam["checkTripwire"];
  readonly overrideServiceAccountAdapter?: (
    base: CredentialAdapter,
  ) => CredentialAdapter;
  readonly serviceAccountHelperTimeoutMs?: Milliseconds;
  readonly serviceAccountHelperShutdownMs?: Milliseconds;
};

export function testBuild(settings: TestBuildSettings): CredentialsCli {
  const baseHost = buildHostSeam();
  const host: HostSeam = {
    userHome:
      settings.userHome === undefined
        ? baseHost.userHome
        : requireAbsolutePath(settings.userHome, "userHome"),
    callerFolder: settings.callerFolder ?? baseHost.callerFolder,
    environment: settings.environment ?? {},
    uid: settings.uid ?? baseHost.uid,
    ownerUidForPath: settings.ownerUidForPath ?? baseHost.ownerUidForPath,
  };
  const opPath = requireAbsolutePath(settings.opPath, "opPath");
  const baseServiceAccount = buildServiceAccountAdapter({
    opPath,
    opVerifier: buildSha256Verifier(settings.opSha256),
    userHome: host.userHome,
    hostUid: host.uid,
    ...(settings.serviceAccountHelperTimeoutMs === undefined
      ? {}
      : { helperTimeoutMilliseconds: settings.serviceAccountHelperTimeoutMs }),
    ...(settings.serviceAccountHelperShutdownMs === undefined
      ? {}
      : {
          helperShutdownMilliseconds: settings.serviceAccountHelperShutdownMs,
        }),
  });
  const serviceAccount =
    settings.overrideServiceAccountAdapter === undefined
      ? baseServiceAccount
      : settings.overrideServiceAccountAdapter(baseServiceAccount);
  const inMemory = buildInMemoryTestAdapter(
    settings.inMemorySecrets ?? new Map(),
    settings.onInMemoryRead,
  );
  const adapters = new Map<CredentialAdapterName, CredentialAdapter>([
    [serviceAccount.name, serviceAccount],
    [inMemory.name, inMemory],
  ]);

  return credentialsCli(
    {
      policyPath: requireAbsolutePath(settings.policyPath, "policyPath"),
      stateRoot: requireAbsolutePath(settings.stateRoot, "stateRoot"),
      adapters,
      host,
    },
    settings.matchAccessRule === undefined &&
      settings.checkTripwire === undefined
      ? undefined
      : {
          ...(settings.matchAccessRule === undefined
            ? {}
            : { match: settings.matchAccessRule }),
          ...(settings.checkTripwire === undefined
            ? {}
            : { checkTripwire: settings.checkTripwire }),
        },
  );
}

function compiledTestSettings(): TestBuildSettings {
  const host = buildHostSeam();
  return {
    policyPath:
      typeof BUILD_POLICY_PATH === "string"
        ? BUILD_POLICY_PATH
        : join(
            host.userHome.value,
            ".config",
            "my-agent-dojo",
            "agent-credentials",
            "test-policy.json",
          ),
    stateRoot:
      typeof BUILD_STATE_ROOT === "string"
        ? BUILD_STATE_ROOT
        : join(
            host.userHome.value,
            ".local",
            "state",
            "my-agent-dojo",
            "agent-credentials-test",
          ),
    opPath:
      typeof BUILD_OP_PATH === "string"
        ? BUILD_OP_PATH
        : join("/", "bin", "false"),
    opSha256:
      typeof BUILD_OP_SHA256 === "string" ? BUILD_OP_SHA256 : "0".repeat(64),
    userHome: host.userHome.value,
  };
}

if (import.meta.main) {
  await runBuild(() => testBuild(compiledTestSettings()));
}
