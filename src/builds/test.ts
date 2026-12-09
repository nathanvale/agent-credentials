import { appendFileSync } from "node:fs";
import { join } from "node:path";
import { buildDesktopAppAdapter } from "../adapters/desktop-app-adapter.ts";
import { buildInMemoryTestAdapter } from "../adapters/in-memory-test-adapter.ts";
import { buildKeychainAdapter } from "../adapters/keychain-adapter.ts";
import { buildSha256Verifier } from "../adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../adapters/service-account-adapter.ts";
import { type CredentialsCli, credentialsCli } from "../commands.ts";
import type {
  CredentialAdapter,
  CredentialAdapterName,
  OpVerifier,
  ReadKeychainSecret,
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
declare const BUILD_SECURITY_PATH: string | undefined;
declare const BUILD_KEYCHAIN_SECRET_VALUE: string | undefined;
declare const BUILD_KEYCHAIN_RECORD_FILE: string | undefined;
declare const BUILD_CHAIN_TOP: string | undefined;
declare const BUILD_PLATFORM: NodeJS.Platform | undefined;

type TestBuildSettings = {
  readonly policyPath: string;
  readonly stateRoot: string;
  readonly opPath: string;
  readonly opSha256: string;
  readonly userHome?: string;
  readonly uid?: number;
  readonly ownerUidForPath?: (path: string, statUid: number) => number;
  readonly chainTop?: string;
  readonly platform?: NodeJS.Platform;
  readonly callerFolder?: () => string;
  readonly environment?: Readonly<Record<string, string | undefined>>;
  readonly inMemorySecrets?: ReadonlyMap<string, string>;
  readonly onInMemoryRead?: () => void;
  readonly matchAccessRule?: CredentialPolicySeam["match"];
  readonly checkTripwire?: CredentialPolicySeam["checkTripwire"];
  readonly overrideServiceAccountAdapter?: (
    base: Extract<CredentialAdapter, { readonly reportsMissingOnCheck: true }>,
  ) => CredentialAdapter;
  readonly serviceAccountHelperTimeoutMs?: Milliseconds;
  readonly overrideDesktopAppAdapter?: (
    base: Extract<CredentialAdapter, { readonly reportsMissingOnCheck: false }>,
  ) => CredentialAdapter;
  readonly desktopAppHelperTimeoutMs?: Milliseconds;
  readonly securityPath?: string;
  readonly securityVerifier?: OpVerifier;
  readonly readKeychainSecret?: ReadKeychainSecret;
  readonly overrideKeychainAdapter?: (
    base: Extract<CredentialAdapter, { readonly reportsMissingOnCheck: true }>,
  ) => CredentialAdapter;
  readonly keychainHelperTimeoutMs?: Milliseconds;
};

function buildTestHost(settings: TestBuildSettings): HostSeam {
  const baseHost = buildHostSeam();
  return {
    userHome:
      settings.userHome === undefined
        ? baseHost.userHome
        : requireAbsolutePath(settings.userHome, "userHome"),
    callerFolder: settings.callerFolder ?? baseHost.callerFolder,
    environment: settings.environment ?? {},
    uid: settings.uid ?? baseHost.uid,
    ownerUidForPath: settings.ownerUidForPath ?? baseHost.ownerUidForPath,
    chainTop:
      settings.chainTop === undefined
        ? baseHost.chainTop
        : requireAbsolutePath(settings.chainTop, "chainTop"),
    platform: settings.platform ?? baseHost.platform,
  };
}

function buildTestAdapters(
  settings: TestBuildSettings,
  host: HostSeam,
): ReadonlyMap<CredentialAdapterName, CredentialAdapter> {
  const opPath = requireAbsolutePath(settings.opPath, "opPath");
  const opVerifier = buildSha256Verifier(settings.opSha256);
  const baseServiceAccount = buildServiceAccountAdapter({
    opPath,
    opVerifier,
    userHome: host.userHome,
    host,
    ...(settings.serviceAccountHelperTimeoutMs === undefined
      ? {}
      : { helperTimeoutMilliseconds: settings.serviceAccountHelperTimeoutMs }),
  });
  const serviceAccount =
    settings.overrideServiceAccountAdapter === undefined
      ? baseServiceAccount
      : settings.overrideServiceAccountAdapter(baseServiceAccount);
  const baseDesktopApp = buildDesktopAppAdapter({
    opPath,
    opVerifier,
    userHome: host.userHome,
    ...(settings.desktopAppHelperTimeoutMs === undefined
      ? {}
      : { helperTimeoutMilliseconds: settings.desktopAppHelperTimeoutMs }),
  });
  const desktopApp =
    settings.overrideDesktopAppAdapter === undefined
      ? baseDesktopApp
      : settings.overrideDesktopAppAdapter(baseDesktopApp);
  const securityPath = requireAbsolutePath(
    settings.securityPath ?? join("/", "usr", "bin", "security"),
    "securityPath",
  );
  const baseKeychain = buildKeychainAdapter({
    securityPath,
    userHome: host.userHome,
    ...(settings.securityVerifier === undefined
      ? {}
      : { securityVerifier: settings.securityVerifier }),
    ...(settings.readKeychainSecret === undefined
      ? {}
      : { readKeychainSecret: settings.readKeychainSecret }),
    ...(settings.keychainHelperTimeoutMs === undefined
      ? {}
      : { helperTimeoutMilliseconds: settings.keychainHelperTimeoutMs }),
  });
  const keychain =
    settings.overrideKeychainAdapter === undefined
      ? baseKeychain
      : settings.overrideKeychainAdapter(baseKeychain);
  const inMemory = buildInMemoryTestAdapter(
    settings.inMemorySecrets ?? new Map(),
    settings.onInMemoryRead,
  );
  return new Map<CredentialAdapterName, CredentialAdapter>([
    [serviceAccount.name, serviceAccount],
    [desktopApp.name, desktopApp],
    [keychain.name, keychain],
    [inMemory.name, inMemory],
  ]);
}

function buildTestPolicyOverrides(
  settings: TestBuildSettings,
): Partial<Pick<CredentialPolicySeam, "match" | "checkTripwire">> | undefined {
  if (
    settings.matchAccessRule === undefined &&
    settings.checkTripwire === undefined
  )
    return undefined;
  return {
    ...(settings.matchAccessRule === undefined
      ? {}
      : { match: settings.matchAccessRule }),
    ...(settings.checkTripwire === undefined
      ? {}
      : { checkTripwire: settings.checkTripwire }),
  };
}

export function testBuild(settings: TestBuildSettings): CredentialsCli {
  const host = buildTestHost(settings);
  const adapters = buildTestAdapters(settings, host);
  return credentialsCli(
    {
      policyPath: requireAbsolutePath(settings.policyPath, "policyPath"),
      stateRoot: requireAbsolutePath(settings.stateRoot, "stateRoot"),
      adapters,
      host,
    },
    buildTestPolicyOverrides(settings),
  );
}

function buildCompiledPolicyRootOwner(
  chainTop: string,
  policyPath: string,
): (path: string, statUid: number) => number {
  const prefix = chainTop === "/" ? "/" : `${chainTop}/`;
  return (path: string, statUid: number): number => {
    if (path === policyPath || path === chainTop) return 0;
    if (path.startsWith(prefix) && policyPath.startsWith(`${path}/`)) return 0;
    return statUid;
  };
}

function compiledTestSettings(): TestBuildSettings {
  const host = buildHostSeam();
  const policyPath =
    typeof BUILD_POLICY_PATH === "string"
      ? BUILD_POLICY_PATH
      : join(
          host.userHome.value,
          ".config",
          "my-agent-dojo",
          "agent-credentials",
          "test-policy.json",
        );
  return {
    policyPath,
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
    ...(typeof BUILD_CHAIN_TOP === "string"
      ? {
          chainTop: BUILD_CHAIN_TOP,
          ownerUidForPath: buildCompiledPolicyRootOwner(
            BUILD_CHAIN_TOP,
            policyPath,
          ),
        }
      : {}),
    ...(typeof BUILD_PLATFORM === "string" ? { platform: BUILD_PLATFORM } : {}),
    ...(typeof BUILD_SECURITY_PATH === "string"
      ? { securityPath: BUILD_SECURITY_PATH }
      : {}),
    ...(typeof BUILD_KEYCHAIN_SECRET_VALUE === "string"
      ? {
          readKeychainSecret: ({
            service,
            account,
          }): Promise<string | null> => {
            if (typeof BUILD_KEYCHAIN_RECORD_FILE === "string") {
              appendFileSync(
                BUILD_KEYCHAIN_RECORD_FILE,
                `${JSON.stringify({ service: service.value, account: account.value })}\n`,
              );
            }
            return Promise.resolve(BUILD_KEYCHAIN_SECRET_VALUE);
          },
        }
      : {}),
  };
}

if (import.meta.main) {
  await runBuild(() => testBuild(compiledTestSettings()));
}
