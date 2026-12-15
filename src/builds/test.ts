import { appendFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { buildDesktopAppAdapter } from "../adapters/desktop-app-adapter.ts";
import { buildInMemoryTestAdapter } from "../adapters/in-memory-test-adapter.ts";
import { buildKeychainAdapter } from "../adapters/keychain-adapter.ts";
import { sharedKeychainPipe } from "../adapters/keychain-pipe.ts";
import { buildSha256Verifier } from "../adapters/one-password-cli.ts";
import { buildServiceAccountAdapter } from "../adapters/service-account-adapter.ts";
import { buildPipeServiceFront } from "../adapters/service-front-pipe.ts";
import { type CredentialsCli, credentialsCli } from "../commands.ts";
import { readTrustAnchor } from "../policy/trust-anchor.ts";
import type {
  CheckKeychainSecret,
  CredentialAdapter,
  CredentialAdapterName,
  OpVerifier,
  ReadKeychainSecret,
} from "../shared/credential-adapter.ts";
import type { CredentialPolicySeam } from "../shared/credential-policy.ts";
import {
  buildHostSeam,
  type HostSeam,
  type ServiceFolders,
} from "../shared/host-seam.ts";
import type { ServiceFrontSeam } from "../shared/launch-plan.ts";
import {
  type Milliseconds,
  type PolicyDigest,
  requireAbsolutePath,
} from "../shared/secret-references.ts";
import {
  runBuild,
  runBuildProcess,
  runTrustAnchorCli,
  type TrustAnchorBuildResult,
} from "./launch-shim.ts";

declare const BUILD_TRUST_ANCHOR_PATH: string | undefined;
declare const BUILD_POLICY_PATH: string | undefined;
declare const BUILD_STATE_ROOT: string | undefined;
declare const BUILD_OP_PATH: string | undefined;
declare const BUILD_OP_SHA256: string | undefined;
declare const BUILD_SECURITY_PATH: string | undefined;
declare const BUILD_KEYCHAIN_SECRET_VALUE: string | undefined;
declare const BUILD_KEYCHAIN_RECORD_FILE: string | undefined;
declare const BUILD_CHAIN_TOP: string | undefined;
declare const BUILD_PLATFORM: string | undefined;
declare const BUILD_HOST_UID: string | undefined;
declare const BUILD_DIAGNOSTICS_HOME: string | undefined;
declare const BUILD_SERVICE_LOG_FOLDER: string | undefined;
declare const BUILD_SERVICE_RUN_FOLDER: string | undefined;

type TestBuildHostOptions = {
  readonly userHome?: string;
  readonly uid?: number;
  readonly ownerUidForPath?: (path: string, statUid: number) => number;
  readonly chainTop?: string;
  readonly platform?: NodeJS.Platform;
  readonly callerFolder?: () => string;
  readonly environment?: Readonly<Record<string, string | undefined>>;
  readonly now?: () => number;
};

type TestBuildAdapterOptions = {
  readonly opSha256: string;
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
  readonly checkKeychainSecret?: CheckKeychainSecret;
  readonly overrideKeychainAdapter?: (
    base: Extract<CredentialAdapter, { readonly reportsMissingOnCheck: true }>,
  ) => CredentialAdapter;
  readonly keychainHelperTimeoutMs?: Milliseconds;
};

type TestBuildSettings = TestBuildHostOptions &
  TestBuildAdapterOptions & {
    readonly policyPath: string;
    readonly stateRoot: string;
    readonly opPath: string;
    readonly expectedPolicyDigest?: PolicyDigest;
    readonly serviceFront?: ServiceFrontSeam;
    readonly serviceFolders?: ServiceFolders;
  };

type TestTrustAnchorBuildSettings = TestBuildHostOptions &
  TestBuildAdapterOptions & {
    readonly trustAnchorPath: string;
    readonly opPath?: string;
  };

function readNodePlatform(raw: unknown): NodeJS.Platform | undefined {
  switch (raw) {
    case "aix":
    case "android":
    case "cygwin":
    case "darwin":
    case "freebsd":
    case "haiku":
    case "linux":
    case "netbsd":
    case "openbsd":
    case "sunos":
    case "win32":
      return raw;
    default:
      return undefined;
  }
}

function buildTestHost(
  settings: TestBuildHostOptions,
  defaultDiagnosticsStateHome?: string,
): HostSeam {
  const baseHost = buildHostSeam();
  const needsDefaultDiagnostics =
    settings.userHome === undefined &&
    defaultDiagnosticsStateHome !== undefined &&
    settings.environment?.XDG_STATE_HOME === undefined;
  const environment = needsDefaultDiagnostics
    ? {
        ...settings.environment,
        XDG_STATE_HOME: defaultDiagnosticsStateHome,
      }
    : (settings.environment ?? {});
  return {
    userHome:
      settings.userHome === undefined
        ? baseHost.userHome
        : requireAbsolutePath(settings.userHome, "userHome"),
    callerFolder: settings.callerFolder ?? baseHost.callerFolder,
    environment,
    uid: settings.uid ?? baseHost.uid,
    ownerUidForPath: settings.ownerUidForPath ?? baseHost.ownerUidForPath,
    chainTop:
      settings.chainTop === undefined
        ? baseHost.chainTop
        : requireAbsolutePath(settings.chainTop, "chainTop"),
    platform: settings.platform ?? baseHost.platform,
    ...(settings.now === undefined
      ? baseHost.now === undefined
        ? {}
        : { now: baseHost.now }
      : { now: settings.now }),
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
    platform: host.platform,
    ...(settings.readKeychainSecret === undefined
      ? {}
      : { readKeychainSecret: settings.readKeychainSecret }),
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
    platform: host.platform,
    ...(settings.securityVerifier === undefined
      ? {}
      : { securityVerifier: settings.securityVerifier }),
    ...(settings.readKeychainSecret === undefined
      ? {}
      : { readKeychainSecret: settings.readKeychainSecret }),
    ...(settings.checkKeychainSecret === undefined
      ? {}
      : { checkKeychainSecret: settings.checkKeychainSecret }),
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
  settings: TestBuildAdapterOptions,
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
  const host = buildTestHost(
    settings,
    join(dirname(settings.stateRoot), ".test-diagnostics"),
  );
  const adapters = buildTestAdapters(settings, host);
  return credentialsCli(
    {
      policyPath: requireAbsolutePath(settings.policyPath, "policyPath"),
      stateRoot: requireAbsolutePath(settings.stateRoot, "stateRoot"),
      adapters,
      host,
      ...(settings.expectedPolicyDigest === undefined
        ? {}
        : { expectedPolicyDigest: settings.expectedPolicyDigest }),
      ...(settings.serviceFront === undefined
        ? {}
        : { serviceFront: settings.serviceFront }),
      ...(settings.serviceFolders === undefined
        ? {}
        : { serviceFolders: settings.serviceFolders }),
    },
    buildTestPolicyOverrides(settings),
  );
}

export function testTrustAnchorBuild(
  settings: TestTrustAnchorBuildSettings,
): TrustAnchorBuildResult {
  const host = buildTestHost(settings);
  const anchorPath = requireAbsolutePath(
    settings.trustAnchorPath,
    "trustAnchorPath",
  );
  const anchorRead = readTrustAnchor(anchorPath, host);
  if (!anchorRead.ok) {
    return {
      ok: false,
      reason: anchorRead.reason,
      anchorPath,
      platform: host.platform,
    };
  }
  const { anchor } = anchorRead;
  if (anchor.kind !== "local-macos") {
    return {
      ok: false,
      reason: "unsupported-platform",
      anchorPath,
      platform: host.platform,
    };
  }
  return {
    ok: true,
    cli: testBuild({
      ...settings,
      policyPath: anchor.policyPath.value,
      stateRoot: anchor.stateRoot.value,
      opPath: settings.opPath ?? anchor.opPath.value,
      ...(anchor.policySha256 === undefined
        ? {}
        : { expectedPolicyDigest: anchor.policySha256 }),
    }),
  };
}

function buildCompiledRootChainOwner(
  chainTop: string,
  targets: readonly string[],
): (path: string, statUid: number) => number {
  const prefix = chainTop === "/" ? "/" : `${chainTop}/`;
  return (path: string, statUid: number): number => {
    if (path === chainTop) return 0;
    for (const target of targets) {
      if (path === target) return 0;
      if (path.startsWith(prefix) && target.startsWith(`${path}/`)) return 0;
    }
    return statUid;
  };
}

function buildCompiledOptionalOverrides(): Pick<
  TestBuildAdapterOptions,
  "securityPath" | "readKeychainSecret"
> {
  return {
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

function compiledPlatformOverride():
  | { readonly platform: NodeJS.Platform }
  | Record<string, never> {
  if (typeof BUILD_PLATFORM !== "string") return {};
  const parsed = readNodePlatform(BUILD_PLATFORM);
  return parsed === undefined ? {} : { platform: parsed };
}

function compiledServiceOverrides(): Pick<
  TestBuildSettings,
  "uid" | "environment" | "serviceFolders"
> {
  return {
    ...(typeof BUILD_HOST_UID === "string" && /^\d+$/.test(BUILD_HOST_UID)
      ? { uid: Number(BUILD_HOST_UID) }
      : {}),
    ...(typeof BUILD_DIAGNOSTICS_HOME === "string"
      ? { environment: { XDG_STATE_HOME: BUILD_DIAGNOSTICS_HOME } }
      : {}),
    ...(typeof BUILD_SERVICE_LOG_FOLDER === "string" &&
    typeof BUILD_SERVICE_RUN_FOLDER === "string"
      ? {
          serviceFolders: {
            log: requireAbsolutePath(BUILD_SERVICE_LOG_FOLDER, "log"),
            run: requireAbsolutePath(BUILD_SERVICE_RUN_FOLDER, "run"),
          },
        }
      : {}),
  };
}

async function adoptServiceFront(): Promise<
  Pick<TestBuildSettings, "serviceFront">
> {
  const pipe = sharedKeychainPipe();
  return (await pipe.adopt())
    ? { serviceFront: buildPipeServiceFront(pipe) }
    : {};
}

function compiledTestSettings(): TestBuildSettings {
  const host = buildHostSeam();
  const policyPath =
    typeof BUILD_POLICY_PATH === "string"
      ? BUILD_POLICY_PATH
      : join(
          host.userHome.value,
          ".config",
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
            "agent-credentials-test",
          ),
    opPath:
      typeof BUILD_OP_PATH === "string"
        ? BUILD_OP_PATH
        : join("/", "bin", "false"),
    opSha256:
      typeof BUILD_OP_SHA256 === "string" ? BUILD_OP_SHA256 : "0".repeat(64),
    userHome: host.userHome.value,
    ...compiledPlatformOverride(),
    ...(typeof BUILD_CHAIN_TOP === "string"
      ? {
          chainTop: BUILD_CHAIN_TOP,
          ownerUidForPath: buildCompiledRootChainOwner(BUILD_CHAIN_TOP, [
            policyPath,
          ]),
        }
      : {}),
    ...buildCompiledOptionalOverrides(),
    ...compiledServiceOverrides(),
  };
}

function compiledTestTrustAnchorSettings(
  trustAnchorPath: string,
): TestTrustAnchorBuildSettings {
  const host = buildHostSeam();
  const rootTargets =
    typeof BUILD_POLICY_PATH === "string"
      ? [trustAnchorPath, BUILD_POLICY_PATH]
      : [trustAnchorPath];
  return {
    trustAnchorPath,
    ...(typeof BUILD_OP_PATH === "string" ? { opPath: BUILD_OP_PATH } : {}),
    opSha256:
      typeof BUILD_OP_SHA256 === "string" ? BUILD_OP_SHA256 : "0".repeat(64),
    userHome: host.userHome.value,
    ...compiledPlatformOverride(),
    ...(typeof BUILD_CHAIN_TOP === "string"
      ? {
          chainTop: BUILD_CHAIN_TOP,
          ownerUidForPath: buildCompiledRootChainOwner(
            BUILD_CHAIN_TOP,
            rootTargets,
          ),
        }
      : {}),
    ...buildCompiledOptionalOverrides(),
  };
}

if (import.meta.main) {
  if (typeof BUILD_TRUST_ANCHOR_PATH === "string") {
    const anchorPath = BUILD_TRUST_ANCHOR_PATH;
    await runBuildProcess((argv) =>
      runTrustAnchorCli(argv, () =>
        testTrustAnchorBuild(compiledTestTrustAnchorSettings(anchorPath)),
      ),
    );
  } else {
    const serviceFront = await adoptServiceFront();
    await runBuild(() =>
      testBuild({ ...compiledTestSettings(), ...serviceFront }),
    );
  }
}
