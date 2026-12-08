import { join } from "node:path";
import { buildInMemoryTestAdapter } from "../adapters/in-memory-test-adapter.ts";
import {
  buildServiceAccountAdapter,
  buildSha256Verifier,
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
declare const BUILD_OP_PATH: string | undefined;
declare const BUILD_OP_SHA256: string | undefined;

type TestBuildSettings = {
  readonly policyPath: string;
  readonly stateRoot: string;
  readonly opPath: string;
  readonly opSha256: string;
  readonly userHome?: string;
  readonly callerFolder?: () => string;
  readonly environment?: Readonly<Record<string, string | undefined>>;
  readonly inMemorySecrets?: ReadonlyMap<string, string>;
  readonly onInMemoryRead?: () => void;
};

function requireAbsolutePath(value: string, label: string): AbsolutePath {
  const parsed = readAbsolutePath(value);
  if (parsed === undefined) {
    throw new Error(`Invalid test build path for ${label}.`);
  }
  return parsed;
}

export function testBuild(settings: TestBuildSettings) {
  const baseHost = buildHostSeam();
  const host: HostSeam = {
    userHome: settings.userHome ?? baseHost.userHome,
    callerFolder: settings.callerFolder ?? baseHost.callerFolder,
    environment: settings.environment ?? {},
  };
  const opPath = requireAbsolutePath(settings.opPath, "opPath");
  const serviceAccount = buildServiceAccountAdapter({
    opPath,
    userHome: host.userHome,
  });
  const inMemory = buildInMemoryTestAdapter(
    settings.inMemorySecrets ?? new Map(),
    settings.onInMemoryRead,
  );
  const adapters = new Map<CredentialAdapterName, CredentialAdapter>([
    [serviceAccount.name, serviceAccount],
    [inMemory.name, inMemory],
  ]);

  return credentialsCli({
    policyPath: requireAbsolutePath(settings.policyPath, "policyPath"),
    stateRoot: requireAbsolutePath(settings.stateRoot, "stateRoot"),
    opPath,
    adapters,
    opVerifier: buildSha256Verifier(settings.opSha256),
    host,
  });
}

function compiledTestSettings(): TestBuildSettings {
  const host = buildHostSeam();
  return {
    policyPath:
      typeof BUILD_POLICY_PATH === "string"
        ? BUILD_POLICY_PATH
        : join(
            host.userHome,
            ".config",
            "my-agent-dojo",
            "agent-credentials",
            "test-policy.json",
          ),
    stateRoot:
      typeof BUILD_STATE_ROOT === "string"
        ? BUILD_STATE_ROOT
        : join(
            host.userHome,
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
    userHome: host.userHome,
  };
}

if (import.meta.main) {
  await runBuild(() => testBuild(compiledTestSettings()));
}
