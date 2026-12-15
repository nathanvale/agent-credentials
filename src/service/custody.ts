import { closeSync, openSync, readSync, type Stats, statSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import type {
  AdapterRegistry,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import type {
  CredentialPolicy,
  ServiceRule,
} from "../shared/credential-policy.ts";
import type { HostSeam } from "../shared/host-seam.ts";
import {
  checkOwnerChain,
  formatOwnerChainFailure,
  type ServiceUserRead,
} from "../shared/owner-chain.ts";
import type { AbsolutePath } from "../shared/secret-references.ts";

type ServiceCustodyCheck =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly refusal: "permanent" | "temporary";
      readonly message: string;
    };

type CustodyHost = Pick<HostSeam, "ownerUidForPath" | "chainTop">;

const startAgain = "then let launchd or systemd start the Service rule again.";
const tokenFileMode = 0o400;
const anyExecuteBits = 0o111;

function refuse(
  message: string,
  refusal: "permanent" | "temporary" = "permanent",
): ServiceCustodyCheck {
  return { ok: false, refusal, message };
}

function readStats(path: string): Stats | undefined {
  try {
    return statSync(path, { throwIfNoEntry: false });
  } catch {
    return undefined;
  }
}

function opensAsScript(path: string): boolean {
  const fd = openSync(path, "r");
  try {
    const opening = Buffer.alloc(2);
    return readSync(fd, opening, 0, 2, 0) === 2 && opening.toString() === "#!";
  } finally {
    closeSync(fd);
  }
}

function checkExecutable(
  host: CustodyHost,
  rule: ServiceRule,
): ServiceCustodyCheck {
  const chain = checkOwnerChain({
    host,
    path: rule.executable,
    expected: { kind: "root-only" },
  });
  const repair = `Repair: install the server as one compiled program in a root-owned folder that group and world cannot write, such as /usr/local/lib/agent-credentials-services/${rule.label.value}/, ${startAgain}`;
  if (!chain.ok) {
    return refuse(
      `The Service rule's executable failed its custody check at ${formatOwnerChainFailure(chain)}. ${repair}`,
    );
  }
  try {
    const stat = statSync(rule.executable.value);
    if (!stat.isFile() || (stat.mode & anyExecuteBits) === 0) {
      return refuse(
        `The Service rule's executable is not an executable file. ${repair}`,
      );
    }
    if (opensAsScript(rule.executable.value)) {
      return refuse(
        `The Service rule's executable is a script that names an interpreter, not one compiled program. ${repair}`,
      );
    }
  } catch {
    return refuse(`The Service rule's executable cannot be read. ${repair}`);
  }
  return { ok: true };
}

function checkFirstArgument(rule: ServiceRule): ServiceCustodyCheck {
  const [first] = rule.args;
  if (first === undefined || first.length === 0) return { ok: true };
  const named = isAbsolute(first)
    ? first
    : join(rule.workingFolder.value, first);
  if (readStats(named)?.isFile() !== true) return { ok: true };
  return refuse(
    `The Service rule's first argument names an existing file (${named}), which is how an interpreter running a script looks. Repair: make the executable the compiled server itself and remove the script argument from the Service rule, ${startAgain}`,
  );
}

function checkWorkingFolder(
  host: CustodyHost,
  rule: ServiceRule,
  serviceUser: ServiceUserRead,
): ServiceCustodyCheck {
  const chain = checkOwnerChain({
    host,
    path: rule.workingFolder,
    expected: { kind: "root-and-service-user", serviceUser },
  });
  const repair = `Repair: make the Working folder a folder owned by root or ${rule.serviceUser.value} that world cannot write, under root-owned folders, ${startAgain}`;
  if (!chain.ok) {
    const ownerUnknown =
      chain.role === "leaf" &&
      chain.condition === "owner" &&
      serviceUser.kind === "absent";
    return ownerUnknown
      ? refuse(
          `The Service rule's Working folder is not owned by root, and the Service user ${rule.serviceUser.value} could not be found to compare it with (${chain.component}). Repair: create the Service user, or make the Working folder root-owned, ${startAgain}`,
          "temporary",
        )
      : refuse(
          `The Service rule's Working folder failed its custody check at ${formatOwnerChainFailure(chain)}. ${repair}`,
        );
  }
  if (readStats(rule.workingFolder.value)?.isDirectory() !== true) {
    return refuse(
      `The Service rule's Working folder is not a folder. ${repair}`,
    );
  }
  if (serviceUser.kind === "absent") {
    return refuse(
      `The Service user ${rule.serviceUser.value} could not be found. Repair: create the Service user, ${startAgain}`,
      "temporary",
    );
  }
  return { ok: true };
}

function checkOpProgram(
  host: CustodyHost,
  opPath: AbsolutePath,
): ServiceCustodyCheck {
  const chain = checkOwnerChain({
    host,
    path: opPath,
    expected: { kind: "root-only" },
  });
  return chain.ok
    ? { ok: true }
    : refuse(
        `The op program a Service rule's secret scope uses failed its custody check at ${formatOwnerChainFailure(chain)}. Repair: install op as a root-owned file under root-owned folders that group and world cannot write and name that path in the trust anchor, ${startAgain}`,
      );
}

function checkTokenFile(
  host: CustodyHost,
  tokenFile: AbsolutePath,
): ServiceCustodyCheck {
  const chain = checkOwnerChain({
    host,
    path: tokenFile,
    expected: { kind: "root-only-private" },
  });
  const repair = `Repair: make the token file root-owned with mode 0400 under root-owned folders, ${startAgain}`;
  if (!chain.ok) {
    return refuse(
      `The token file a Service rule's secret scope uses failed its custody check at ${formatOwnerChainFailure(chain)}. ${repair}`,
    );
  }
  const stat = readStats(tokenFile.value);
  if (stat?.isFile() !== true || (stat.mode & 0o777) !== tokenFileMode) {
    return refuse(
      `The token file a Service rule's secret scope uses is not a mode 0400 file. ${repair}`,
    );
  }
  return { ok: true };
}

function checkScope(
  host: CustodyHost,
  scopeSettings: SecretScopeSettings,
  adapters: AdapterRegistry,
): ServiceCustodyCheck {
  const opPath = adapters.get(scopeSettings.adapter)?.opPath;
  const op = opPath === undefined ? undefined : checkOpProgram(host, opPath);
  if (op?.ok === false) return op;
  return scopeSettings.adapter === "service-account" &&
    scopeSettings.tokenSource.kind === "host-secret-file"
    ? checkTokenFile(host, scopeSettings.tokenSource.path)
    : { ok: true };
}

function checkScopes(
  host: CustodyHost,
  rule: ServiceRule,
  policy: CredentialPolicy,
  adapters: AdapterRegistry,
): ServiceCustodyCheck {
  const scopes = new Set(
    rule.secrets.env.map((binding) => binding.scope.value),
  );
  for (const scope of scopes) {
    const scopeSettings = policy.scopes.get(scope);
    if (scopeSettings === undefined) continue;
    const checked = checkScope(host, scopeSettings, adapters);
    if (!checked.ok) return checked;
  }
  return { ok: true };
}

export function checkServiceCustody(input: {
  readonly host: CustodyHost;
  readonly rule: ServiceRule;
  readonly serviceUser: ServiceUserRead;
  readonly policy: CredentialPolicy;
  readonly adapters: AdapterRegistry;
}): ServiceCustodyCheck {
  const { host, rule } = input;
  const executable = checkExecutable(host, rule);
  if (!executable.ok) return executable;
  const firstArgument = checkFirstArgument(rule);
  if (!firstArgument.ok) return firstArgument;
  const workingFolder = checkWorkingFolder(host, rule, input.serviceUser);
  if (!workingFolder.ok) return workingFolder;
  return checkScopes(host, rule, input.policy, input.adapters);
}
