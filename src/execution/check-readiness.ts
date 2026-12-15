import type { ProgramsCapability } from "agent-cli-kernel";
import type {
  CredentialAdapter,
  CredentialAdapterName,
  OpVerifierCheck,
  SecretScopeSettings,
} from "../shared/credential-adapter.ts";
import {
  checkServiceScope,
  type CredentialPolicy,
  formatSecretDelivery,
  formatSecretPosition,
  readRuleSecretBindings,
  matchRuleLabel,
} from "../shared/credential-policy.ts";
import { type BuildSettings, checkLaunchTarget } from "../shared/host-seam.ts";
import type {
  SecretLabel,
  SecretReference,
  SecretScope,
} from "../shared/secret-references.ts";

type ScopeReadinessRow = {
  readonly scope: string;
  readonly adapter: CredentialAdapterName;
  readonly readiness: "ready" | "unavailable" | "needs-root";
};

type KeyReadiness = "ready" | "missing" | "unavailable" | "needs-root";

type LabelKeyReadinessRow = {
  readonly position: number;
  readonly delivery: string;
  readonly scope: string;
  readonly adapter: CredentialAdapterName;
  readonly readiness: KeyReadiness;
};

type LabelReadinessData = {
  readonly label: string;
  readonly scope: string;
  readonly adapter: CredentialAdapterName;
  readonly readiness: KeyReadiness;
  readonly readableCount: number;
  readonly totalCount: number;
  readonly summary: string;
  readonly keys: readonly [LabelKeyReadinessRow, ...LabelKeyReadinessRow[]];
};

type LabelCheckOutcome =
  | {
      readonly ok: true;
      readonly data: LabelReadinessData;
      readonly message: string;
    }
  | {
      readonly ok: false;
      readonly causeCode:
        | "DOMAIN_CREDENTIALS_UNAPPROVED"
        | "DOMAIN_CREDENTIALS_POLICY_INVALID";
      readonly message: string;
    };

type LabelKeyTarget = {
  readonly position: number;
  readonly delivery: string;
  readonly scope: SecretScope;
  readonly reference: SecretReference;
};

type LabelTarget = {
  readonly label: SecretLabel;
  readonly keys: readonly [LabelKeyTarget, ...LabelKeyTarget[]];
  readonly launchable: boolean;
};

function checkRootOnlyScope(
  policy: CredentialPolicy,
  scope: string,
  settings: BuildSettings,
): boolean {
  return settings.host.uid !== 0 && checkServiceScope(policy, scope);
}

function clearAdapterTokenCaches(settings: BuildSettings): void {
  for (const adapter of settings.adapters.values()) {
    adapter.clearTokenCache?.();
  }
}

export async function checkPolicyScopes(
  policy: CredentialPolicy,
  settings: BuildSettings,
  programs: ProgramsCapability,
): Promise<readonly ScopeReadinessRow[]> {
  clearAdapterTokenCaches(settings);
  try {
    const verificationCache = new Map<CredentialAdapterName, OpVerifierCheck>();
    const rows: ScopeReadinessRow[] = [];

    for (const scopeSettings of policy.scopes.values()) {
      const adapter = settings.adapters.get(scopeSettings.adapter);
      if (adapter === undefined) {
        rows.push({
          scope: scopeSettings.scope.value,
          adapter: scopeSettings.adapter,
          readiness: "unavailable",
        });
        continue;
      }
      if (checkRootOnlyScope(policy, scopeSettings.scope.value, settings)) {
        rows.push({
          scope: scopeSettings.scope.value,
          adapter: adapter.name,
          readiness: "needs-root",
        });
        continue;
      }
      let verified = verificationCache.get(adapter.name);
      if (verified === undefined) {
        verified = await adapter.verify(programs);
        verificationCache.set(adapter.name, verified);
      }
      if (!verified.ok) {
        rows.push({
          scope: scopeSettings.scope.value,
          adapter: adapter.name,
          readiness: "unavailable",
        });
        continue;
      }
      const checked = await adapter.checkScope(scopeSettings, programs);
      rows.push({
        scope: scopeSettings.scope.value,
        adapter: adapter.name,
        readiness: checked.kind,
      });
    }

    return rows;
  } finally {
    clearAdapterTokenCaches(settings);
  }
}

function resolveLabelTarget(
  policy: CredentialPolicy,
  label: SecretLabel,
): LabelTarget | undefined {
  const found = matchRuleLabel(policy, label);
  switch (found.kind) {
    case "access":
    case "service": {
      const [first, ...rest] = readRuleSecretBindings(found.rule.secrets).map(
        (binding): LabelKeyTarget => ({
          position: Number(formatSecretPosition(binding.position)),
          delivery: formatSecretDelivery(binding.delivery),
          scope: binding.scope,
          reference: binding.reference,
        }),
      );
      if (first === undefined) return undefined;
      return {
        label: found.rule.label,
        keys: [first, ...rest],
        launchable: true,
      };
    }
    case "ssh-access":
      return {
        label: found.rule.label,
        keys: [
          {
            position: 1,
            delivery: "ssh-key",
            scope: found.rule.scope,
            reference: found.rule.reference,
          },
        ],
        launchable: checkLaunchTarget(
          found.rule.sshPath.value,
          found.rule.workingFolder.value,
        ),
      };
    case "not-found":
      return undefined;
    default: {
      const unhandled: never = found;
      return unhandled;
    }
  }
}

function summarizeLabelKeys(
  rows: readonly [LabelKeyReadinessRow, ...LabelKeyReadinessRow[]],
): {
  readonly readiness: KeyReadiness;
  readonly readableCount: number;
  readonly summary: string;
  readonly message: string;
} {
  const totalCount = rows.length;
  const readableCount = rows.filter((row) => row.readiness === "ready").length;
  const failing = rows.filter((row) => row.readiness !== "ready");
  const lines = rows.map(
    (row) =>
      `position ${String(row.position)} (${row.delivery}): ${row.readiness}`,
  );
  if (failing.length === 0) {
    const summary =
      totalCount === 1
        ? "all 1 key readable"
        : `all ${String(totalCount)} keys readable`;
    return {
      readiness: "ready",
      readableCount,
      summary,
      message: [...lines, summary].join("\n"),
    };
  }
  const overall = (["unavailable", "needs-root"] as const).find((readiness) =>
    failing.some((row) => row.readiness === readiness),
  );
  const failingDetail = failing
    .map(
      (row) =>
        `position ${String(row.position)} ${row.delivery}: ${row.readiness}`,
    )
    .join(", ");
  const summary = `${String(readableCount)} of ${String(totalCount)} keys readable (${failingDetail})`;
  return {
    readiness: overall ?? "missing",
    readableCount,
    summary,
    message: [...lines, summary].join("\n"),
  };
}

async function checkKeyReadiness(input: {
  readonly keyTarget: LabelKeyTarget;
  readonly scopeSettings: SecretScopeSettings;
  readonly adapter: CredentialAdapter;
  readonly launchable: boolean;
  readonly policy: CredentialPolicy;
  readonly settings: BuildSettings;
  readonly programs: ProgramsCapability;
  readonly verificationCache: Map<CredentialAdapterName, OpVerifierCheck>;
}): Promise<KeyReadiness> {
  const { adapter, keyTarget } = input;
  if (checkRootOnlyScope(input.policy, keyTarget.scope.value, input.settings)) {
    return "needs-root";
  }
  if (!input.launchable) return "unavailable";
  let verified = input.verificationCache.get(adapter.name);
  if (verified === undefined) {
    verified = await adapter.verify(input.programs);
    input.verificationCache.set(adapter.name, verified);
  }
  if (!verified.ok) return "unavailable";
  const checked = await adapter.checkReference(
    keyTarget.reference,
    input.scopeSettings,
    input.programs,
  );
  return checked.kind;
}

export async function checkSecretLabel(input: {
  readonly label: SecretLabel;
  readonly policy: CredentialPolicy;
  readonly settings: BuildSettings;
  readonly programs: ProgramsCapability;
}): Promise<LabelCheckOutcome> {
  clearAdapterTokenCaches(input.settings);
  try {
    const target = resolveLabelTarget(input.policy, input.label);
    if (target === undefined) {
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_UNAPPROVED",
        message:
          "No access rule, SSH access rule, or Service rule approves this secret label. Repair: ask the host owner to add a rule for this secret label in the credential policy.",
      };
    }

    const verificationCache = new Map<CredentialAdapterName, OpVerifierCheck>();
    const rows: LabelKeyReadinessRow[] = [];

    for (const keyTarget of target.keys) {
      const scopeSettings: SecretScopeSettings | undefined =
        input.policy.scopes.get(keyTarget.scope.value);
      const adapter: CredentialAdapter | undefined =
        scopeSettings === undefined
          ? undefined
          : input.settings.adapters.get(scopeSettings.adapter);
      if (scopeSettings === undefined || adapter === undefined) {
        return {
          ok: false,
          causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
          message:
            "The access rule's credential adapter is not registered. Repair: verify the secret scope adapter in the host credential policy.",
        };
      }
      rows.push({
        position: keyTarget.position,
        delivery: keyTarget.delivery,
        scope: keyTarget.scope.value,
        adapter: adapter.name,
        readiness: await checkKeyReadiness({
          keyTarget,
          scopeSettings,
          adapter,
          launchable: target.launchable,
          policy: input.policy,
          settings: input.settings,
          programs: input.programs,
          verificationCache,
        }),
      });
    }

    const [firstRow, ...restRows] = rows;
    if (firstRow === undefined) {
      return {
        ok: false,
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
        message:
          "The rule has no secret bindings. Repair: add at least one secret binding to the rule in the host credential policy.",
      };
    }
    const orderedRows: readonly [
      LabelKeyReadinessRow,
      ...LabelKeyReadinessRow[],
    ] = [firstRow, ...restRows];
    const summarized = summarizeLabelKeys(orderedRows);
    return {
      ok: true,
      message: summarized.message,
      data: {
        label: target.label.value,
        scope: firstRow.scope,
        adapter: firstRow.adapter,
        readiness: summarized.readiness,
        readableCount: summarized.readableCount,
        totalCount: orderedRows.length,
        summary: summarized.summary,
        keys: orderedRows,
      },
    };
  } finally {
    clearAdapterTokenCaches(input.settings);
  }
}
