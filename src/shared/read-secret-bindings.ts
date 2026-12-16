import type { ProgramsCapability } from "agent-cli-kernel";
import type {
  AdapterRegistry,
  CredentialAdapter,
  CredentialAdapterName,
  OpVerifierCheck,
} from "./credential-adapter.ts";
import {
  type CredentialPolicy,
  formatSecretDelivery,
  formatSecretPosition,
  matchScopeAdapter,
  readRuleSecretBindings,
  type SecretBinding,
  type SecretBindings,
  type SecretDelivery,
  type SecretPosition,
} from "./credential-policy.ts";
import type { ReadOnceSecret } from "./read-once-secret.ts";
import type { Milliseconds } from "./secret-references.ts";

type DeliveredSecret = {
  readonly binding: SecretBinding;
  readonly secret: ReadOnceSecret;
};

export type DeliveredSecrets = {
  readonly entries: readonly [DeliveredSecret, ...DeliveredSecret[]];
  readonly registerBuffer: (buffer: Uint8Array) => void;
  readonly discard: () => void;
};

type SecretBindingsUnavailableReason =
  | "adapter-unavailable"
  | "verification-failed"
  | "budget-exceeded"
  | "read-unavailable";

type SecretBindingsFailure =
  | {
      readonly kind: "missing";
      readonly position: SecretPosition;
      readonly delivery: SecretDelivery;
    }
  | {
      readonly kind: "unavailable";
      readonly position: SecretPosition;
      readonly delivery: SecretDelivery;
      readonly reason: SecretBindingsUnavailableReason;
    };

type SecretBindingsRead =
  | { readonly kind: "all-read"; readonly secrets: DeliveredSecrets }
  | (SecretBindingsFailure & { readonly secretsRead: number });

export function formatSecretBindingFailure(
  failure: SecretBindingsFailure,
  repairText: string,
): string {
  const position = formatSecretPosition(failure.position);
  const delivery = formatSecretDelivery(failure.delivery);
  switch (failure.kind) {
    case "missing":
      return `The secret at position ${position} (${delivery}) is missing. Repair: ${repairText}`;
    case "unavailable":
      if (failure.reason === "budget-exceeded") {
        return `Reading secrets exceeded the 30-second budget at position ${position} (${delivery}). Repair: ${repairText}`;
      }
      return `The credential adapter could not read the secret at position ${position} (${delivery}). Repair: ${repairText}`;
    default: {
      const unhandled: never = failure;
      return unhandled;
    }
  }
}

function createSecretDiscarder(): {
  readonly collected: DeliveredSecret[];
  readonly usedAdapters: Set<CredentialAdapter>;
  readonly registerBuffer: (buffer: Uint8Array) => void;
  readonly discard: () => void;
} {
  const collected: DeliveredSecret[] = [];
  const ownedBuffers: Uint8Array[] = [];
  const usedAdapters = new Set<CredentialAdapter>();

  const discard = (): void => {
    for (const item of collected) {
      try {
        item.secret.discard();
      } catch {
        continue;
      }
    }
    collected.length = 0;
    for (const buffer of ownedBuffers) {
      try {
        buffer.fill(0);
      } catch {
        continue;
      }
    }
    ownedBuffers.length = 0;
    for (const adapter of usedAdapters) {
      try {
        adapter.clearTokenCache?.();
      } catch {
        continue;
      }
    }
  };

  return {
    collected,
    usedAdapters,
    registerBuffer: (buffer: Uint8Array): void => {
      ownedBuffers.push(buffer);
    },
    discard,
  };
}

type SingleBindingOutcome =
  | { readonly ok: true; readonly secret: ReadOnceSecret }
  | { readonly ok: false; readonly failure: SecretBindingsFailure };

async function readSingleBinding(input: {
  readonly binding: SecretBinding;
  readonly policy: CredentialPolicy;
  readonly adapters: AdapterRegistry;
  readonly programs: ProgramsCapability;
  readonly usedAdapters: Set<CredentialAdapter>;
  readonly verifiedAdapters: Map<CredentialAdapterName, OpVerifierCheck>;
  readonly budgetMs: number | undefined;
  readonly startMs: number;
  readonly now: () => number;
  readonly onSecretRead: () => void;
}): Promise<SingleBindingOutcome> {
  const { binding, budgetMs, startMs, now } = input;
  if (budgetMs !== undefined && now() - startMs >= budgetMs) {
    return {
      ok: false,
      failure: {
        kind: "unavailable",
        position: binding.position,
        delivery: binding.delivery,
        reason: "budget-exceeded",
      },
    };
  }
  const resolved = matchScopeAdapter(
    input.policy,
    binding.scope,
    input.adapters,
  );
  if (resolved === undefined) {
    return {
      ok: false,
      failure: {
        kind: "unavailable",
        position: binding.position,
        delivery: binding.delivery,
        reason: "adapter-unavailable",
      },
    };
  }
  input.usedAdapters.add(resolved.adapter);
  let verified = input.verifiedAdapters.get(resolved.adapter.name);
  if (verified === undefined) {
    verified = await resolved.adapter.verify(input.programs);
    input.verifiedAdapters.set(resolved.adapter.name, verified);
  }
  if (!verified.ok) {
    return {
      ok: false,
      failure: {
        kind: "unavailable",
        position: binding.position,
        delivery: binding.delivery,
        reason: "verification-failed",
      },
    };
  }
  const remainingMilliseconds =
    budgetMs === undefined
      ? undefined
      : Math.floor(budgetMs - (now() - startMs));
  if (remainingMilliseconds !== undefined && remainingMilliseconds < 1) {
    return {
      ok: false,
      failure: {
        kind: "unavailable",
        position: binding.position,
        delivery: binding.delivery,
        reason: "budget-exceeded",
      },
    };
  }
  const secretRead = await resolved.adapter.readSecret(
    binding.reference,
    resolved.scopeSettings,
    input.programs,
    remainingMilliseconds === undefined ? undefined : { remainingMilliseconds },
  );
  if (secretRead.kind === "secret") input.onSecretRead();
  if (budgetMs !== undefined && now() - startMs > budgetMs) {
    if (secretRead.kind === "secret") secretRead.secret.discard();
    return {
      ok: false,
      failure: {
        kind: "unavailable",
        position: binding.position,
        delivery: binding.delivery,
        reason: "budget-exceeded",
      },
    };
  }
  switch (secretRead.kind) {
    case "missing":
      return {
        ok: false,
        failure: {
          kind: "missing",
          position: binding.position,
          delivery: binding.delivery,
        },
      };
    case "unavailable":
      return {
        ok: false,
        failure: {
          kind: "unavailable",
          position: binding.position,
          delivery: binding.delivery,
          reason: "read-unavailable",
        },
      };
    case "secret":
      return { ok: true, secret: secretRead.secret };
    default: {
      const unhandled: never = secretRead;
      return unhandled;
    }
  }
}

export async function readSecretBindings(input: {
  readonly bindings: SecretBindings;
  readonly policy: CredentialPolicy;
  readonly adapters: AdapterRegistry;
  readonly programs: ProgramsCapability;
  readonly budgetMilliseconds?: Milliseconds;
  readonly now?: () => number;
}): Promise<SecretBindingsRead> {
  const ordered = readRuleSecretBindings(input.bindings);
  const now = input.now ?? ((): number => performance.now());
  const startMs = input.budgetMilliseconds === undefined ? 0 : now();
  const budgetMs = input.budgetMilliseconds?.value;
  const holder = createSecretDiscarder();
  const verifiedAdapters = new Map<CredentialAdapterName, OpVerifierCheck>();
  let secretsRead = 0;

  try {
    for (const binding of ordered) {
      const single = await readSingleBinding({
        binding,
        policy: input.policy,
        adapters: input.adapters,
        programs: input.programs,
        usedAdapters: holder.usedAdapters,
        verifiedAdapters,
        budgetMs,
        startMs,
        now,
        onSecretRead: () => {
          secretsRead += 1;
        },
      });
      if (!single.ok) {
        holder.discard();
        return { ...single.failure, secretsRead };
      }
      holder.collected.push({ binding, secret: single.secret });
    }
  } catch (error) {
    holder.discard();
    throw error;
  }

  const [first, ...rest] = holder.collected;
  if (first === undefined) {
    holder.discard();
    const firstBinding = ordered[0];
    return {
      kind: "unavailable",
      position: firstBinding.position,
      delivery: firstBinding.delivery,
      reason: "read-unavailable",
      secretsRead,
    };
  }

  return {
    kind: "all-read",
    secrets: {
      entries: [first, ...rest],
      registerBuffer: holder.registerBuffer,
      discard: holder.discard,
    },
  };
}
