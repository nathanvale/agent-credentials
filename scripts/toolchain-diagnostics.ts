import { LOCK_COMMAND } from "./mise-adapter.ts";

export type ToolchainDiagnosticId =
  | "D1"
  | "D2"
  | "D7"
  | "D8"
  | "D9"
  | "D10"
  | "D12"
  | "D15"
  | "D21"
  | "D22"
  | "D23"
  | "D24"
  | "D25";

export type ToolchainSeverity = "FAIL" | "WARN";

export type ToolchainDiagnostic = {
  readonly id: ToolchainDiagnosticId;
  readonly severity: ToolchainSeverity;
  readonly check: string;
  readonly summary: string;
  readonly repair: string;
};

export const TOOLCHAIN_DIAGNOSTICS = {
  D1: {
    id: "D1",
    severity: "WARN",
    check: "mise",
    summary: "mise is not installed",
    repair: "install mise, then run mise install --locked.",
  },
  D2: {
    id: "D2",
    severity: "WARN",
    check: "mise",
    summary: "mise is older than min_version",
    repair: "run mise self-update or upgrade mise with your package manager.",
  },
  D7: {
    id: "D7",
    severity: "FAIL",
    check: "mise-lock",
    summary: "mise.lock is missing",
    repair: `run ${LOCK_COMMAND}.`,
  },
  D8: {
    id: "D8",
    severity: "FAIL",
    check: "mise-lock",
    summary: "mise.lock Bun version differs from mise.toml",
    repair: `run ${LOCK_COMMAND}.`,
  },
  D9: {
    id: "D9",
    severity: "FAIL",
    check: "mise-lock",
    summary: "mise.lock lacks a required platform or checksum",
    repair: `run ${LOCK_COMMAND}.`,
  },
  D10: {
    id: "D10",
    severity: "FAIL",
    check: "mise-config",
    summary: "mise config holds a key or template that needs trust",
    repair: "move it to mise.local.toml or run mise trust.",
  },
  D12: {
    id: "D12",
    severity: "FAIL",
    check: "workflow",
    summary:
      "workflow uses setup-bun, names a Bun version, or misconfigures jdx/mise-action",
    repair:
      "use jdx/mise-action@v5 with version equal to min_version and cache: false.",
  },
  D15: {
    id: "D15",
    severity: "FAIL",
    check: "workflow",
    summary: "jdx/mise-action step lacks its D15 failure reporting step",
    repair: `add an id on jdx/mise-action@v5 and a failure step printing D15 and ${LOCK_COMMAND}.`,
  },
  D21: {
    id: "D21",
    severity: "FAIL",
    check: "mise-config",
    summary:
      "mise.toml holds unexpected keys or tools, or .config/mise.toml declares bun",
    repair: "move the tool to .config/mise.toml, or move bun to mise.toml.",
  },
  D22: {
    id: "D22",
    severity: "FAIL",
    check: "mise-config",
    summary: "mise.toml bun pin is not an exact x.y.z version",
    repair: 'write an exact version such as "1.4.5" in mise.toml.',
  },
  D23: {
    id: "D23",
    severity: "FAIL",
    check: "mise-config",
    summary: "mise config is not valid TOML",
    repair: "fix the TOML syntax in the named file.",
  },
  D24: {
    id: "D24",
    severity: "FAIL",
    check: "mise",
    summary: "mise --version output cannot be read as a version",
    repair: "reinstall mise.",
  },
  D25: {
    id: "D25",
    severity: "FAIL",
    check: "mise",
    summary: "a mise command timed out",
    repair: "rerun; check the network for install and lock.",
  },
} as const satisfies Record<ToolchainDiagnosticId, ToolchainDiagnostic>;

export type ToolchainFinding = {
  readonly id: ToolchainDiagnosticId;
  readonly severity: ToolchainSeverity;
  readonly check: string;
  readonly detail: string;
};

export function toolchainFinding(
  id: ToolchainDiagnosticId,
  cause: string,
  severityOverride?: ToolchainSeverity,
): ToolchainFinding {
  const spec = TOOLCHAIN_DIAGNOSTICS[id];
  return {
    id,
    severity: severityOverride ?? spec.severity,
    check: spec.check,
    detail: `${id}: ${cause} Repair: ${spec.repair}`,
  };
}
