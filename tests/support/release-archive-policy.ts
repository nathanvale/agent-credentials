import { join } from "node:path";

export const keychainProvisionerPath = join(
  "/",
  "usr",
  "local",
  "libexec",
  "agent-credentials",
  "credentials-provisioner",
);
export const keychainLabelCheck = `${join("/", "usr", "local", "bin", "credentials")} check --label <label> --json`;

const manualSecurityWrite =
  /\bsecurity["']?(?:\s+-\w+(?:\s+[^-\s]\S*)?)*\s+(?:(?:add|delete)-(?:generic|internet)-password|set-(?:generic|internet)-password-partition-list)\b/;
const installerRun = /(?:^|\s)sh\s+\S*(?:host-installer|install)\.sh\b/;
const verifiedGate = /\bgh attestation verify\b.*(?:&&|;\s*then)$/;

function joinShellContinuations(markdown: string): string {
  return markdown.replace(/\\\n\s*/g, " ");
}

export function findKeychainRecipeViolations(markdown: string): string[] {
  const text = joinShellContinuations(markdown);
  return Object.entries({
    "security write": manualSecurityWrite.test(text),
    "missing provisioner route": !text.includes(keychainProvisionerPath),
    "op read keeps newline":
      !text.includes("op read -n ") ||
      /\bop read(?!\s+-n\b)[^\n|]*\|/.test(text),
    "scope readiness proof": /\bscopes?\b[^.\n]*"readiness"/.test(text),
    "missing label check": !text.includes(keychainLabelCheck),
  }).flatMap(([violation, broken]) => (broken ? [violation] : []));
}

function verifyBlocks(markdown: string): string[][] {
  return [...markdown.matchAll(/```sh\n([\s\S]*?)```/g)]
    .map((match) =>
      joinShellContinuations(match[1] ?? "")
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line !== ""),
    )
    .filter((lines) =>
      lines.some((line) => line.includes("gh attestation verify")),
    );
}

export function findUnverifiedInstallerRuns(markdown: string): string[] {
  const blocks = verifyBlocks(markdown);
  if (blocks.length === 0) return ["no attestation verify block"];
  return blocks.flatMap((lines) => {
    const runs = lines.flatMap((line, index) => {
      const found = installerRun.exec(line);
      if (found === null) return [];
      const before = line.slice(0, found.index).trim();
      return [before === "" ? (lines[index - 1] ?? "") : before];
    });
    if (runs.length === 0) return ["verify block runs no installer"];
    return runs
      .filter((gate) => !verifiedGate.test(gate))
      .map(() => "installer runs without a passed verify");
  });
}
