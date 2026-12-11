import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import {
  findKeychainRecipeViolations,
  findUnverifiedInstallerRuns,
  keychainLabelCheck,
  keychainProvisionerPath,
} from "../support/release-archive-policy.ts";

const pipe = `"<ref>" | ${keychainProvisionerPath} --service s`;
const recipe = `op read -n ${pipe}\n${keychainLabelCheck}`;
const recipeWith = (line: string) =>
  findKeychainRecipeViolations(`${recipe}\n${line}`);

const download = 'gh release download "$V" -p host-installer.sh -D "$BOOT"';
const verify =
  'gh attestation verify "$BOOT/host-installer.sh" \\\n  --deny-self-hosted-runners';
const run = 'sh "$BOOT/host-installer.sh" stage --version "$V"';
const bootstrap = (body: string) => `\`\`\`sh\n${body}\n\`\`\`\n`;

describe("release archive policy planted-fault self-tests", () => {
  test("the provisioner recipe passes and a missing recipe names every gap", () => {
    expect(recipeWith("security find-generic-password -s s")).toEqual([]);
    expect(findKeychainRecipeViolations("Pipe it.")).toEqual([
      "missing provisioner route",
      "op read keeps newline",
      "missing label check",
    ]);
  });

  test("generated class: each security CLI Keychain write form is refused, quoted or continued", () => {
    const quotedPath = `"${join("/", "usr", "bin", "security")}"`;
    const executables = ["security", quotedPath, "'security'"];
    const gaps = [" ", "\t", " \\\n ", " -q ", " -p kc ", " -i \\\n -p kc "];
    const verbs = "add-generic delete-generic add-internet set-generic";
    for (const executable of executables) {
      for (const verb of verbs.split(" ")) {
        const command = `${verb}-password${verb.startsWith("set") ? "-partition-list" : ""}`;
        for (const gap of gaps) {
          const planted = `${executable}${gap}${command} -s s`;
          expect(recipeWith(planted)).toEqual(["security write"]);
        }
      }
      expect(recipeWith(`${executable} find-generic-password`)).toEqual([]);
    }
  });

  test("generated class: op read without -n is refused on one line or across a continuation, beside a valid recipe", () => {
    for (const planted of [
      `op read ${pipe}`,
      `op read --account a ${pipe}`,
      `op read "<ref>" \\\n  | ${keychainProvisionerPath} --service s`,
      `op read "<ref>" \\\n  --account a \\\n  | ${keychainProvisionerPath}`,
    ]) {
      expect(recipeWith(planted)).toEqual(["op read keeps newline"]);
    }
    const continued = `op read -n "<ref>" \\\n  | ${keychainProvisionerPath}`;
    expect(recipeWith(continued)).toEqual([]);
  });

  test("scope readiness cited as item proof is refused", () => {
    const planted = 'confirm every scope shows "readiness": "ready"';
    expect(recipeWith(planted)).toEqual(["scope readiness proof"]);
  });

  test("an installer run gated on a passed verify passes, by if or by &&", () => {
    const gatedByIf = `if ${download} &&\n  ${verify}; then\n  ${run}\nelse\n  echo "Refused. Repair: rerun." >&2\nfi`;
    expect(findUnverifiedInstallerRuns(bootstrap(gatedByIf))).toEqual([]);
    const gatedByAnd = `${download} &&\n  ${verify} &&\n  ${run}`;
    expect(findUnverifiedInstallerRuns(bootstrap(gatedByAnd))).toEqual([]);
    const oneLine = `${download} && ${verify} && sh install.sh "$V"`;
    expect(findUnverifiedInstallerRuns(bootstrap(oneLine))).toEqual([]);
  });

  test("generated class: an installer run that does not wait for a passed verify is refused", () => {
    for (const body of [
      `${download}\n${verify}\n${run}`,
      `${download}\n${verify}; ${run}`,
      `${download}\n${verify} || ${run}`,
      `${download} && sh install.sh && ${verify}`,
      `${download}; ${verify}; sh install.sh`,
      `${download}\n${verify} &&\n  ${run}\n${run}`,
      `if ${download}; then\n  ${run}\nfi\n${verify}`,
    ]) {
      expect(findUnverifiedInstallerRuns(bootstrap(body))).toEqual([
        "installer runs without a passed verify",
      ]);
    }
  });

  test("a document with no verify block, or a verify block that runs nothing, is refused", () => {
    expect(findUnverifiedInstallerRuns(bootstrap(run))).toEqual([
      "no attestation verify block",
    ]);
    expect(findUnverifiedInstallerRuns(bootstrap(verify))).toEqual([
      "verify block runs no installer",
    ]);
  });
});
