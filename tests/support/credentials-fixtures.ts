import { createHash } from "node:crypto";
import { chmodSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function makeFixtureId(char: string): string {
  return char.repeat(26);
}

export function makeFixtureOpReference(
  vaultChar: string,
  itemChar: string,
  field: string,
): string {
  return [
    "op:/",
    makeFixtureId(vaultChar),
    makeFixtureId(itemChar),
    field,
  ].join("/");
}

function writeExecutableScript(filePath: string, body: string): void {
  writeFileSync(filePath, body, { mode: 0o700 });
  chmodSync(filePath, 0o700);
}

export function writeFixtureChild(
  root: string,
  expected: {
    readonly secretSha256: string;
    readonly args: readonly string[];
    readonly workingFolder: string;
    readonly home: string;
    readonly exitCode?: number;
  },
): string {
  const scriptPath = join(root, "fixture-child.ts");
  const expectedArgsJson = JSON.stringify(expected.args);
  const expectedPath = [join("/", "usr", "bin"), join("/", "bin")].join(":");
  const code = `#!${process.execPath}
import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";

const stdinBytes = await new Response(Bun.stdin.stream()).bytes();
const actualSha = createHash("sha256").update(stdinBytes).digest("hex");
if (actualSha !== ${JSON.stringify(expected.secretSha256)}) process.exit(11);

const actualArgs = process.argv.slice(2);
if (JSON.stringify(actualArgs) !== ${JSON.stringify(expectedArgsJson)}) process.exit(12);

const envKeys = Object.keys(process.env).sort();
const expectedEnv = {
  HOME: ${JSON.stringify(expected.home)},
  LANG: "C",
  PATH: ${JSON.stringify(expectedPath)},
};
if (JSON.stringify(envKeys) !== JSON.stringify(["HOME", "LANG", "PATH"])) process.exit(13);
for (const key of envKeys) {
  if (process.env[key] !== expectedEnv[key]) process.exit(13);
}

if (realpathSync(process.cwd()) !== realpathSync(${JSON.stringify(expected.workingFolder)})) {
  process.exit(14);
}

process.exit(${String(expected.exitCode ?? 0)});
`;
  writeExecutableScript(scriptPath, code);
  return scriptPath;
}

export function writeOpDouble(
  root: string,
  options: {
    readonly recordFile: string;
    readonly secretValue: string;
    readonly mode?: "normal" | "missing" | "oversized" | "empty";
  },
): { readonly path: string; readonly sha256: string } {
  const opPath = join(root, "op-double.ts");
  const mode = options.mode ?? "normal";
  const code = `#!${process.execPath}
import { writeFileSync } from "node:fs";

const record = {
  argv: process.argv.slice(2),
  cwd: process.cwd(),
  env: { ...process.env },
};
writeFileSync(${JSON.stringify(options.recordFile)}, JSON.stringify(record));

if (${JSON.stringify(mode)} === "missing") {
  process.stderr.write('"item" isn\\'t an item in the vault.\\n');
  process.exit(1);
}
if (${JSON.stringify(mode)} === "oversized") {
  process.stdout.write("x".repeat(70000));
  process.exit(0);
}
if (${JSON.stringify(mode)} === "empty") {
  process.stdout.write("\\n");
  process.exit(0);
}
process.stdout.write(${JSON.stringify(`${options.secretValue}\n`)});
process.exit(0);
`;
  writeExecutableScript(opPath, code);
  const sha256 = createHash("sha256")
    .update(readFileSync(opPath))
    .digest("hex");
  return { path: opPath, sha256 };
}
