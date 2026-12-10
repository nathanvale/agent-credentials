import {
  chmodSync,
  existsSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { openSsfC17Flags } from "../../scripts/check-native.ts";
import { keychainProvisionerSource } from "./native-launcher-sources.ts";
import { testFolder } from "./test-folder.ts";

type ProvisionerScriptFinding = {
  readonly rule: string;
  readonly detail: string;
};

type CommandOutput = {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
};

export type DarwinProvisionerWorkspace = {
  readonly root: string;
  readonly keychainPath: string;
  readonly lockedKeychainPath: string;
  readonly provisionerBin: string;
  readonly asanProvisionerBin: string;
  readonly rootUidProvisionerBin: string;
  readonly launcherReaderBin: string;
  readonly rogueReaderBin: string;
  readonly uid: number;
};

export function runProvisionerCommand(
  command: readonly string[],
  cwd: string,
  stdin?: Uint8Array | string,
): CommandOutput {
  const ran = Bun.spawnSync([...command], {
    cwd,
    env: { ...process.env },
    ...(stdin === undefined
      ? {}
      : { stdin: typeof stdin === "string" ? Buffer.from(stdin) : stdin }),
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
    killSignal: "SIGKILL",
  });
  return {
    exitCode: ran.exitCode ?? 128,
    stdout: ran.stdout.toString(),
    stderr: ran.stderr.toString(),
  };
}

function mustCompileBinary(command: readonly string[], cwd: string): void {
  const res = runProvisionerCommand(command, cwd);
  if (res.exitCode !== 0) {
    throw new Error(
      `${command[0]} failed (${String(res.exitCode)}): ${res.stderr}`,
    );
  }
}

function compileProvisionerBinary(options: {
  readonly cwd: string;
  readonly outfile: string;
  readonly expectUid: number;
  readonly rootChainSourcePath: string;
  readonly provisionerSourcePath: string;
  readonly extraFlags?: readonly string[];
}): void {
  mustCompileBinary(
    [
      "clang",
      ...openSsfC17Flags,
      ...(options.extraFlags ?? []),
      "-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null",
      `-DCRED_EXPECT_UID=${String(options.expectUid)}U`,
      options.rootChainSourcePath,
      options.provisionerSourcePath,
      "-o",
      options.outfile,
    ],
    options.cwd,
  );
  chmodSync(options.outfile, 0o755);
  mustCompileBinary(
    [
      "codesign",
      "--force",
      "--options",
      "runtime",
      "--sign",
      "-",
      options.outfile,
    ],
    options.cwd,
  );
}

export function createDarwinProvisionerWorkspace(options: {
  readonly rootChainSourcePath: string;
  readonly provisionerSourcePath: string;
}): DarwinProvisionerWorkspace {
  const root = realpathSync(testFolder("ac-74-"));
  chmodSync(root, 0o700);
  const uid = process.getuid ? process.getuid() : 0;
  const keychainPath = join(root, "isolated.keychain-db");
  const lockedKeychainPath = join(root, "locked.keychain-db");
  const kcPass = "ac-74-throwaway-pass";
  mustCompileBinary(
    ["security", "create-keychain", "-p", kcPass, keychainPath],
    root,
  );
  mustCompileBinary(
    ["security", "unlock-keychain", "-p", kcPass, keychainPath],
    root,
  );
  mustCompileBinary(
    ["security", "create-keychain", "-p", kcPass, lockedKeychainPath],
    root,
  );
  mustCompileBinary(["security", "lock-keychain", lockedKeychainPath], root);

  const provisionerBin = join(root, "credentials-provisioner");
  compileProvisionerBinary({
    cwd: root,
    outfile: provisionerBin,
    expectUid: uid,
    rootChainSourcePath: options.rootChainSourcePath,
    provisionerSourcePath: options.provisionerSourcePath,
  });

  const asanProvisionerBin = join(root, "credentials-provisioner-asan");
  compileProvisionerBinary({
    cwd: root,
    outfile: asanProvisionerBin,
    expectUid: uid,
    rootChainSourcePath: options.rootChainSourcePath,
    provisionerSourcePath: options.provisionerSourcePath,
    extraFlags: ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
  });

  const rootUidProvisionerBin = join(root, "credentials-provisioner-root-uid");
  compileProvisionerBinary({
    cwd: root,
    outfile: rootUidProvisionerBin,
    expectUid: uid === 0 ? 1 : 0,
    rootChainSourcePath: options.rootChainSourcePath,
    provisionerSourcePath: options.provisionerSourcePath,
  });

  const readerSrc = join(root, "reader.c");
  writeFileSync(readerSrc, keychainProvisionerSource);
  const launcherReaderBin = join(root, "launcher-reader");
  const rogueReaderBin = join(root, "rogue-reader");
  for (const target of [launcherReaderBin, rogueReaderBin]) {
    mustCompileBinary(
      [
        "clang",
        "-O2",
        readerSrc,
        "-framework",
        "Security",
        "-framework",
        "CoreFoundation",
        "-o",
        target,
      ],
      root,
    );
    chmodSync(target, 0o755);
    mustCompileBinary(
      ["codesign", "--force", "--options", "runtime", "--sign", "-", target],
      root,
    );
  }

  return {
    root,
    keychainPath,
    lockedKeychainPath,
    provisionerBin,
    asanProvisionerBin,
    rootUidProvisionerBin,
    launcherReaderBin,
    rogueReaderBin,
    uid,
  };
}

export function destroyDarwinProvisionerWorkspace(
  ws: DarwinProvisionerWorkspace | undefined,
): void {
  if (ws === undefined) return;
  for (const kc of [ws.keychainPath, ws.lockedKeychainPath]) {
    if (existsSync(kc)) {
      runProvisionerCommand(["security", "delete-keychain", kc], ws.root);
    }
  }
  if (existsSync(ws.root)) {
    rmSync(ws.root, { recursive: true, force: true });
  }
}

export function stripAsanSymbolizerWarnings(stderr: string): string {
  return stderr
    .split(/\r?\n/)
    .filter(
      (line) =>
        !/^(?:==\d+==\s*)?(?:WARN:.*symbolizer|HINT:.*\/atos\b)/i.test(line),
    )
    .join("\n")
    .trim();
}

export function assertSecretAbsent(
  output: string,
  secret: string,
  label = "provisioner-output",
): void {
  if (secret.length === 0) {
    throw new Error(`assertSecretAbsent(${label}): secret must be non-empty`);
  }
  if (output.includes(secret)) {
    throw new Error(`Secret leaked in ${label}`);
  }
}

export function extractProvisionerSetupGenerator(
  scriptText: string,
): string | undefined {
  const match = scriptText.match(/bun - <<'EOF'\r?\n([\s\S]*?)\r?\nEOF/);
  return match?.[1];
}

export function verifyReleaseProvisionerScript(
  scriptText: string,
): readonly ProvisionerScriptFinding[] {
  const checks: readonly (readonly [string, boolean])[] = [
    [
      "policy-file-mode",
      /sudo install -o root -g "\$\(id -gn\)" -m 0640 "\$SIBLING_TMP\/policy\.json" \/private\/etc\/agent-credentials\/sibling-proof-policy\.json/.test(
        scriptText,
      ) && !/m 0644[^\n]*sibling-proof-policy\.json/.test(scriptText),
    ],
    [
      "trust-anchor-mode",
      /sudo install -o root -g wheel -m 0644 "\$SIBLING_TMP\/trust-anchor\.json" \/private\/etc\/agent-credentials\/trust-anchor\.json/.test(
        scriptText,
      ),
    ],
    [
      "canonical-realpath",
      scriptText.includes("realpathSync") &&
        !scriptText.includes('process.env.SIBLING_TMP + "/workdir"') &&
        !scriptText.includes('process.env.SIBLING_TMP + "/state"'),
    ],
    [
      "policy-explicit-delivery-timeout",
      scriptText.includes('delivery: { kind: "stdin" }') &&
        /timeoutMs:\s*\d+/.test(scriptText),
    ],
    [
      "verify-acl-denial",
      scriptText.includes("verify)") &&
        scriptText.includes("-25293") &&
        scriptText.includes(
          '[ "$bin_a_out" = "$expected_denied" ] || refuse',
        ) &&
        scriptText.includes('[ "$prov_a_out" = "$expected_denied" ] || refuse'),
    ],
    [
      "verify-item-b-secret",
      scriptText.includes("ITEM_B_BIN_SECRET") &&
        scriptText.includes(
          '[ "$bin_b_out" = "ITEM_B_BIN_SECRET" ] || refuse',
        ) &&
        scriptText.includes('[ "$prov_b_out" = "$expected_denied" ] || refuse'),
    ],
  ];
  return checks
    .filter(([, ok]) => !ok)
    .map(([rule]) => ({ rule, detail: `failed ${rule}` }));
}
