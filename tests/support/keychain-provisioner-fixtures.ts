import {
  chmodSync,
  existsSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { openSsfC17Flags } from "../../scripts/check-native.ts";
import { keychainProvisionerSource } from "./native-launcher-sources.ts";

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

export function mustCompileBinary(
  command: readonly string[],
  cwd: string,
): void {
  const res = runProvisionerCommand(command, cwd);
  if (res.exitCode !== 0) {
    throw new Error(
      `${command[0]} failed (${String(res.exitCode)}): ${res.stderr}`,
    );
  }
}

export function compileProvisionerBinary(options: {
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
      join(dirname(options.rootChainSourcePath), "keychain-path.c"),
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

export type DarwinProvisionerWorkspaceOptions = {
  readonly root: string;
  readonly rootChainSourcePath: string;
  readonly provisionerSourcePath: string;
};

export function deleteKeychains(
  keychainPaths: readonly string[],
  cwd: string,
): readonly string[] {
  const failures: string[] = [];
  for (const keychainPath of keychainPaths) {
    if (!existsSync(keychainPath)) continue;
    const deleted = runProvisionerCommand(
      ["security", "delete-keychain", keychainPath],
      cwd,
    );
    if (deleted.exitCode !== 0) {
      failures.push(
        `security delete-keychain ${keychainPath} failed (${String(deleted.exitCode)}): ${deleted.stderr.trim()}. Repair: run security delete-keychain ${keychainPath}, then confirm security list-keychains -d user no longer lists it.`,
      );
    }
  }
  return failures;
}

function workspaceKeychainPaths(root: string): {
  readonly keychainPath: string;
  readonly lockedKeychainPath: string;
} {
  return {
    keychainPath: join(root, "isolated.keychain-db"),
    lockedKeychainPath: join(root, "locked.keychain-db"),
  };
}

export function createDarwinProvisionerWorkspace(
  options: DarwinProvisionerWorkspaceOptions,
): DarwinProvisionerWorkspace {
  const root = realpathSync(options.root);
  try {
    return buildDarwinProvisionerWorkspace(root, options);
  } catch (error) {
    const { keychainPath, lockedKeychainPath } = workspaceKeychainPaths(root);
    const failures = deleteKeychains([keychainPath, lockedKeychainPath], root);
    rmSync(root, { recursive: true, force: true });
    if (failures.length === 0) throw error;
    throw new Error(failures.join("\n"), { cause: error });
  }
}

function buildDarwinProvisionerWorkspace(
  root: string,
  options: DarwinProvisionerWorkspaceOptions,
): DarwinProvisionerWorkspace {
  chmodSync(root, 0o700);
  const uid = process.getuid ? process.getuid() : 0;
  const { keychainPath, lockedKeychainPath } = workspaceKeychainPaths(root);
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
  const failures = deleteKeychains(
    [ws.keychainPath, ws.lockedKeychainPath],
    ws.root,
  );
  rmSync(ws.root, { recursive: true, force: true });
  if (failures.length > 0) throw new Error(failures.join("\n"));
}

export const secretBufferWipeCall =
  "(void)memset_s(secret_buffer, sizeof(secret_buffer), 0, sizeof(secret_buffer));";

export const zeroizationDisabledFaults: readonly (readonly [string, string])[] =
  [
    ["if-zero-only", `#if 0\n${secretBufferWipeCall}\n#endif`],
    [
      "if-multiline-comment-zero",
      `#if /* Platform:\n*/ 0\n${secretBufferWipeCall}\n#endif`,
    ],
    [
      "nested-if-zero",
      `#if 0\n#if 1\nint a = 0;\n#else\n${secretBufferWipeCall}\n#endif\n#endif`,
    ],
    ["ifdef-unknown", `#ifdef NEVER_DEFINED\n${secretBufferWipeCall}\n#endif`],
    ["if-zero-plus-zero", `#if 0+0\n${secretBufferWipeCall}\n#endif`],
    ["if-unbalanced-paren", `#if (1\n${secretBufferWipeCall}\n#endif`],
    ["if-invalid-suffix", `#if 1UU\n${secretBufferWipeCall}\n#endif`],
    ["size-zero-wipe", "(void)memset_s(secret_buffer, 0, 0, 0);"],
  ];

export const zeroizationAnnexKFaults: readonly (readonly [string, string])[] = [
  ["annex-k-sum", "#define __STDC_WANT_LIB_EXT1__ 1+1"],
  ["annex-k-spliced-sum", "#define __STDC_WANT_LIB_EXT1__ 1\\\n+1"],
  [
    "annex-k-comment-sum",
    "#define __STDC_WANT_LIB_EXT1__ 1 /* Platform:\n*/ +1",
  ],
  ["annex-k-trailing-string", '#define __STDC_WANT_LIB_EXT1__ 1 "extra"'],
  ["annex-k-zero", "#define __STDC_WANT_LIB_EXT1__ 0"],
  ["annex-k-trailing", "#define __STDC_WANT_LIB_EXT1__ 1 2"],
  [
    "annex-k-redefined-zero",
    "#define __STDC_WANT_LIB_EXT1__ 1\n#define __STDC_WANT_LIB_EXT1__ 0",
  ],
  [
    "annex-k-redefined-zero-nested",
    "#define __STDC_WANT_LIB_EXT1__ 1\n#ifdef NEVER\n#define __STDC_WANT_LIB_EXT1__ 0\n#endif",
  ],
  [
    "annex-k-ifdef-undef",
    "#define __STDC_WANT_LIB_EXT1__ 1\n#ifdef __STDC_WANT_LIB_EXT1__\n#undef __STDC_WANT_LIB_EXT1__\n#endif",
  ],
  ["annex-k-unterminated-if", "#define __STDC_WANT_LIB_EXT1__ 1\n#if 1\n"],
  ["annex-k-stray-endif", "#define __STDC_WANT_LIB_EXT1__ 1\n#endif\n"],
];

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

const shellQuotedArg = `(?:"(?:[^"\\\\]|\\\\.)*"|'[^']*')`;

function escapeRegExpLiteral(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function hasUnmaskedRefuseAssertion(
  scriptText: string,
  condition: string,
): boolean {
  const joined = scriptText.replace(/\\\r?\n/g, "");
  const pattern = new RegExp(
    `^[ \\t]*${escapeRegExpLiteral(condition)}[ \\t]+\\|\\|[ \\t]+refuse[ \\t]+${shellQuotedArg}[ \\t]+${shellQuotedArg}(?:[ \\t]+\\d+)?[ \\t]*$`,
  );
  return joined.split(/\r?\n/).some((line) => pattern.test(line));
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
        hasUnmaskedRefuseAssertion(scriptText, '[ "$bin_a_rc" -eq 1 ]') &&
        hasUnmaskedRefuseAssertion(
          scriptText,
          '[ "$bin_a_out" = "$expected_denied" ]',
        ) &&
        hasUnmaskedRefuseAssertion(scriptText, '[ "$prov_a_rc" -eq 1 ]') &&
        hasUnmaskedRefuseAssertion(
          scriptText,
          '[ "$prov_a_out" = "$expected_denied" ]',
        ),
    ],
    [
      "provision-exec",
      scriptText.includes("provision)") &&
        /--account item-a \\\n\s+--launcher \/usr\/local\/bin\/credentials \\\n\s+--keychain "\$SIBLING_KC"/.test(
          scriptText,
        ) &&
        scriptText.includes(
          "credentials exec --label sibling-item-a --program /bin/sh --arg -c",
        ),
    ],
    [
      "verify-item-b-secret",
      scriptText.includes("ITEM_B_BIN_SECRET") &&
        hasUnmaskedRefuseAssertion(scriptText, '[ "$bin_b_rc" -eq 0 ]') &&
        hasUnmaskedRefuseAssertion(
          scriptText,
          '[ "$bin_b_out" = "ITEM_B_BIN_SECRET" ]',
        ) &&
        hasUnmaskedRefuseAssertion(scriptText, '[ "$prov_b_rc" -eq 1 ]') &&
        hasUnmaskedRefuseAssertion(
          scriptText,
          '[ "$prov_b_out" = "$expected_denied" ]',
        ),
    ],
  ];
  return checks
    .filter(([, ok]) => !ok)
    .map(([rule]) => ({ rule, detail: `failed ${rule}` }));
}
