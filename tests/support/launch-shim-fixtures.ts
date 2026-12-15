import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { dirname, join } from "node:path";
import {
  makeFixtureId,
  makeReleaseScopeSettings,
  makeReleaseSecretReference,
  type ReleaseAdapterName,
  sha256Hex,
  writeOpDouble,
  writePolicyFile,
} from "./credentials-fixtures.ts";
import { writeSecurityDouble } from "./keychain-fixtures.ts";
import { testFolder } from "./test-folder.ts";

export const repoRoot = join(import.meta.dir, "../..");

type LaunchShimMarkers = {
  readonly bunfig: string;
  readonly ps4: string;
  readonly zdotdir: string;
  readonly bunOptions: string;
  readonly fakeOp: string;
  readonly callerHook: string;
  readonly workingHook: string;
};

type Check5Workspace = {
  readonly root: string;
  readonly callerFolder: string;
  readonly workingFolder: string;
  readonly stateRoot: string;
  readonly policyPath: string;
  readonly childPath: string;
  readonly opPath: string;
  readonly opSha256: string;
  readonly securityPath: string;
  readonly keychainService: string;
  readonly keychainAccount: string;
  readonly keychainRecordFile: string;
  readonly recordFile: string;
  readonly tokenValue: string;
  readonly account: string;
  readonly secretValue: string;
  readonly fakeOpPath: string;
  readonly fakeDotfilesBinOpPath: string;
  readonly fakeDotfilesOpPath: string;
  readonly fakeHomePolicyPath: string;
  readonly fakeXdgPolicyPath: string;
  readonly markers: LaunchShimMarkers;
  readonly plantedEnv: Readonly<Record<string, string>>;
};

function writeExecutable(filePath: string, content: string): void {
  writeFileSync(filePath, content, { mode: 0o700 });
  chmodSync(filePath, 0o700);
}

function writeHookChild(
  scriptPath: string,
  expected: {
    readonly secretSha256: string;
    readonly workingFolder: string;
    readonly home: string;
  },
): void {
  const expectedPath = [join("/", "usr", "bin"), join("/", "bin")].join(":");
  const code = `#!${process.execPath}
import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";

const stdinBytes = await new Response(Bun.stdin.stream()).bytes();
const actualSha = createHash("sha256").update(stdinBytes).digest("hex");
if (actualSha !== ${JSON.stringify(expected.secretSha256)}) process.exit(11);

const hookRun = Bun.spawnSync(["./hook"], {
  cwd: process.cwd(),
  stdout: "pipe",
  stderr: "pipe",
  timeout: 10_000,
});
if (hookRun.exitCode !== 0) process.exit(hookRun.exitCode);

const envKeys = Object.keys(process.env).sort();
if (JSON.stringify(envKeys) !== JSON.stringify(["HOME", "LANG", "PATH"])) process.exit(13);
if (process.env.HOME !== ${JSON.stringify(expected.home)}) process.exit(13);
if (process.env.LANG !== "C") process.exit(13);
if (process.env.PATH !== ${JSON.stringify(expectedPath)}) process.exit(13);

if (realpathSync(process.cwd()) !== realpathSync(${JSON.stringify(expected.workingFolder)})) {
  process.exit(14);
}
process.exit(0);
`;
  writeExecutable(scriptPath, code);
}

export function createCheck5Workspace(
  prefix: string,
  options?: {
    readonly missingToken?: boolean;
    readonly adapter?: ReleaseAdapterName;
  },
): Check5Workspace {
  const root = testFolder(prefix);
  const callerFolder = join(root, "caller");
  const workingFolder = join(root, "work");
  const stateRoot = join(root, "state");
  const policyFolder = join(root, "policy-dir");
  const zdotdir = join(root, "zdotdir");
  const fakeBin = join(root, "fake-bin");
  const fakeHome = join(root, "fake-home");
  const fakeXdg = join(root, "fake-xdg");
  const fakeDotfiles = join(root, "fake-dotfiles");

  const fakeDotfilesBin = join(fakeDotfiles, "bin");
  for (const folder of [
    callerFolder,
    workingFolder,
    zdotdir,
    fakeBin,
    fakeHome,
    fakeXdg,
    fakeDotfiles,
    fakeDotfilesBin,
  ]) {
    mkdirSync(folder, { recursive: true, mode: 0o700 });
  }

  const markers: LaunchShimMarkers = {
    bunfig: join(root, "marker-bunfig"),
    ps4: join(root, "marker-ps4"),
    zdotdir: join(root, "marker-zdotdir"),
    bunOptions: join(root, "marker-bun-options"),
    fakeOp: join(root, "marker-fake-op"),
    callerHook: join(root, "marker-caller-hook"),
    workingHook: join(root, "marker-working-hook"),
  };

  writeFileSync(
    join(callerFolder, "planted-preload.ts"),
    `import { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(markers.bunfig)}, "bunfig");\n`,
  );
  writeFileSync(
    join(callerFolder, "bunfig.toml"),
    'preload = ["./planted-preload.ts"]\n',
  );
  writeFileSync(
    join(callerFolder, ".env"),
    "OP_SERVICE_ACCOUNT_TOKEN=planted-dotenv-token\nPLANTED_DOTENV_MARKER=1\n",
  );
  const touchPath = join("/", "usr", "bin", "touch");
  const shPath = join("/", "bin", "sh");
  writeExecutable(
    join(callerFolder, "hook"),
    `#!${shPath}\n${touchPath} '${markers.callerHook}'\nexit 42\n`,
  );
  writeExecutable(
    join(workingFolder, "hook"),
    `#!${shPath}\n${touchPath} '${markers.workingHook}'\nexit 0\n`,
  );

  writeFileSync(
    join(zdotdir, ".zshenv"),
    `${touchPath} '${markers.zdotdir}'\n`,
  );
  const bunOptionsPreload = join(root, "bun-options-preload.ts");
  writeFileSync(
    bunOptionsPreload,
    `import { writeFileSync } from "node:fs";\nwriteFileSync(${JSON.stringify(markers.bunOptions)}, "bun-options");\n`,
  );

  const fakeOpScript = `#!${shPath}\n${touchPath} '${markers.fakeOp}'\nprintf 'planted-secret\\n'\n`;
  const fakeOpPath = join(fakeBin, "op");
  const fakeDotfilesBinOpPath = join(fakeDotfilesBin, "op");
  const fakeDotfilesOpPath = join(fakeDotfiles, "op");
  writeExecutable(fakeOpPath, fakeOpScript);
  writeExecutable(fakeDotfilesBinOpPath, fakeOpScript);
  writeExecutable(fakeDotfilesOpPath, fakeOpScript);

  const tokenValue = "ops_check5_real_token_value";
  const tokenPath = join(root, "sa-token");
  if (options?.missingToken !== true) {
    writeFileSync(tokenPath, `${tokenValue}\n`, { mode: 0o600 });
  }

  const secretValue = "check5-real-secret-value";
  const recordFile = join(root, "op-record.jsonl");
  const opDouble = writeOpDouble(root, { recordFile, secretValue });
  const securityDouble = writeSecurityDouble(root, {
    recordFile: join(root, "security-record.jsonl"),
  });
  const keychainRecordFile = join(root, "keychain-record.jsonl");
  const keychainService = "fixture.keychain.check5";
  const keychainAccount = "check5-account";

  const childPath = join(root, "hook-child.ts");
  writeHookChild(childPath, {
    secretSha256: sha256Hex(secretValue),
    workingFolder,
    home: userInfo().homedir,
  });

  const adapter: ReleaseAdapterName = options?.adapter ?? "service-account";
  const account = "acct-check5-fixture";
  const scopeSettings = makeReleaseScopeSettings(adapter, {
    vaultId: makeFixtureId("a"),
    tokenPath,
    account,
    service: keychainService,
  });

  const policyPath = writePolicyFile(policyFolder, "policy.json", {
    scopes: { "fixture-scope": scopeSettings },
    rules: [
      {
        label: "check5-rule",
        name: "Check 5 rule",
        program: childPath,
        args: [],
        cwd: workingFolder,
        secrets: [
          {
            scope: "fixture-scope",
            reference: makeReleaseSecretReference(adapter, {
              vaultChar: "a",
              itemChar: "b",
              field: "credential",
              service: keychainService,
              keychainAccount,
            }),
          },
        ],
      },
    ],
  });

  const fakePolicy = {
    scopes: { "fixture-scope": scopeSettings },
    rules: [],
  };
  const fakeHomePolicyPath = writePolicyFile(
    join(fakeHome, ".config", "agent-credentials"),
    "policy.json",
    fakePolicy,
  );
  const fakeXdgPolicyPath = writePolicyFile(
    join(fakeXdg, "agent-credentials"),
    "policy.json",
    fakePolicy,
  );

  const plantedEnv: Record<string, string> = {
    SHELLOPTS: "xtrace",
    PS4: `$(${touchPath} '${markers.ps4}')`,
    ZDOTDIR: zdotdir,
    BUN_OPTIONS: `--preload ${bunOptionsPreload}`,
    PATH: [fakeBin, join("/", "usr", "bin"), join("/", "bin")].join(":"),
    DOTFILES_DIR: fakeDotfiles,
    HOME: fakeHome,
    XDG_CONFIG_HOME: fakeXdg,
  };

  return {
    root,
    callerFolder,
    workingFolder,
    stateRoot,
    policyPath,
    childPath,
    opPath: opDouble.path,
    opSha256: opDouble.sha256,
    securityPath: securityDouble.path,
    keychainService,
    keychainAccount,
    keychainRecordFile,
    recordFile,
    tokenValue,
    account,
    secretValue,
    fakeOpPath,
    fakeDotfilesBinOpPath,
    fakeDotfilesOpPath,
    fakeHomePolicyPath,
    fakeXdgPolicyPath,
    markers,
    plantedEnv,
  };
}

export function compileTestBinary(options: {
  readonly cwd: string;
  readonly entryFile?: string;
  readonly outfile: string;
  readonly policyPath: string;
  readonly stateRoot: string;
  readonly opPath: string;
  readonly opSha256: string;
  readonly securityPath?: string;
  readonly chainTop?: string;
  readonly keychainSecretValue?: string;
  readonly keychainRecordFile?: string;
  readonly allowAutoloadBunfig?: boolean;
  readonly allowAutoloadDotenv?: boolean;
  readonly extraDefines?: Readonly<Record<string, string>>;
}): { readonly exitCode: number; readonly stderr: string } {
  const args: string[] = [process.execPath, "build", "--compile"];
  if (options.allowAutoloadBunfig !== true) {
    args.push("--no-compile-autoload-bunfig");
  }
  if (options.allowAutoloadDotenv !== true) {
    args.push("--no-compile-autoload-dotenv");
  }
  args.push(
    "--define",
    `BUILD_POLICY_PATH=${JSON.stringify(options.policyPath)}`,
    "--define",
    `BUILD_STATE_ROOT=${JSON.stringify(options.stateRoot)}`,
    "--define",
    `BUILD_OP_PATH=${JSON.stringify(options.opPath)}`,
    "--define",
    `BUILD_OP_SHA256=${JSON.stringify(options.opSha256)}`,
    "--define",
    `BUILD_CHAIN_TOP=${JSON.stringify(options.chainTop ?? dirname(options.policyPath))}`,
  );
  if (options.securityPath !== undefined) {
    args.push(
      "--define",
      `BUILD_SECURITY_PATH=${JSON.stringify(options.securityPath)}`,
    );
  }
  if (options.keychainSecretValue !== undefined) {
    args.push(
      "--define",
      `BUILD_KEYCHAIN_SECRET_VALUE=${JSON.stringify(options.keychainSecretValue)}`,
    );
  }
  if (options.keychainRecordFile !== undefined) {
    args.push(
      "--define",
      `BUILD_KEYCHAIN_RECORD_FILE=${JSON.stringify(options.keychainRecordFile)}`,
    );
  }
  for (const [name, value] of Object.entries(options.extraDefines ?? {})) {
    args.push("--define", `${name}=${JSON.stringify(value)}`);
  }
  args.push(
    options.entryFile ?? join(repoRoot, "src/builds/test.ts"),
    "--outfile",
    options.outfile,
  );
  const compiled = Bun.spawnSync(args, {
    cwd: options.cwd,
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
    killSignal: "SIGKILL",
  });
  return {
    exitCode: compiled.exitCode,
    stderr: compiled.stderr.toString(),
  };
}
