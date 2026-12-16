import {
  chmodSync,
  chownSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { runBuildRelease } from "../../scripts/build-release.ts";
import { serviceTrustAnchorPath } from "../../src/policy/trust-anchor.ts";
import { readServiceFolders } from "../../src/service/service-state.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  writePolicyFile,
} from "./credentials-fixtures.ts";
import {
  findCCompiler,
  type FrontRun,
  frontDeliveryVariable,
  frontServerArguments,
  generateCanary,
  mustRun,
  stopServiceFront,
  waitForPath,
  wrapFrontChild,
} from "./service-front-fixtures.ts";
import { serverProbeSource } from "./service-front-sources.ts";

export const linuxRootLabel = {
  starts: "actest-linux",
  noUser: "actest-linux-no-user",
  crashLoop: "actest-linux-crash",
  missingKey: "actest-linux-missing",
} as const;

const base = join("/", "var", "lib", "agent-credentials-test");
const serviceFolders = readServiceFolders("linux");
const extraGroupName = "_actest-linux-extra";
const managedUsers = [
  `_ac-${linuxRootLabel.starts}`,
  `_ac-${linuxRootLabel.crashLoop}`,
  `_ac-${linuxRootLabel.missingKey}`,
] as const;
const stateOwnedMark = ".actest-linux-created";

export type LinuxRootWorkspace = {
  readonly secretPrimary: string;
  readonly secretSecondary: string;
  readonly secretTertiary: string;
  readonly serviceState: string;
  readonly logFolder: string;
  readonly runFolder: string;
  readonly workingFolder: string;
  readonly serverBin: string;
  readonly frontBin: string;
  readonly releaseBin: string;
  readonly serviceUid: number;
  readonly serviceGid: number;
  readonly extraGid: number;
  readonly opReadLog: string;
  readonly reportPath: (label: string) => string;
};

function runBestEffort(command: readonly string[]): string {
  const ran = Bun.spawnSync([...command], {
    stdout: "pipe",
    stderr: "ignore",
    timeout: 15_000,
  });
  return ran.stdout.toString();
}

function makeFolder(
  path: string,
  mode: number,
  owner = 0,
  group = owner,
): void {
  mkdirSync(path, { recursive: true });
  chownSync(path, owner, group);
  chmodSync(path, mode);
}

function removeTestServiceAnchor(): void {
  const anchorPath = serviceTrustAnchorPath().value;
  if (!existsSync(anchorPath)) return;
  try {
    const raw = readFileSync(anchorPath, "utf8");
    if (raw.includes(`"policyPath":"${base}/`)) {
      rmSync(anchorPath, { force: true });
    }
  } catch {
    return;
  }
}

export function resetLinuxLabelArtifacts(): void {
  for (const label of Object.values(linuxRootLabel)) {
    rmSync(join(serviceFolders.log.value, `${label}.log`), { force: true });
    rmSync(join(serviceFolders.run.value, `${label}.pid`), { force: true });
    rmSync(join(base, "reports", `${label}.json`), { force: true });
    rmSync(join(serviceFolders.state.value, "ledger", label), { force: true });
    rmSync(join(serviceFolders.state.value, "refused", label), { force: true });
  }
  rmSync(join(base, "op-reads.log"), { force: true });
}

export function sweepLinuxRootWorkspace(): void {
  resetLinuxLabelArtifacts();
  removeTestServiceAnchor();
  for (const userName of managedUsers) {
    runBestEffort([join("/", "usr", "sbin", "userdel"), userName]);
    runBestEffort([join("/", "usr", "sbin", "groupdel"), userName]);
  }
  runBestEffort([join("/", "usr", "sbin", "groupdel"), extraGroupName]);
  const ownedPaths = existsSync(
    join(serviceFolders.state.value, stateOwnedMark),
  )
    ? [serviceFolders.state.value, base]
    : [base];
  for (const target of ownedPaths) {
    rmSync(target, { recursive: true, force: true });
  }
}

function readNumericId(command: readonly string[]): number {
  const ran = Bun.spawnSync([...command], {
    stdout: "pipe",
    stderr: "pipe",
    timeout: 15_000,
  });
  if (ran.exitCode !== 0) {
    throw new Error(
      `${command.join(" ")} failed (exit ${String(ran.exitCode)}): ${ran.stderr.toString()}`,
    );
  }
  const value = Number(ran.stdout.toString().trim());
  if (!Number.isSafeInteger(value)) {
    throw new Error(`Invalid numeric id from ${command.join(" ")}`);
  }
  return value;
}

function createLinuxAccount(
  userName: string,
  extraGroup?: string,
): {
  readonly uid: number;
  readonly gid: number;
} {
  mustRun([join("/", "usr", "sbin", "groupadd"), "--system", userName], base);
  mustRun(
    [
      join("/", "usr", "sbin", "useradd"),
      "--system",
      "--no-create-home",
      "--home-dir",
      join("/", "nonexistent"),
      "--shell",
      join("/", "usr", "sbin", "nologin"),
      "--gid",
      userName,
      userName,
    ],
    base,
  );
  if (extraGroup !== undefined) {
    mustRun(
      [join("/", "usr", "sbin", "usermod"), "-aG", extraGroup, userName],
      base,
    );
  }
  const uid = readNumericId([join("/", "usr", "bin", "id"), "-u", userName]);
  const gid = readNumericId([join("/", "usr", "bin", "id"), "-g", userName]);
  return { uid, gid };
}

function writeLinuxFakeOp(options: {
  readonly opPath: string;
  readonly readLogPath: string;
  readonly secrets: Readonly<Record<string, string>>;
}): string {
  const refA = makeFixtureOpReference("a", "b", "primary");
  const refB = makeFixtureOpReference("a", "c", "secondary");
  const refC = makeFixtureOpReference("a", "d", "tertiary");
  const script = [
    `#!${join("/", "bin", "sh")}`,
    `printf '%s\\n' "$*" >> ${JSON.stringify(options.readLogPath)}`,
    'for arg in "$@"; do ref="$arg"; done',
    'case "$ref" in',
    `  ${JSON.stringify(refA)}) printf '%s\\n' ${JSON.stringify(options.secrets.primary ?? "")} ;;`,
    `  ${JSON.stringify(refB)}) printf '%s\\n' ${JSON.stringify(options.secrets.secondary ?? "")} ;;`,
    `  ${JSON.stringify(refC)}) printf '%s\\n' ${JSON.stringify(options.secrets.tertiary ?? "")} ;;`,
    `  *) printf 'item not found\\n' >&2; exit 1 ;;`,
    "esac",
    "",
  ].join("\n");
  writeFileSync(options.opPath, script, { mode: 0o755 });
  chownSync(options.opPath, 0, 0);
  chmodSync(options.opPath, 0o755);
  return createHash("sha256")
    .update(readFileSync(options.opPath))
    .digest("hex");
}

async function buildLinuxReleasePair(
  repoRoot: string,
  binFolder: string,
): Promise<{ readonly releaseBin: string; readonly frontBin: string }> {
  const releaseBin = join(binFolder, "credentials-bin");
  const frontBin = join(binFolder, "credentials");
  const built = await runBuildRelease(
    [
      "--out-dir",
      binFolder,
      "--credentials-bin-path",
      releaseBin,
      "--expect-uid",
      "0",
    ],
    repoRoot,
  );
  if (!built.ok) {
    throw new Error(
      `Linux build:release failed [${built.code}]: ${built.message}`,
    );
  }
  chownSync(releaseBin, 0, 0);
  chmodSync(releaseBin, 0o755);
  chownSync(frontBin, 0, 0);
  chmodSync(frontBin, 0o755);
  return { releaseBin, frontBin };
}

export async function setupLinuxRootWorkspace(
  repoRoot: string,
): Promise<LinuxRootWorkspace> {
  sweepLinuxRootWorkspace();
  makeFolder(base, 0o755);

  mustRun(
    [join("/", "usr", "sbin", "groupadd"), "--system", extraGroupName],
    base,
  );
  const extraGidRaw = runBestEffort([
    join("/", "usr", "bin", "getent"),
    "group",
    extraGroupName,
  ])
    .trim()
    .split(":")[2];
  const extraGid = Number(extraGidRaw);
  const serviceAccount = createLinuxAccount(
    `_ac-${linuxRootLabel.starts}`,
    extraGroupName,
  );
  const crashAccount = createLinuxAccount(`_ac-${linuxRootLabel.crashLoop}`);
  const missingAccount = createLinuxAccount(`_ac-${linuxRootLabel.missingKey}`);

  const workingFolder = join(base, "work");
  const crashWorkingFolder = join(base, "work-crash");
  const missingWorkingFolder = join(base, "work-missing");
  const binFolder = join(base, "bin");
  const tokenFolder = join(base, "tokens");
  for (const [folder, mode, owner, group] of [
    [binFolder, 0o755, 0, 0],
    [join(base, "server"), 0o755, 0, 0],
    [tokenFolder, 0o700, 0, 0],
    [serviceFolders.log.value, 0o755, 0, 0],
    [serviceFolders.run.value, 0o700, 0, 0],
    [dirname(serviceFolders.state.value), 0o755, 0, 0],
    [workingFolder, 0o750, serviceAccount.uid, serviceAccount.gid],
    [crashWorkingFolder, 0o750, crashAccount.uid, crashAccount.gid],
    [missingWorkingFolder, 0o750, missingAccount.uid, missingAccount.gid],
    [join(base, "reports"), 0o755, serviceAccount.uid, serviceAccount.gid],
  ] as const) {
    makeFolder(folder, mode, owner, group);
  }
  if (!existsSync(serviceFolders.state.value)) {
    makeFolder(serviceFolders.state.value, 0o700);
    writeFileSync(join(serviceFolders.state.value, stateOwnedMark), "", {
      mode: 0o600,
    });
  }
  makeFolder(join(serviceFolders.state.value, "ledger"), 0o700);
  makeFolder(join(serviceFolders.state.value, "refused"), 0o700);

  const compiler = findCCompiler();
  if (compiler === null) {
    throw new Error("Linux root test requires a C compiler (gcc/cc/clang).");
  }
  const serverSource = join(base, "server-probe.c");
  const serverBin = join(base, "server", "server");
  writeFileSync(serverSource, serverProbeSource);
  mustRun([compiler, "-O2", serverSource, "-o", serverBin], base);
  chownSync(serverBin, 0, 0);
  chmodSync(serverBin, 0o755);

  const tokenPath = join(tokenFolder, "service-token");
  writeFileSync(tokenPath, "ops_linux_root_fixture_token\n", { mode: 0o400 });
  chownSync(tokenPath, 0, 0);
  chmodSync(tokenPath, 0o400);

  const secretPrimary = generateCanary();
  const secretSecondary = generateCanary();
  const secretTertiary = generateCanary();
  const opReadLog = join(base, "op-reads.log");
  const opPath = join(base, "server", "fake-op");
  const opSha256 = writeLinuxFakeOp({
    opPath,
    readLogPath: opReadLog,
    secrets: {
      primary: secretPrimary,
      secondary: secretSecondary,
      tertiary: secretTertiary,
    },
  });

  const reportPath = (label: string): string =>
    join(base, "reports", `${label}.json`);
  const policyFolder = join(base, "policy");
  const policyPath = writePolicyFile(
    policyFolder,
    "policy.json",
    {
      scopes: {
        "linux-svc-scope": {
          adapter: "service-account",
          vaultId: makeFixtureId("a"),
          tokenSource: { kind: "host-secret-file", path: tokenPath },
        },
      },
      rules: [],
      serviceRules: [
        {
          label: linuxRootLabel.starts,
          name: "Linux root multi-secret server",
          executable: serverBin,
          args: [
            reportPath(linuxRootLabel.starts),
            frontDeliveryVariable,
            ...frontServerArguments,
          ],
          cwd: workingFolder,
          secrets: [
            {
              scope: "linux-svc-scope",
              reference: makeFixtureOpReference("a", "b", "primary"),
              delivery: { kind: "env", variable: frontDeliveryVariable },
            },
            {
              scope: "linux-svc-scope",
              reference: makeFixtureOpReference("a", "c", "secondary"),
              delivery: { kind: "env", variable: "ACTEST_SECOND_KEY" },
            },
            {
              scope: "linux-svc-scope",
              reference: makeFixtureOpReference("a", "d", "tertiary"),
              delivery: { kind: "env", variable: "ACTEST_THIRD_KEY" },
            },
          ],
        },
        {
          label: linuxRootLabel.noUser,
          name: "Linux root absent user",
          executable: serverBin,
          args: [reportPath(linuxRootLabel.noUser), frontDeliveryVariable],
          cwd: workingFolder,
          secrets: [
            {
              scope: "linux-svc-scope",
              reference: makeFixtureOpReference("a", "b", "primary"),
              delivery: { kind: "env", variable: frontDeliveryVariable },
            },
          ],
        },
        {
          label: linuxRootLabel.crashLoop,
          name: "Linux root crash loop",
          executable: join("/", "usr", "bin", "false"),
          args: [],
          cwd: crashWorkingFolder,
          secrets: Array.from({ length: 8 }, (_unused, index) => {
            const [itemChar, field] = (
              [
                ["b", "primary"],
                ["c", "secondary"],
                ["d", "tertiary"],
              ] as const
            )[index % 3] ?? ["b", "primary"];
            return {
              scope: "linux-svc-scope",
              reference: makeFixtureOpReference("a", itemChar, field),
              delivery: {
                kind: "env",
                variable: `ACTEST_CRASH_${String(index + 1)}`,
              },
            };
          }),
        },
        {
          label: linuxRootLabel.missingKey,
          name: "Linux root missing key",
          executable: serverBin,
          args: [reportPath(linuxRootLabel.missingKey), frontDeliveryVariable],
          cwd: missingWorkingFolder,
          secrets: [
            {
              scope: "linux-svc-scope",
              reference: makeFixtureOpReference("a", "z", "absent"),
              delivery: { kind: "env", variable: frontDeliveryVariable },
            },
          ],
        },
      ],
    },
    { folderMode: 0o755, fileMode: 0o640 },
  );
  chownSync(policyFolder, 0, 0);
  chownSync(policyPath, 0, 0);
  const anchorPath = serviceTrustAnchorPath().value;
  if (existsSync(anchorPath)) {
    throw new Error(
      `Refusing to overwrite existing Linux service trust anchor at ${anchorPath}.`,
    );
  }
  makeFolder(dirname(anchorPath), 0o755, 0);
  writeFileSync(
    anchorPath,
    JSON.stringify({
      kind: "local-linux-service",
      policyPath,
      opPath,
      opSha256,
    }),
    { mode: 0o644 },
  );
  chownSync(anchorPath, 0, 0);
  chmodSync(anchorPath, 0o644);

  const { releaseBin, frontBin } = await buildLinuxReleasePair(
    repoRoot,
    binFolder,
  );

  return {
    secretPrimary,
    secretSecondary,
    secretTertiary,
    serviceState: serviceFolders.state.value,
    logFolder: serviceFolders.log.value,
    runFolder: serviceFolders.run.value,
    workingFolder,
    serverBin,
    frontBin,
    releaseBin,
    serviceUid: serviceAccount.uid,
    serviceGid: serviceAccount.gid,
    extraGid,
    opReadLog,
    reportPath,
  };
}

export function startLinuxServiceFront(
  workspace: LinuxRootWorkspace,
  label: string,
  options?: { readonly asUid?: number; readonly asGid?: number },
): FrontRun {
  const command =
    options?.asUid !== undefined && options.asGid !== undefined
      ? [
          join("/", "usr", "bin", "setpriv"),
          `--reuid=${String(options.asUid)}`,
          `--regid=${String(options.asGid)}`,
          "--clear-groups",
          workspace.frontBin,
          "service",
          "launch",
          "--label",
          label,
          "--json",
        ]
      : [workspace.frontBin, "service", "launch", "--label", label, "--json"];
  const child = Bun.spawn(command, {
    cwd: base,
    env: {},
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  return wrapFrontChild(child);
}

export { stopServiceFront, waitForPath };
