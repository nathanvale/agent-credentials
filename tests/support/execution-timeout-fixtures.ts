import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  watch,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { testBuild } from "../../src/builds/test.ts";
import {
  makeFixtureId,
  makeReleaseScopeSettings,
  makeReleaseSecretReference,
  type ReleaseAdapterName,
  rootChainHostForPolicy,
  writeExecutableWithSha256,
  writePolicyFile,
} from "./credentials-fixtures.ts";

export function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    const code: unknown =
      typeof error === "object" && error !== null
        ? Reflect.get(error, "code")
        : undefined;
    return code !== "ESRCH";
  }
}

export function killPidBestEffort(pid: number): void {
  try {
    process.kill(pid, "SIGKILL");
  } catch {
    return;
  }
}

export function killGroupBestEffort(pid: number): void {
  try {
    process.kill(-pid, "SIGKILL");
  } catch {
    return;
  }
}

export function assertNoSurvivors(pids: readonly number[]): {
  readonly allDead: boolean;
  readonly survivors: readonly number[];
} {
  const survivors = pids.filter((pid) => isProcessAlive(pid));
  return { allDead: survivors.length === 0, survivors };
}

export function waitForFileContent(
  filePath: string,
  timeoutMs: number,
): Promise<string> {
  if (existsSync(filePath)) {
    const text = readFileSync(filePath, "utf8").trim();
    if (text.length > 0) return Promise.resolve(text);
  }
  const folder = dirname(filePath);
  const targetName = basename(filePath);
  return new Promise((resolve, reject) => {
    let settled = false;
    const watcher = watch(folder, (_event, fileName) => {
      if (fileName !== null && fileName !== targetName) return;
      if (!existsSync(filePath)) return;
      const text = readFileSync(filePath, "utf8").trim();
      if (text.length === 0) return;
      settled = true;
      clearTimeout(timer);
      watcher.close();
      resolve(text);
    });
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      watcher.close();
      reject(new Error(`Timed out waiting for ${filePath}`));
    }, timeoutMs);
    if (existsSync(filePath)) {
      const text = readFileSync(filePath, "utf8").trim();
      if (text.length > 0 && !settled) {
        settled = true;
        clearTimeout(timer);
        watcher.close();
        resolve(text);
      }
    }
  });
}

export function writeSigtermIgnoringGroupProgram(
  root: string,
  options: {
    readonly fileName: string;
    readonly pidsFile: string;
    readonly termMarkerFile: string;
    readonly grandchildDetached: boolean;
  },
): string {
  const grandchildPath = join(root, `grandchild-${options.fileName}`);
  const grandchildCode = `#!${process.execPath}
process.on("SIGTERM", () => {});
setInterval(() => {}, 60_000);
`;
  writeFileSync(grandchildPath, grandchildCode, { mode: 0o700 });
  chmodSync(grandchildPath, 0o700);

  const scriptPath = join(root, options.fileName);
  const code = `#!${process.execPath}
import { writeFileSync } from "node:fs";

process.on("SIGTERM", () => {
  writeFileSync(${JSON.stringify(options.termMarkerFile)}, "SIGTERM");
});

const grandchild = Bun.spawn([${JSON.stringify(grandchildPath)}], {
  detached: ${JSON.stringify(options.grandchildDetached)},
  stdin: "ignore",
  stdout: "ignore",
  stderr: "ignore",
});

writeFileSync(
  ${JSON.stringify(options.pidsFile)},
  JSON.stringify({ childPid: process.pid, grandchildPid: grandchild.pid }),
);

setInterval(() => {}, 60_000);
`;
  writeFileSync(scriptPath, code, { mode: 0o700 });
  chmodSync(scriptPath, 0o700);
  return scriptPath;
}

export function writeStallingOpDouble(
  root: string,
  options: {
    readonly fileName: string;
    readonly pidFile: string;
  },
): { readonly path: string; readonly sha256: string } {
  const opPath = join(root, options.fileName);
  const code = `#!${process.execPath}
import { writeFileSync } from "node:fs";

process.on("SIGTERM", () => {});
writeFileSync(${JSON.stringify(options.pidFile)}, String(process.pid));
setInterval(() => {}, 60_000);
`;
  return writeExecutableWithSha256(opPath, code);
}

export function waitForSettlementOrDeadline<T>(
  work: Promise<T>,
  deadlineMs: number,
): Promise<
  | { readonly kind: "settled"; readonly value: T }
  | { readonly kind: "deadline-exceeded" }
> {
  return new Promise((resolve, reject) => {
    const controller = new AbortController();
    let done = false;
    const onAbort = (): void => {
      if (done) return;
      done = true;
      resolve({ kind: "deadline-exceeded" });
    };
    controller.signal.addEventListener("abort", onAbort, { once: true });
    const timer = setTimeout(() => {
      controller.abort();
    }, deadlineMs);
    void work.then(
      (value) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        controller.signal.removeEventListener("abort", onAbort);
        resolve({ kind: "settled", value });
      },
      (error: unknown) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        controller.signal.removeEventListener("abort", onAbort);
        reject(error instanceof Error ? error : new Error(String(error)));
      },
    );
  });
}

export function createStallOperationBuild(options: {
  readonly root: string;
  readonly name: string;
  readonly tokenPath: string;
  readonly dummyChild: string;
  readonly workingFolder: string;
  readonly userHome: string;
  readonly callerFolder: string;
  readonly adapter?: ReleaseAdapterName;
}): {
  readonly built: ReturnType<typeof testBuild>;
  readonly pidFile: string;
} {
  const subRoot = join(options.root, options.name);
  mkdirSync(subRoot, { recursive: true, mode: 0o700 });
  const pidFile = join(subRoot, "op.pid");
  const opDouble = writeStallingOpDouble(subRoot, {
    fileName: "op-stall.ts",
    pidFile,
  });
  const adapter = options.adapter ?? "service-account";
  const keychainService = `fixture.keychain.stall.${options.name}`;
  const policyPath = writePolicyFile(
    join(subRoot, "policy-dir"),
    "policy.json",
    {
      scopes: {
        "stall-scope": makeReleaseScopeSettings(adapter, {
          vaultId: makeFixtureId("a"),
          tokenPath: options.tokenPath,
          account: `acct-check9-${options.name}`,
          service: keychainService,
        }),
      },
      rules: [
        {
          label: "stall-rule",
          name: "Stall rule",
          program: options.dummyChild,
          args: [],
          cwd: options.workingFolder,
          secrets: [
            {
              scope: "stall-scope",
              reference: makeReleaseSecretReference(adapter, {
                vaultChar: "a",
                itemChar: "b",
                field: "credential",
                service: keychainService,
                keychainAccount: "stall-account",
              }),
            },
          ],
        },
      ],
    },
  );
  const built = testBuild({
    policyPath,
    stateRoot: join(subRoot, "state"),
    opPath: opDouble.path,
    opSha256: opDouble.sha256,
    securityPath: opDouble.path,
    readKeychainSecret: () => new Promise<string | null>(() => {}),
    userHome: options.userHome,
    callerFolder: () => options.callerFolder,
    ...rootChainHostForPolicy(policyPath),
  });
  return { built, pidFile };
}

export function parsePidsRecord(raw: string): {
  readonly childPid: number;
  readonly grandchildPid: number;
} {
  const parsed: unknown = JSON.parse(raw);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Invalid PIDs record.");
  }
  const entries = new Map<string, unknown>(Object.entries(parsed));
  const childPid = entries.get("childPid");
  const grandchildPid = entries.get("grandchildPid");
  if (typeof childPid !== "number" || typeof grandchildPid !== "number") {
    throw new Error("Malformed PIDs record fields.");
  }
  return { childPid, grandchildPid };
}
