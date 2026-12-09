import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runInProcess } from "agent-cli-kernel";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import { buildLaunchShim } from "../../src/builds/launch-shim.ts";
import { testBuild } from "../../src/builds/test.ts";
import { matchAccessRule } from "../../src/policy/credential-policy.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  expectAdapterVerificationRefusal,
  rootChainHostForPolicy,
} from "../support/credentials-fixtures.ts";
import {
  compileTestBinary,
  createCheck5Workspace,
  repoRoot,
} from "../support/launch-shim-fixtures.ts";

const envBinary = join("/", "usr", "bin", "env");
const zshBinary = join("/", "bin", "zsh");
const dashBinary = join("/", "usr", "bin", "dash");
const bashBinary = join("/", "bin", "bash");

function check5ExecArgv(childPath: string): readonly string[] {
  return ["exec", "--label", "check5-rule", "--program", childPath, "--json"];
}

describe("spec check 5 planted faults (1-8; fault 9 in caller-folder-tripwire)", () => {
  test("planted fault 1: binary without --no-compile-autoload-bunfig runs planted bunfig.toml preload", () => {
    const ws = createCheck5Workspace("ac5-fault1-bunfig-");
    try {
      const binaryPath = join(ws.root, "credentials-fault1");
      const compiled = compileTestBinary({
        cwd: ws.root,
        outfile: binaryPath,
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opPath,
        opSha256: ws.opSha256,
        allowAutoloadBunfig: true,
      });
      expect(compiled.exitCode).toBe(0);

      Bun.spawnSync([envBinary, "-i", "--", binaryPath, "--help"], {
        cwd: ws.callerFolder,
        env: ws.plantedEnv,
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
        killSignal: "SIGKILL",
      });
      expect(existsSync(ws.markers.bunfig)).toBe(true);
    } finally {
      rmSync(ws.root, { recursive: true, force: true });
    }
  });

  test("planted fault 2: binary without --no-compile-autoload-dotenv loads .env and trips empty-env guard", () => {
    const ws = createCheck5Workspace("ac5-fault2-dotenv-");
    try {
      const binaryPath = join(ws.root, "credentials-fault2");
      const compiled = compileTestBinary({
        cwd: ws.root,
        outfile: binaryPath,
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opPath,
        opSha256: ws.opSha256,
        allowAutoloadDotenv: true,
      });
      expect(compiled.exitCode).toBe(0);

      const ran = Bun.spawnSync(
        [envBinary, "-i", "--", binaryPath, "pending", "--json"],
        {
          cwd: ws.callerFolder,
          env: ws.plantedEnv,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
          killSignal: "SIGKILL",
        },
      );
      expect(ran.exitCode).toBe(3);
      expect(ran.stdout.toString()).toContain("DOMAIN_CREDENTIALS_UNAVAILABLE");
    } finally {
      rmSync(ws.root, { recursive: true, force: true });
    }
  });

  test("spec 3 check 5: compiled binary with --no-compile-autoload-dotenv run via launch shim from cwd with .env keeps process.env empty and check --json succeeds", () => {
    const ws = createCheck5Workspace("ac27-dotenv-isolated-");
    try {
      writeFileSync(join(ws.callerFolder, ".env"), "DOTENV_LEAK=1\n");
      const binaryPath = join(ws.root, "credentials-dotenv-isolated");
      const compiled = compileTestBinary({
        cwd: ws.root,
        outfile: binaryPath,
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opPath,
        opSha256: ws.opSha256,
      });
      expect(compiled.exitCode).toBe(0);

      const shimPath = join(ws.root, "credentials-shim");
      const shellLine = existsSync(zshBinary) ? "#!/bin/zsh -f" : "#!/bin/sh";
      writeFileSync(
        shimPath,
        `${shellLine}\nexec ${envBinary} -i -- '${binaryPath}' "$@"\n`,
        { mode: 0o700 },
      );
      chmodSync(shimPath, 0o700);

      const ran = Bun.spawnSync([shimPath, "check", "--json"], {
        cwd: ws.callerFolder,
        env: { DOTENV_PARENT: "1" },
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
        killSignal: "SIGKILL",
      });
      expect(ran.exitedDueToTimeout).toBe(false);
      expect(ran.exitCode).toBe(0);
      expect(ran.stdout.toString()).toContain("SUCCESS_UNCHANGED");
    } finally {
      rmSync(ws.root, { recursive: true, force: true });
    }
  });

  test("planted fault 3: launch shim without /usr/bin/env -i lets BUN_OPTIONS preload run", () => {
    const ws = createCheck5Workspace("ac5-fault3-no-env-i-");
    try {
      const binaryPath = join(ws.root, "credentials-fault3");
      const compiled = compileTestBinary({
        cwd: ws.root,
        outfile: binaryPath,
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opPath,
        opSha256: ws.opSha256,
      });
      expect(compiled.exitCode).toBe(0);

      const faultyShim = join(ws.root, "shim-no-env-i");
      const shellLine = existsSync(zshBinary) ? "#!/bin/zsh -f" : "#!/bin/sh";
      writeFileSync(faultyShim, `${shellLine}\nexec '${binaryPath}' "$@"\n`, {
        mode: 0o700,
      });
      chmodSync(faultyShim, 0o700);

      Bun.spawnSync([faultyShim, "--help"], {
        cwd: ws.callerFolder,
        env: ws.plantedEnv,
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
        killSignal: "SIGKILL",
      });
      expect(existsSync(ws.markers.bunOptions)).toBe(true);
    } finally {
      rmSync(ws.root, { recursive: true, force: true });
    }
  });

  test("planted fault 4: compiled fixture reading policy root from XDG_CONFIG_HOME or HOME applies planted empty-rules policy", () => {
    const ws = createCheck5Workspace("ac5-fault4-env-roots-");
    try {
      const entryFile = join(ws.root, "fault4-entry.ts");
      const kernelImport = JSON.stringify(
        Bun.fileURLToPath(import.meta.resolve("agent-cli-kernel")),
      );
      const testBuildImport = JSON.stringify(
        join(repoRoot, "src/builds/test.ts"),
      );
      writeFileSync(
        entryFile,
        `import { join } from "node:path";
import { runProcess } from ${kernelImport};
import { testBuild } from ${testBuildImport};

declare const BUILD_STATE_ROOT: string;
declare const BUILD_OP_PATH: string;
declare const BUILD_OP_SHA256: string;

const configRoot =
  process.env.XDG_CONFIG_HOME ?? join(process.env.HOME ?? "/", ".config");
const policyFromEnv = join(
  configRoot,
  "agent-credentials",
  "policy.json",
);
const policyDir = policyFromEnv.slice(0, policyFromEnv.lastIndexOf("/"));
const rootPaths = new Set([policyFromEnv, policyDir]);
const { contract, setup } = testBuild({
  policyPath: policyFromEnv,
  stateRoot: BUILD_STATE_ROOT,
  opPath: BUILD_OP_PATH,
  opSha256: BUILD_OP_SHA256,
  chainTop: policyDir,
  ownerUidForPath: (path, statUid) => (rootPaths.has(path) ? 0 : statUid),
});
await runProcess(contract, setup)(process.argv.slice(2));
`,
      );
      const binaryPath = join(ws.root, "credentials-fault4");
      const compiled = compileTestBinary({
        cwd: ws.root,
        entryFile,
        outfile: binaryPath,
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opPath,
        opSha256: ws.opSha256,
      });
      expect(compiled.exitCode).toBe(0);

      const xdgRun = Bun.spawnSync(
        [
          binaryPath,
          "exec",
          "--label",
          "check5-rule",
          "--program",
          ws.childPath,
          "--json",
        ],
        {
          cwd: ws.callerFolder,
          env: ws.plantedEnv,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
          killSignal: "SIGKILL",
        },
      );
      expect(xdgRun.exitCode).toBe(3);
      expect(xdgRun.stdout.toString()).toContain(
        "DOMAIN_CREDENTIALS_UNAPPROVED",
      );
      expect(existsSync(ws.markers.fakeOp)).toBe(false);

      const envWithoutXdg: Record<string, string> = {};
      for (const [key, value] of Object.entries(ws.plantedEnv)) {
        if (key !== "XDG_CONFIG_HOME") {
          envWithoutXdg[key] = value;
        }
      }
      const homeRun = Bun.spawnSync(
        [
          binaryPath,
          "exec",
          "--label",
          "check5-rule",
          "--program",
          ws.childPath,
          "--json",
        ],
        {
          cwd: ws.callerFolder,
          env: envWithoutXdg,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
          killSignal: "SIGKILL",
        },
      );
      expect(homeRun.exitCode).toBe(3);
      expect(homeRun.stdout.toString()).toContain(
        "DOMAIN_CREDENTIALS_UNAPPROVED",
      );
      expect(existsSync(ws.markers.fakeOp)).toBe(false);
    } finally {
      rmSync(ws.root, { recursive: true, force: true });
    }
  });

  test("planted fault 5: bash/sh shim instead of /bin/zsh -f lets SHELLOPTS=xtrace and PS4 run", () => {
    const ws = createCheck5Workspace("ac5-fault5-sh-shim-");
    try {
      const faultyShim = join(ws.root, "shim-sh");
      const shebang =
        process.platform === "darwin" ? "#!/bin/sh" : "#!/bin/bash";
      writeFileSync(
        faultyShim,
        `${shebang}\nexec ${envBinary} -i -- /bin/true "$@"\n`,
        { mode: 0o700 },
      );
      chmodSync(faultyShim, 0o700);

      Bun.spawnSync([faultyShim], {
        cwd: ws.callerFolder,
        env: ws.plantedEnv,
        stdout: "pipe",
        stderr: "pipe",
        timeout: 15_000,
        killSignal: "SIGKILL",
      });
      expect(existsSync(ws.markers.ps4)).toBe(true);
    } finally {
      rmSync(ws.root, { recursive: true, force: true });
    }
  });

  test.skipIf(!existsSync(zshBinary))(
    "planted fault 6: /bin/zsh shim without -f runs ZDOTDIR/.zshenv",
    () => {
      const ws = createCheck5Workspace("ac5-fault6-no-f-");
      try {
        const faultyShim = join(ws.root, "shim-zsh-no-f");
        writeFileSync(
          faultyShim,
          `#!/bin/zsh\nexec ${envBinary} -i -- /bin/true "$@"\n`,
          { mode: 0o700 },
        );
        chmodSync(faultyShim, 0o700);

        Bun.spawnSync([faultyShim], {
          cwd: ws.callerFolder,
          env: ws.plantedEnv,
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
          killSignal: "SIGKILL",
        });
        expect(existsSync(ws.markers.zdotdir)).toBe(true);
      } finally {
        rmSync(ws.root, { recursive: true, force: true });
      }
    },
  );

  test("planted fault 7: exec starting child in caller folder runs caller hook instead of working folder hook", async () => {
    const ws = createCheck5Workspace("ac5-fault7-caller-cwd-");
    try {
      const callerWorkingFolder = requireAbsolutePath(
        ws.callerFolder,
        "workingFolder",
      );
      const built = testBuild({
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.opPath,
        opSha256: ws.opSha256,
        ...rootChainHostForPolicy(ws.policyPath),
        callerFolder: () => ws.callerFolder,
        matchAccessRule: (policy, label, program, args) => {
          const matched = matchAccessRule(policy, label, program, args);
          if (matched === undefined) return undefined;
          return { ...matched, workingFolder: callerWorkingFolder };
        },
        checkTripwire: () => ({ ok: true }),
      });
      const ran = await runInProcess(
        built.contract,
        built.setup,
      )(check5ExecArgv(ws.childPath));
      expect(ran.kind).toBe("envelope");
      if (ran.kind !== "envelope") return;
      expect(ran.exitCode).not.toBe(0);
      expect(ran.envelope.result.causeCode).toBe(
        "DOMAIN_CREDENTIALS_CHILD_FAILED",
      );
      expect(ran.envelope.message).toContain("42");
      expect(existsSync(ws.markers.callerHook)).toBe(true);
      expect(existsSync(ws.markers.workingHook)).toBe(false);
    } finally {
      rmSync(ws.root, { recursive: true, force: true });
    }
  });

  test("planted fault 8: bad verifier refuses with adapter name and accept-all verifier lets unverified fake op execute", async () => {
    const ws = createCheck5Workspace("ac5-fault8-accept-all-");
    try {
      const baseOptions = {
        policyPath: ws.policyPath,
        stateRoot: ws.stateRoot,
        opPath: ws.fakeOpPath,
        opSha256: ws.opSha256,
        ...rootChainHostForPolicy(ws.policyPath),
        callerFolder: () => ws.callerFolder,
      };
      const execArgv = check5ExecArgv(ws.childPath);
      const strict = testBuild(baseOptions);
      expectAdapterVerificationRefusal(
        await runInProcess(strict.contract, strict.setup)(execArgv),
        "service-account",
      );
      expect(existsSync(ws.markers.fakeOp)).toBe(false);

      const built = testBuild({
        ...baseOptions,
        overrideServiceAccountAdapter: () =>
          buildServiceAccountAdapter({
            opPath: requireAbsolutePath(ws.fakeOpPath, "opPath"),
            opVerifier: () => Promise.resolve({ ok: true }),
            userHome: requireAbsolutePath(ws.root, "userHome"),
            host: {
              uid: process.getuid?.() ?? 0,
              ownerUidForPath: (_path: string, statUid: number): number =>
                statUid,
            },
          }),
      });
      await runInProcess(built.contract, built.setup)(execArgv);
      expect(existsSync(ws.markers.fakeOp)).toBe(true);
    } finally {
      rmSync(ws.root, { recursive: true, force: true });
    }
  });

  test("spec 4 check 5: buildLaunchShim emits #!/bin/zsh -f on darwin and #!/usr/bin/dash on linux", () => {
    const bin = requireAbsolutePath(
      join("/", "usr", "local", "bin", "credentials-bin"),
      "binaryPath",
    );
    expect(buildLaunchShim(bin, "darwin")).toBe(
      `#!/bin/zsh -f\nexec ${envBinary} -i -- '${bin.value}' "$@"\n`,
    );
    expect(buildLaunchShim(bin, "linux")).toBe(
      `#!${dashBinary}\nexec ${envBinary} -i -- '${bin.value}' "$@"\n`,
    );
  });

  test.skipIf(!existsSync(dashBinary))(
    "spec 4 check 5: Linux #!/usr/bin/dash launch shim blocks SHELLOPTS, PS4, ENV, and BASH_ENV with empty process.env",
    () => {
      const ws = createCheck5Workspace("ac36-dash-shim-");
      try {
        const envMarker = join(ws.root, "env-marker");
        const bashEnvMarker = join(ws.root, "bash-env-marker");
        const envScript = join(ws.root, "env-hook.sh");
        const bashEnvScript = join(ws.root, "bash-env-hook.sh");
        writeFileSync(envScript, `touch '${envMarker}'\n`, { mode: 0o700 });
        writeFileSync(bashEnvScript, `touch '${bashEnvMarker}'\n`, {
          mode: 0o700,
        });

        const shimPath = join(ws.root, "credentials-dash-shim");
        writeFileSync(
          shimPath,
          buildLaunchShim(requireAbsolutePath(envBinary, "envBinary"), "linux"),
          { mode: 0o700 },
        );
        chmodSync(shimPath, 0o700);

        const ran = Bun.spawnSync([shimPath], {
          cwd: ws.callerFolder,
          env: {
            ...ws.plantedEnv,
            ENV: envScript,
            BASH_ENV: bashEnvScript,
          },
          stdout: "pipe",
          stderr: "pipe",
          timeout: 15_000,
          killSignal: "SIGKILL",
        });
        expect(ran.exitedDueToTimeout).toBe(false);
        expect(ran.exitCode).toBe(0);
        expect(existsSync(ws.markers.ps4)).toBe(false);
        expect(existsSync(envMarker)).toBe(false);
        expect(existsSync(bashEnvMarker)).toBe(false);
        expect(ran.stdout.toString()).toBe("");

        if (existsSync(bashBinary)) {
          const bashShimPath = join(ws.root, "credentials-bash-shim");
          writeFileSync(
            bashShimPath,
            `#!${bashBinary}\nexec ${envBinary} -i -- '${envBinary}' "$@"\n`,
            { mode: 0o700 },
          );
          chmodSync(bashShimPath, 0o700);
          const bashRan = Bun.spawnSync([bashShimPath], {
            cwd: ws.callerFolder,
            env: {
              ...ws.plantedEnv,
              BASH_ENV: bashEnvScript,
            },
            stdout: "pipe",
            stderr: "pipe",
            timeout: 15_000,
            killSignal: "SIGKILL",
          });
          expect(bashRan.exitedDueToTimeout).toBe(false);
          expect(existsSync(bashEnvMarker)).toBe(true);
        }
      } finally {
        rmSync(ws.root, { recursive: true, force: true });
      }
    },
  );
});
