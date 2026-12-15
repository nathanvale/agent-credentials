import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { chmodSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  compileMacOsLauncher,
  type MacOsNativeWorkspace,
  setupMacOsNativeWorkspace,
  teardownMacOsNativeWorkspace,
} from "../support/native-launcher-fixtures.ts";

const repoRoot = join(import.meta.dir, "../..");
const runsAsRoot = process.getuid?.() === 0;

describe.if(process.platform === "darwin" && !runsAsRoot)(
  "the Keychain pipe's System keychain token operation",
  () => {
    let ws: MacOsNativeWorkspace | undefined;

    function requireWs(): MacOsNativeWorkspace {
      if (ws === undefined) throw new Error("macOS workspace not initialized.");
      return ws;
    }

    beforeAll(async () => {
      ws = await setupMacOsNativeWorkspace(repoRoot);
    });

    afterAll(() => {
      teardownMacOsNativeWorkspace(ws);
    });

    type SystemTokenRead = (
      launcher: "stand-in" | "plain",
      keychain: "system" | "login",
    ) => unknown;
    let systemTokenRead: Promise<SystemTokenRead> | undefined;
    const systemTokenValue = "REAL_SYSTEM_KEYCHAIN_TOKEN_VALUE";

    function buildSystemTokenRead(): Promise<SystemTokenRead> {
      systemTokenRead ??= (async (): Promise<SystemTokenRead> => {
        const env = requireWs();
        const tokenService = "ac102.native.system.token";
        const tokenAccount = "service-account";
        const tokenValue = systemTokenValue;
        const childSourcePath = join(env.root, "system-token-child.ts");
        writeFileSync(
          childSourcePath,
          `import { buildKeychainPipe } from ${JSON.stringify(join(repoRoot, "src/adapters/keychain-pipe.ts"))};
  const [, keychain = "", service = "", account = ""] = process.argv.slice(2);
  const pipe = buildKeychainPipe({ command: "exec" });
  const request = { service, account, timeoutMilliseconds: 5_000, maxBytes: 16_384 };
  const outcome = keychain === "system" ? await pipe.readSystemToken(request) : await pipe.readToken(request);
  pipe.close();
  console.log(JSON.stringify(outcome));
  `,
        );
        const childBin = join(env.root, "system-token-child-bin");
        const built = await Bun.build({
          entrypoints: [childSourcePath],
          compile: {
            outfile: childBin,
            autoloadDotenv: false,
            autoloadBunfig: false,
            autoloadTsconfig: false,
            autoloadPackageJson: false,
          },
        });
        expect(built.success).toBe(true);
        chmodSync(childBin, 0o755);
        expect(
          Bun.spawnSync(
            [
              "codesign",
              "--force",
              "--options",
              "runtime",
              "--sign",
              "-",
              childBin,
            ],
            { cwd: env.root, stdout: "pipe", stderr: "pipe" },
          ).exitCode,
        ).toBe(0);

        const standInLauncher = join(env.root, "credentials-system-stand-in");
        compileMacOsLauncher(
          repoRoot,
          env.root,
          join(env.root, "absent-login.keychain-db"),
          standInLauncher,
          childBin,
          env.uid,
          [`-DCRED_TEST_SYSTEM_KEYCHAIN_PATH="${env.keychainPath}"`],
        );
        const plainLauncher = join(env.root, "credentials-no-stand-in");
        compileMacOsLauncher(
          repoRoot,
          env.root,
          env.keychainPath,
          plainLauncher,
          childBin,
          env.uid,
        );
        for (const launcher of [standInLauncher, plainLauncher]) {
          expect(
            Bun.spawnSync(
              [
                env.provisionerBin,
                "delete-create",
                env.keychainPath,
                tokenService,
                launcher === standInLauncher ? tokenAccount : "plain-account",
                tokenValue,
                launcher,
              ],
              { cwd: env.root, stdout: "pipe", stderr: "pipe" },
            ).exitCode,
          ).toBe(0);
        }
        const read = (
          launcher: string,
          keychain: "system" | "login",
          account: string,
        ): unknown =>
          JSON.parse(
            Bun.spawnSync([launcher, "exec", keychain, tokenService, account], {
              cwd: env.root,
              stdout: "pipe",
              stderr: "pipe",
              timeout: 15_000,
            }).stdout.toString(),
          );

        return (launcher, keychain) =>
          read(
            launcher === "stand-in" ? standInLauncher : plainLauncher,
            keychain,
            launcher === "stand-in" ? tokenAccount : "plain-account",
          );
      })();
      return systemTokenRead;
    }

    test("the System keychain token operation reads the item in the named System keychain file", async () => {
      const read = await buildSystemTokenRead();
      expect(read("stand-in", "system")).toEqual({
        kind: "secret",
        value: systemTokenValue,
      });
    }, 120_000);

    test("the login token operation does not see an item that only the System keychain file holds", async () => {
      const read = await buildSystemTokenRead();
      expect(read("stand-in", "login")).toEqual({ kind: "missing" });
    }, 120_000);

    test("[positive control] a launcher with no stand-in reads its own item through the login token operation", async () => {
      const read = await buildSystemTokenRead();
      expect(read("plain", "login")).toEqual({
        kind: "secret",
        value: systemTokenValue,
      });
    }, 120_000);

    test("a launcher with no stand-in refuses the System keychain token operation to a caller that is not root", async () => {
      const read = await buildSystemTokenRead();
      expect(read("plain", "system")).toEqual({
        kind: "unavailable",
        reason: "keychain-unavailable",
      });
    }, 120_000);
  },
);
