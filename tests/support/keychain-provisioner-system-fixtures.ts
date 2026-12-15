import { join } from "node:path";
import {
  compileProvisionerBinary,
  type DarwinProvisionerWorkspace,
  type DarwinProvisionerWorkspaceOptions,
  deleteKeychains,
  mustCompileBinary,
} from "./keychain-provisioner-fixtures.ts";

export const systemKeychainSeamMark = "test-system-keychain";
export const systemKeychainPriorItem = {
  service: "ac102.system.prior",
  account: "prior-item",
  secret: "PRIOR_SYSTEM_SECRET",
} as const;

const systemKeychainPass = "ac-102-throwaway-pass";

export type SystemKeychainFixture = {
  readonly unlockedKeychainPath: string;
  readonly lockedKeychainPath: string;
  readonly unlockedProvisionerBin: string;
  readonly lockedProvisionerBin: string;
};

export function setSystemKeychainLock(
  ws: DarwinProvisionerWorkspace,
  keychainPath: string,
  state: "locked" | "unlocked",
): void {
  mustCompileBinary(
    state === "locked"
      ? ["security", "lock-keychain", keychainPath]
      : ["security", "unlock-keychain", "-p", systemKeychainPass, keychainPath],
    ws.root,
  );
}

export function createSystemKeychainFixture(
  ws: DarwinProvisionerWorkspace,
  sources: Pick<
    DarwinProvisionerWorkspaceOptions,
    "rootChainSourcePath" | "provisionerSourcePath"
  >,
): SystemKeychainFixture {
  const fixture = {
    unlockedKeychainPath: join(ws.root, "system-unlocked.keychain-db"),
    lockedKeychainPath: join(ws.root, "system-locked.keychain-db"),
    unlockedProvisionerBin: join(ws.root, "credentials-provisioner-unlocked"),
    lockedProvisionerBin: join(ws.root, "credentials-provisioner-locked"),
  };
  try {
    for (const [keychainPath, outfile] of [
      [fixture.unlockedKeychainPath, fixture.unlockedProvisionerBin],
      [fixture.lockedKeychainPath, fixture.lockedProvisionerBin],
    ] as const) {
      mustCompileBinary(
        ["security", "create-keychain", "-p", systemKeychainPass, keychainPath],
        ws.root,
      );
      setSystemKeychainLock(ws, keychainPath, "unlocked");
      compileProvisionerBinary({
        cwd: ws.root,
        outfile,
        expectUid: ws.uid,
        rootChainSourcePath: sources.rootChainSourcePath,
        provisionerSourcePath: sources.provisionerSourcePath,
        extraFlags: [`-DCRED_TEST_SYSTEM_KEYCHAIN_PATH="${keychainPath}"`],
      });
    }
    mustCompileBinary(
      [
        ws.launcherReaderBin,
        "delete-create",
        fixture.lockedKeychainPath,
        systemKeychainPriorItem.service,
        systemKeychainPriorItem.account,
        systemKeychainPriorItem.secret,
        ws.launcherReaderBin,
      ],
      ws.root,
    );
    setSystemKeychainLock(ws, fixture.lockedKeychainPath, "locked");
    return fixture;
  } catch (error) {
    const failures = deleteKeychains(
      [fixture.unlockedKeychainPath, fixture.lockedKeychainPath],
      ws.root,
    );
    if (failures.length === 0) throw error;
    throw new Error(failures.join("\n"), { cause: error });
  }
}

export function destroySystemKeychainFixture(
  ws: DarwinProvisionerWorkspace | undefined,
  fixture: SystemKeychainFixture | undefined,
): void {
  if (ws === undefined || fixture === undefined) return;
  const failures = deleteKeychains(
    [fixture.unlockedKeychainPath, fixture.lockedKeychainPath],
    ws.root,
  );
  if (failures.length > 0) throw new Error(failures.join("\n"));
}
