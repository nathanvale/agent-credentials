import { readFileSync, writeFileSync } from "node:fs";
import { runBrokerSeamProcess } from "../../src/builds/broker.ts";
import { buildHostSeam } from "../../src/shared/host-seam.ts";
import {
  readRecordMap,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";

export const brokerProcessRunnerPath = import.meta.filename;

async function main(): Promise<void> {
  const configPath = process.argv[2];
  if (configPath === undefined) {
    throw new Error("Missing broker process runner config path.");
  }
  const parsed: unknown = JSON.parse(readFileSync(configPath, "utf8"));
  const fields = readRecordMap(parsed);
  if (fields === undefined) {
    throw new Error("Invalid broker process runner config.");
  }
  const chainTop = fields.get("chainTop");
  const stateRoot = fields.get("stateRoot");
  const userHome = fields.get("userHome");
  const manifestPath = fields.get("manifestPath");
  const readyFile = fields.get("readyFile");
  const brokerUid = fields.get("brokerUid");
  const brokerGid = fields.get("brokerGid");
  if (
    typeof chainTop !== "string" ||
    typeof stateRoot !== "string" ||
    typeof userHome !== "string" ||
    typeof manifestPath !== "string" ||
    typeof readyFile !== "string" ||
    typeof brokerUid !== "number" ||
    typeof brokerGid !== "number"
  ) {
    throw new Error("Incomplete broker process runner config.");
  }

  const baseHost = buildHostSeam();
  const host = {
    ...baseHost,
    userHome: requireAbsolutePath(userHome, "userHome"),
    chainTop: requireAbsolutePath(chainTop, "chainTop"),
    ownerUidForPath: (path: string, statUid: number) => {
      if (path === stateRoot) return brokerUid;
      return path === chainTop || path.startsWith(`${chainTop}/`) ? 0 : statUid;
    },
    platform: "linux" as const,
  };

  await runBrokerSeamProcess(["--manifest", manifestPath], {
    host,
    harden: () => ({
      kind: "hardened" as const,
      uid: brokerUid,
      gid: brokerGid,
      dumpable: 0,
      capAmbient: 0n,
      capInheritable: 0n,
    }),
    dropChildPrivilege: false,
    shutdownTimeoutMilliseconds: 3_000,
    onReady: () => {
      writeFileSync(readyFile, "ready\n");
    },
  });
}

if (import.meta.main) {
  await main();
}
