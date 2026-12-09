import type { KeyObject } from "node:crypto";
import type { Socket } from "node:net";
import {
  readSshHost,
  readSshHostService,
  readSshUser,
} from "../../src/shared/secret-references.ts";
import { encodeSshString } from "./ssh-loopback-fixtures.ts";

const ed25519RawBytes = 32;
const opensshBlockBytes = 8;
const pemLineLength = 70;

export function requireSshEndpoint(
  hostRaw: string,
  portRaw: number,
  userRaw: string,
) {
  const host = readSshHost(hostRaw);
  const port = readSshHostService(portRaw);
  const user = readSshUser(userRaw);
  if (host === undefined || port === undefined || user === undefined) {
    throw new Error("Expected valid SSH host, port, and user.");
  }
  return { host, port, user };
}

type OpensshKeyOverrides = {
  readonly cipherName?: string;
  readonly kdfName?: string;
  readonly kdfOptions?: Uint8Array;
  readonly keyCount?: number;
  readonly outerPublicKey?: Uint8Array;
  readonly firstCheck?: number;
  readonly secondCheck?: number;
  readonly keyType?: string;
  readonly innerPublicKey?: Uint8Array;
  readonly privateTail?: Uint8Array;
  readonly comment?: string;
  readonly padding?: Uint8Array;
  readonly trailing?: Uint8Array;
};

function encodeUint32(value: number): Buffer {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value, 0);
  return bytes;
}

function encodeEd25519Blob(rawPublicKey: Uint8Array): Buffer {
  return Buffer.concat([
    encodeSshString("ssh-ed25519"),
    encodeSshString(rawPublicKey),
  ]);
}

export function readEd25519RawPair(pair: {
  readonly privateKey: KeyObject;
  readonly publicKeyBlob: Uint8Array;
}): { readonly seed: Buffer; readonly publicKey: Buffer } {
  const der = pair.privateKey.export({ type: "pkcs8", format: "der" });
  return {
    seed: Buffer.from(der.subarray(der.length - ed25519RawBytes)),
    publicKey: Buffer.from(
      pair.publicKeyBlob.subarray(pair.publicKeyBlob.length - ed25519RawBytes),
    ),
  };
}

export function buildOpensshKeyBytes(
  raw: { readonly seed: Uint8Array; readonly publicKey: Uint8Array },
  overrides: OpensshKeyOverrides = {},
): Buffer {
  const unpadded = Buffer.concat([
    encodeUint32(overrides.firstCheck ?? 0x1234_5678),
    encodeUint32(overrides.secondCheck ?? 0x1234_5678),
    encodeSshString(overrides.keyType ?? "ssh-ed25519"),
    encodeSshString(overrides.innerPublicKey ?? raw.publicKey),
    encodeSshString(
      Buffer.concat([raw.seed, overrides.privateTail ?? raw.publicKey]),
    ),
    encodeSshString(overrides.comment ?? "fixture"),
  ]);
  const paddingLength =
    (opensshBlockBytes - (unpadded.length % opensshBlockBytes)) %
    opensshBlockBytes;
  const padding =
    overrides.padding ??
    Buffer.from(Array.from({ length: paddingLength }, (_, index) => index + 1));
  return Buffer.concat([
    Buffer.from("openssh-key-v1\0", "latin1"),
    encodeSshString(overrides.cipherName ?? "none"),
    encodeSshString(overrides.kdfName ?? "none"),
    encodeSshString(overrides.kdfOptions ?? Buffer.alloc(0)),
    encodeUint32(overrides.keyCount ?? 1),
    encodeSshString(
      encodeEd25519Blob(overrides.outerPublicKey ?? raw.publicKey),
    ),
    encodeSshString(Buffer.concat([unpadded, padding])),
    overrides.trailing ?? Buffer.alloc(0),
  ]);
}

export function wrapOpensshPem(keyBytes: Uint8Array): string {
  const encoded = Buffer.from(keyBytes).toString("base64");
  const lines: string[] = [];
  for (let offset = 0; offset < encoded.length; offset += pemLineLength) {
    lines.push(encoded.slice(offset, offset + pemLineLength));
  }
  return [
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    ...lines,
    "-----END OPENSSH PRIVATE KEY-----",
    "",
  ].join("\n");
}

export function waitForSocketClose(socket: Socket): Promise<void> {
  return new Promise((resolve) => {
    if (socket.destroyed) {
      resolve();
      return;
    }
    socket.on("error", () => {
      return;
    });
    socket.once("close", () => {
      resolve();
    });
  });
}

type IdleWait = {
  readonly ms: number;
  readonly signal: AbortSignal;
  readonly fire: () => void;
};

export function makeIdleClock(): {
  readonly waitForIdle: (ms: number, signal: AbortSignal) => Promise<void>;
  readonly liveWaits: () => readonly IdleWait[];
  readonly allWaits: () => readonly IdleWait[];
  readonly whenWaiting: (ms: number) => Promise<void>;
} {
  const waits: IdleWait[] = [];
  const fired = new Set<IdleWait>();
  const watchers: { readonly ms: number; readonly notify: () => void }[] = [];
  const liveWaits = () =>
    waits.filter((wait) => !wait.signal.aborted && !fired.has(wait));
  return {
    waitForIdle: (ms, signal) =>
      new Promise<void>((resolve) => {
        const wait: IdleWait = {
          ms,
          signal,
          fire: () => {
            fired.add(wait);
            resolve();
          },
        };
        waits.push(wait);
        for (const watcher of watchers.splice(0)) {
          if (watcher.ms === ms) watcher.notify();
          else watchers.push(watcher);
        }
      }),
    liveWaits,
    allWaits: () => [...waits],
    whenWaiting: (ms) =>
      new Promise<void>((resolve) => {
        if (liveWaits().some((wait) => wait.ms === ms)) resolve();
        else watchers.push({ ms, notify: resolve });
      }),
  };
}
