import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";

const ed25519KeyType = "ssh-ed25519";
const ed25519KeyTypeBytes = Buffer.from(ed25519KeyType, "ascii");
const ed25519SpkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
const ed25519RawKeyBytes = 32;
const ed25519SpkiDerBytes = ed25519SpkiPrefix.length + ed25519RawKeyBytes;
const ed25519BlobBytes =
  4 + ed25519KeyTypeBytes.length + 4 + ed25519RawKeyBytes;

type SshKeyRefusal = "empty-key" | "invalid-key" | "unsupported-key-type";

type SshKeyReadResult =
  | {
      readonly ok: true;
      readonly privateKey: KeyObject;
      readonly publicKeyBlob: Uint8Array;
      readonly publicKeyOpenSsh: string;
    }
  | {
      readonly ok: false;
      readonly reason: SshKeyRefusal;
    };

function buildEd25519PublicKeyBlob(rawPublicKey: Uint8Array): Uint8Array {
  const blob = Buffer.alloc(ed25519BlobBytes);
  blob.writeUInt32BE(ed25519KeyTypeBytes.length, 0);
  ed25519KeyTypeBytes.copy(blob, 4);
  const keyLengthOffset = 4 + ed25519KeyTypeBytes.length;
  blob.writeUInt32BE(rawPublicKey.length, keyLengthOffset);
  Buffer.from(rawPublicKey).copy(blob, keyLengthOffset + 4);
  return new Uint8Array(blob);
}

export function readSshHostPublicKey(blob: Uint8Array): KeyObject | undefined {
  if (blob.length !== ed25519BlobBytes) return undefined;
  const view = Buffer.from(blob.buffer, blob.byteOffset, blob.byteLength);
  const typeLength = view.readUInt32BE(0);
  if (typeLength !== ed25519KeyTypeBytes.length) return undefined;
  if (!view.subarray(4, 4 + typeLength).equals(ed25519KeyTypeBytes)) {
    return undefined;
  }
  const keyLengthOffset = 4 + typeLength;
  const keyLength = view.readUInt32BE(keyLengthOffset);
  if (keyLength !== ed25519RawKeyBytes) return undefined;
  const rawPublicKey = view.subarray(keyLengthOffset + 4);
  const spkiDer = Buffer.concat([ed25519SpkiPrefix, rawPublicKey]);
  try {
    const publicKey = createPublicKey({
      key: spkiDer,
      format: "der",
      type: "spki",
    });
    return publicKey.asymmetricKeyType === "ed25519" ? publicKey : undefined;
  } catch {
    return undefined;
  }
}

export function readSshKey(pem: string): SshKeyReadResult {
  if (pem.trim().length === 0) {
    return { ok: false, reason: "empty-key" };
  }
  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey({
      key: pem,
      format: "pem",
      type: "pkcs8",
    });
  } catch {
    return { ok: false, reason: "invalid-key" };
  }
  if (privateKey.asymmetricKeyType !== "ed25519") {
    return { ok: false, reason: "unsupported-key-type" };
  }
  try {
    const publicKey = createPublicKey(privateKey);
    const spkiDer = publicKey.export({ type: "spki", format: "der" });
    if (
      !Buffer.isBuffer(spkiDer) ||
      spkiDer.length !== ed25519SpkiDerBytes ||
      !spkiDer.subarray(0, ed25519SpkiPrefix.length).equals(ed25519SpkiPrefix)
    ) {
      return { ok: false, reason: "invalid-key" };
    }
    const rawPublicKey = spkiDer.subarray(ed25519SpkiPrefix.length);
    const publicKeyBlob = buildEd25519PublicKeyBlob(rawPublicKey);
    const encoded = Buffer.from(publicKeyBlob).toString("base64");
    return {
      ok: true,
      privateKey,
      publicKeyBlob,
      publicKeyOpenSsh: `${ed25519KeyType} ${encoded}`,
    };
  } catch {
    return { ok: false, reason: "invalid-key" };
  }
}
