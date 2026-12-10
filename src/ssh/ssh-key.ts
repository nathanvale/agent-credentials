import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import { readSshFields } from "./ssh-fields.ts";

const ed25519KeyType = "ssh-ed25519";
const ed25519KeyTypeBytes = Buffer.from(ed25519KeyType, "ascii");
const ed25519SpkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
const ed25519RawKeyBytes = 32;
const ed25519SpkiDerBytes = ed25519SpkiPrefix.length + ed25519RawKeyBytes;
const ed25519BlobBytes =
  4 + ed25519KeyTypeBytes.length + 4 + ed25519RawKeyBytes;

const ed25519Pkcs8SeedPrefix = Buffer.from(
  "302e020100300506032b657004220420",
  "hex",
);
const maxSshKeyBytes = 65_536;
const ed25519OpensshPrivateBytes = 2 * ed25519RawKeyBytes;
const opensshMagic = Buffer.from("openssh-key-v1\0", "latin1");
const opensshPemHeader = "-----BEGIN OPENSSH PRIVATE KEY-----";
const opensshPemFooter = "-----END OPENSSH PRIVATE KEY-----";
const pkcs8PemHeader = "-----BEGIN PRIVATE KEY-----";
const pkcs8PemFooter = "-----END PRIVATE KEY-----";
const encryptedPkcs8PemHeader = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
const derSequenceTag = 0x30;
const derLongFormMask = 0x80;
const derLengthCountMask = 0x7f;
const opensshPlainName = "none";
const opensshBlockBytes = 8;

type SshKeyRefusal =
  | "empty-key"
  | "invalid-key"
  | "unsupported-key-type"
  | "encrypted-key";

type SshKeyRead = {
  readonly ok: true;
  readonly privateKey: KeyObject;
  readonly publicKeyBlob: Uint8Array;
  readonly publicKeyOpenSsh: string;
};

type SshKeyRefused = {
  readonly ok: false;
  readonly reason: SshKeyRefusal;
};

type SshKeyReadResult = SshKeyRead | SshKeyRefused;

type OpensshSections = {
  readonly ok: true;
  readonly outerPublicKeyBlob: Buffer;
  readonly privateSection: Buffer;
};

type OpensshPrivateFields = {
  readonly ok: true;
  readonly innerPublicKey: Buffer;
  readonly privateBytes: Buffer;
};

function refuseSshKey(reason: SshKeyRefusal): SshKeyRefused {
  return { ok: false, reason };
}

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

function describeEd25519Key(privateKey: KeyObject): SshKeyRead | undefined {
  if (privateKey.asymmetricKeyType !== "ed25519") return undefined;
  const publicKey = createPublicKey(privateKey);
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  if (
    !Buffer.isBuffer(spkiDer) ||
    spkiDer.length !== ed25519SpkiDerBytes ||
    !spkiDer.subarray(0, ed25519SpkiPrefix.length).equals(ed25519SpkiPrefix)
  ) {
    return undefined;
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
}

function decodeCanonicalBase64(body: string): Buffer | undefined {
  if (
    body.length === 0 ||
    body.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(body)
  ) {
    return undefined;
  }
  const decoded = Buffer.from(body, "base64");
  if (decoded.toString("base64") !== body) {
    decoded.fill(0);
    return undefined;
  }
  return decoded;
}

function isAsciiWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function trimAsciiWhitespace(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && isAsciiWhitespace(value.charCodeAt(start))) {
    start += 1;
  }
  while (end > start && isAsciiWhitespace(value.charCodeAt(end - 1))) {
    end -= 1;
  }
  return value.slice(start, end);
}

function decodePkcs8Pem(trimmed: string): Buffer | undefined {
  const lines = trimmed.replace(/\r\n/g, "\n").split("\n");
  if (
    lines.length < 3 ||
    lines[0] !== pkcs8PemHeader ||
    lines.at(-1) !== pkcs8PemFooter
  ) {
    return undefined;
  }
  const bodyLines = lines.slice(1, -1);
  for (const line of bodyLines) {
    if (!/^[A-Za-z0-9+/=]+$/.test(line)) {
      return undefined;
    }
  }
  return decodeCanonicalBase64(bodyLines.join(""));
}

function hasCanonicalDerSequenceLength(der: Buffer): boolean {
  if (der.length < 2 || der[0] !== derSequenceTag) return false;
  const lengthOctet = der[1];
  if (lengthOctet === undefined) return false;
  if (lengthOctet < derLongFormMask) {
    return 2 + lengthOctet === der.length;
  }
  const lengthByteCount = lengthOctet & derLengthCountMask;
  if (
    lengthOctet === derLongFormMask ||
    lengthByteCount === 0 ||
    lengthByteCount > 4 ||
    der.length < 2 + lengthByteCount ||
    der[2] === 0
  ) {
    return false;
  }
  let contentLength = 0;
  for (let index = 0; index < lengthByteCount; index += 1) {
    contentLength = contentLength * 256 + (der[2 + index] ?? 0);
  }
  return (
    contentLength >= derLongFormMask &&
    2 + lengthByteCount + contentLength === der.length
  );
}

function readPkcs8Key(trimmed: string): SshKeyReadResult {
  const der = decodePkcs8Pem(trimmed);
  if (der === undefined || !hasCanonicalDerSequenceLength(der)) {
    der?.fill(0);
    return refuseSshKey("invalid-key");
  }
  try {
    const privateKey = createPrivateKey({
      key: der,
      format: "der",
      type: "pkcs8",
    });
    if (privateKey.asymmetricKeyType !== "ed25519") {
      return refuseSshKey("unsupported-key-type");
    }
    return describeEd25519Key(privateKey) ?? refuseSshKey("invalid-key");
  } catch {
    return refuseSshKey("invalid-key");
  } finally {
    der.fill(0);
  }
}

function readOpensshSections(decoded: Buffer): OpensshSections | SshKeyRefused {
  if (
    decoded.length < opensshMagic.length ||
    !decoded.subarray(0, opensshMagic.length).equals(opensshMagic)
  ) {
    return refuseSshKey("invalid-key");
  }
  const cursor = readSshFields(decoded, opensshMagic.length);
  const cipherName = cursor.text();
  const kdfName = cursor.text();
  const kdfOptions = cursor.bytes();
  if (
    cipherName === undefined ||
    kdfName === undefined ||
    kdfOptions === undefined
  ) {
    return refuseSshKey("invalid-key");
  }
  if (
    cipherName !== opensshPlainName ||
    kdfName !== opensshPlainName ||
    kdfOptions.length !== 0
  ) {
    return refuseSshKey("encrypted-key");
  }
  const keyCount = cursor.uint32();
  const outerPublicKeyBlob = cursor.bytes();
  const privateSection = cursor.bytes();
  if (
    keyCount !== 1 ||
    outerPublicKeyBlob === undefined ||
    privateSection === undefined ||
    !cursor.finished()
  ) {
    return refuseSshKey("invalid-key");
  }
  if (privateSection.length % opensshBlockBytes !== 0) {
    return refuseSshKey("invalid-key");
  }
  return { ok: true, outerPublicKeyBlob, privateSection };
}

function checkOpensshPadding(padding: Buffer): boolean {
  return (
    padding.length < opensshBlockBytes &&
    padding.every((byte, index) => byte === index + 1)
  );
}

function readOpensshPrivateFields(
  privateSection: Buffer,
): OpensshPrivateFields | SshKeyRefused {
  const cursor = readSshFields(privateSection);
  const firstCheck = cursor.uint32();
  const secondCheck = cursor.uint32();
  const keyType = cursor.text();
  if (
    firstCheck === undefined ||
    firstCheck !== secondCheck ||
    keyType === undefined
  ) {
    return refuseSshKey("invalid-key");
  }
  if (keyType !== ed25519KeyType) {
    return refuseSshKey("unsupported-key-type");
  }
  const innerPublicKey = cursor.bytes();
  const privateBytes = cursor.bytes();
  const comment = cursor.bytes();
  if (
    innerPublicKey === undefined ||
    privateBytes === undefined ||
    comment === undefined ||
    innerPublicKey.length !== ed25519RawKeyBytes ||
    privateBytes.length !== ed25519OpensshPrivateBytes ||
    !checkOpensshPadding(cursor.rest())
  ) {
    return refuseSshKey("invalid-key");
  }
  if (!privateBytes.subarray(ed25519RawKeyBytes).equals(innerPublicKey)) {
    return refuseSshKey("invalid-key");
  }
  return { ok: true, innerPublicKey, privateBytes };
}

function matchOpensshPublicKeys(
  described: SshKeyRead,
  sections: OpensshSections,
  fields: OpensshPrivateFields,
): boolean {
  const derivedBlob = Buffer.from(described.publicKeyBlob);
  const derivedRaw = derivedBlob.subarray(
    derivedBlob.length - ed25519RawKeyBytes,
  );
  return (
    derivedBlob.equals(sections.outerPublicKeyBlob) &&
    derivedRaw.equals(fields.innerPublicKey)
  );
}

export function consumeOpenSshKeyBytes(decoded: Buffer): SshKeyReadResult {
  const seed = Buffer.alloc(ed25519RawKeyBytes);
  const pkcs8Der = Buffer.alloc(
    ed25519Pkcs8SeedPrefix.length + ed25519RawKeyBytes,
  );
  try {
    const sections = readOpensshSections(decoded);
    if (!sections.ok) return sections;
    const fields = readOpensshPrivateFields(sections.privateSection);
    if (!fields.ok) return fields;
    fields.privateBytes.copy(seed, 0, 0, ed25519RawKeyBytes);
    ed25519Pkcs8SeedPrefix.copy(pkcs8Der);
    seed.copy(pkcs8Der, ed25519Pkcs8SeedPrefix.length);
    const described = describeEd25519Key(
      createPrivateKey({ key: pkcs8Der, format: "der", type: "pkcs8" }),
    );
    if (
      described === undefined ||
      !matchOpensshPublicKeys(described, sections, fields)
    ) {
      return refuseSshKey("invalid-key");
    }
    return described;
  } catch {
    return refuseSshKey("invalid-key");
  } finally {
    decoded.fill(0);
    seed.fill(0);
    pkcs8Der.fill(0);
  }
}

function decodeOpensshPem(trimmed: string): Buffer | undefined {
  if (!trimmed.endsWith(opensshPemFooter)) return undefined;
  const body = trimmed
    .slice(opensshPemHeader.length, trimmed.length - opensshPemFooter.length)
    .replace(/\s+/g, "");
  return decodeCanonicalBase64(body);
}

export function readSshKey(raw: string): SshKeyReadResult {
  if (Buffer.byteLength(raw, "utf8") > maxSshKeyBytes) {
    return refuseSshKey("invalid-key");
  }
  const trimmed = trimAsciiWhitespace(raw);
  if (trimmed.length === 0) {
    return refuseSshKey("empty-key");
  }
  if (trimmed.includes(encryptedPkcs8PemHeader)) {
    return refuseSshKey("encrypted-key");
  }
  if (trimmed.startsWith(opensshPemHeader)) {
    const decoded = decodeOpensshPem(trimmed);
    return decoded === undefined
      ? refuseSshKey("invalid-key")
      : consumeOpenSshKeyBytes(decoded);
  }
  return readPkcs8Key(trimmed);
}
