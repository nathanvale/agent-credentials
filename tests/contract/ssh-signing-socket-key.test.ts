import { afterEach, describe, expect, test } from "bun:test";
import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
} from "node:crypto";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { readSshKey, consumeOpenSshKeyBytes } from "../../src/ssh/ssh-key.ts";
import { generateEd25519Pair } from "../support/ssh-loopback-fixtures.ts";
import {
  buildOpensshKeyBytes,
  readEd25519RawPair,
  wrapOpensshPem,
} from "../support/ssh-signing-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const sshKeygenPath = join("/", "usr", "bin", "ssh-keygen");
const cleanupDirs: string[] = [];

afterEach(() => {
  for (const dir of cleanupDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function runSshKeygen(args: readonly string[]): {
  readonly privatePem: string;
  readonly publicLine: string;
} {
  const dir = testFolder("ssh-keygen-");
  cleanupDirs.push(dir);
  const keyPath = join(dir, "id");
  const ran = Bun.spawnSync(
    [sshKeygenPath, ...args, "-C", "ac-44@fixture", "-f", keyPath, "-q"],
    { stdout: "pipe", stderr: "pipe" },
  );
  if (ran.exitCode !== 0) {
    throw new Error(`ssh-keygen failed: ${ran.stderr.toString()}`);
  }
  return {
    privatePem: readFileSync(keyPath, "utf8"),
    publicLine: readFileSync(`${keyPath}.pub`, "utf8"),
  };
}

function leakNeedles(pem: string, secretBytes: readonly Uint8Array[]) {
  const pemLines = pem
    .split("\n")
    .filter((line) => line.length >= 16 && !line.startsWith("-----"));
  const encodings = secretBytes.flatMap((bytes) => [
    Buffer.from(bytes).toString("base64"),
    Buffer.from(bytes).toString("hex"),
  ]);
  return [...pemLines, ...encodings, "OPENSSH PRIVATE KEY", "PRIVATE KEY"];
}

const base64Alphabet =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function mutateBase64PaddingBit(body: string): string {
  const unpadded = body.replace(/=+$/, "");
  const lastSymbol = unpadded.at(-1) ?? "";
  const mutated = base64Alphabet[base64Alphabet.indexOf(lastSymbol) ^ 1] ?? "";
  return `${unpadded.slice(0, -1)}${mutated}${body.slice(unpadded.length)}`;
}

function wrapPkcs8Body(body: string): string {
  const wrapped = body.replace(/.{1,64}/g, "$&\n");
  return `-----BEGIN PRIVATE KEY-----\n${wrapped}-----END PRIVATE KEY-----\n`;
}

function wrapPkcs8Pem(der: Buffer): string {
  return wrapPkcs8Body(der.toString("base64"));
}

function expectRefusalWithoutLeak(
  pem: string,
  reason: string,
  secretBytes: readonly Uint8Array[] = [],
): void {
  const result = readSshKey(pem);
  expect(result.ok ? "parsed" : result.reason).toBe(reason);
  expect(Object.keys(result).sort()).toEqual(["ok", "reason"]);
  const rendered = JSON.stringify(result);
  for (const needle of leakNeedles(pem, secretBytes)) {
    expect(rendered.includes(needle)).toBe(false);
  }
}

describe("SSH key parsing for PKCS#8 and OpenSSH Ed25519 PEM", () => {
  test.if(existsSync(sshKeygenPath))(
    "a real ssh-keygen Ed25519 key parses, matches the ssh-keygen public key, and signs verifiably",
    () => {
      const generated = runSshKeygen(["-t", "ed25519", "-N", ""]);
      expect(generated.privatePem).toContain("BEGIN OPENSSH PRIVATE KEY");

      const parsed = readSshKey(generated.privatePem);
      if (!parsed.ok)
        throw new Error(`Expected a parsed key: ${parsed.reason}`);
      const [keyType, encoded] = generated.publicLine.trim().split(/\s+/);
      expect(parsed.publicKeyOpenSsh).toBe(`${keyType ?? ""} ${encoded ?? ""}`);
      expect(Buffer.from(parsed.publicKeyBlob).toString("base64")).toBe(
        encoded ?? "",
      );

      const message = randomBytes(128);
      const signature = sign(null, message, parsed.privateKey);
      expect(
        verify(null, message, createPublicKey(parsed.privateKey), signature),
      ).toBe(true);
      const flipped = Buffer.from(message);
      flipped[0] = (flipped[0] ?? 0) ^ 1;
      expect(
        verify(null, flipped, createPublicKey(parsed.privateKey), signature),
      ).toBe(false);
    },
  );

  test.if(existsSync(sshKeygenPath))(
    "NC: real ssh-keygen passphrase-encrypted and RSA keys are refused with typed reasons and no key text",
    () => {
      const encrypted = runSshKeygen([
        "-t",
        "ed25519",
        "-N",
        "fixture-passphrase",
      ]);
      expectRefusalWithoutLeak(encrypted.privatePem, "encrypted-key");

      const rsa = runSshKeygen(["-t", "rsa", "-b", "2048", "-N", ""]);
      expectRefusalWithoutLeak(rsa.privatePem, "unsupported-key-type");
    },
  );

  test("a built OpenSSH Ed25519 PEM and its PKCS#8 twin parse to the same key and public blob", () => {
    const pair = generateEd25519Pair();
    const raw = readEd25519RawPair(pair);
    for (const comment of ["", "a", "fixture", "agent@example-host"]) {
      const parsed = readSshKey(
        wrapOpensshPem(buildOpensshKeyBytes(raw, { comment })),
      );
      if (!parsed.ok)
        throw new Error(`Expected a parsed key: ${parsed.reason}`);
      expect(parsed.publicKeyOpenSsh).toBe(pair.publicKeyOpenSsh);
      expect(Buffer.from(parsed.publicKeyBlob)).toEqual(
        Buffer.from(pair.publicKeyBlob),
      );
      const message = randomBytes(64);
      expect(
        verify(
          null,
          message,
          createPublicKey(pair.privateKey),
          sign(null, message, parsed.privateKey),
        ),
      ).toBe(true);
    }
    expect(readSshKey(pair.privateKeyPem).ok).toBe(true);
  });

  test("NC: every malformed OpenSSH field is refused with a typed reason and no key bytes or PEM text", () => {
    const pair = generateEd25519Pair();
    const other = generateEd25519Pair();
    const raw = readEd25519RawPair(pair);
    const otherRaw = readEd25519RawPair(other);
    const secrets = [raw.seed, Buffer.concat([raw.seed, raw.publicKey])];
    const refused: readonly (readonly [string, string, Buffer])[] = [
      [
        "cipher",
        "encrypted-key",
        buildOpensshKeyBytes(raw, { cipherName: "aes256-ctr" }),
      ],
      [
        "kdf",
        "encrypted-key",
        buildOpensshKeyBytes(raw, { kdfName: "bcrypt" }),
      ],
      [
        "kdf options",
        "encrypted-key",
        buildOpensshKeyBytes(raw, { kdfOptions: randomBytes(24) }),
      ],
      ["zero keys", "invalid-key", buildOpensshKeyBytes(raw, { keyCount: 0 })],
      ["two keys", "invalid-key", buildOpensshKeyBytes(raw, { keyCount: 2 })],
      [
        "check integers",
        "invalid-key",
        buildOpensshKeyBytes(raw, { secondCheck: 0x1234_5679 }),
      ],
      [
        "key type",
        "unsupported-key-type",
        buildOpensshKeyBytes(raw, { keyType: "ssh-rsa" }),
      ],
      [
        "outer public key",
        "invalid-key",
        buildOpensshKeyBytes(raw, { outerPublicKey: otherRaw.publicKey }),
      ],
      [
        "inner public key",
        "invalid-key",
        buildOpensshKeyBytes(raw, { innerPublicKey: otherRaw.publicKey }),
      ],
      [
        "private tail",
        "invalid-key",
        buildOpensshKeyBytes(raw, { privateTail: otherRaw.publicKey }),
      ],
      [
        "derived public key",
        "invalid-key",
        buildOpensshKeyBytes({ seed: raw.seed, publicKey: otherRaw.publicKey }),
      ],
      [
        "short public key",
        "invalid-key",
        buildOpensshKeyBytes(raw, {
          innerPublicKey: raw.publicKey.subarray(0, 31),
        }),
      ],
      [
        "padding value",
        "invalid-key",
        buildOpensshKeyBytes(raw, { padding: Buffer.from([1, 2, 3, 4, 5, 7]) }),
      ],
      [
        "padding start",
        "invalid-key",
        buildOpensshKeyBytes(raw, { padding: Buffer.from([0, 1, 2, 3, 4, 5]) }),
      ],
      [
        "padding length",
        "invalid-key",
        buildOpensshKeyBytes(raw, { padding: Buffer.from([1, 2, 3, 4, 5]) }),
      ],
      [
        "padding of a whole block",
        "invalid-key",
        buildOpensshKeyBytes(raw, {
          comment: "exact",
          padding: Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]),
        }),
      ],
      [
        "padding junk",
        "invalid-key",
        buildOpensshKeyBytes(raw, {
          padding: Buffer.from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]),
        }),
      ],
      [
        "trailing junk",
        "invalid-key",
        buildOpensshKeyBytes(raw, { trailing: Buffer.from([0]) }),
      ],
      ["truncated", "invalid-key", buildOpensshKeyBytes(raw).subarray(0, 120)],
      [
        "magic",
        "invalid-key",
        Buffer.concat([
          Buffer.from("openssh-key-v2\0"),
          buildOpensshKeyBytes(raw).subarray(15),
        ]),
      ],
    ];
    const reasons = refused.map(([name, , keyBytes]) => {
      const result = readSshKey(wrapOpensshPem(keyBytes));
      return [name, result.ok ? "parsed" : result.reason];
    });
    expect(reasons).toEqual(refused.map(([name, reason]) => [name, reason]));
    for (const [, reason, keyBytes] of refused) {
      expectRefusalWithoutLeak(wrapOpensshPem(keyBytes), reason, secrets);
    }

    const validPem = wrapOpensshPem(buildOpensshKeyBytes(raw));
    expectRefusalWithoutLeak("", "empty-key");
    expectRefusalWithoutLeak(" \n\t", "empty-key");
    expectRefusalWithoutLeak("not a key", "invalid-key");
    expectRefusalWithoutLeak(
      validPem.replace("-----END", "-----FIN"),
      "invalid-key",
      secrets,
    );
    expectRefusalWithoutLeak(
      validPem.replace("\n", "\n!!"),
      "invalid-key",
      secrets,
    );
    const validBody = buildOpensshKeyBytes(raw).toString("base64");
    const wrapBody = (body: string) =>
      `-----BEGIN OPENSSH PRIVATE KEY-----\n${body}\n-----END OPENSSH PRIVATE KEY-----\n`;
    const unpaddedBody = validBody.replace(/=+$/, "");
    const looseBitsBody = mutateBase64PaddingBit(validBody);
    expect(validBody.endsWith("=")).toBe(true);
    expect(
      Buffer.from(looseBitsBody, "base64").equals(buildOpensshKeyBytes(raw)),
    ).toBe(true);
    expect(readSshKey(wrapBody(validBody)).ok).toBe(true);
    expect(
      readSshKey(
        wrapOpensshPem(
          buildOpensshKeyBytes(raw, {
            comment: "exact",
            padding: Buffer.alloc(0),
          }),
        ),
      ).ok,
    ).toBe(true);
    for (const body of [
      unpaddedBody,
      `${validBody}AAAAA`,
      `${unpaddedBody}A=`,
      looseBitsBody,
    ]) {
      expectRefusalWithoutLeak(wrapBody(body), "invalid-key", secrets);
    }
    expectRefusalWithoutLeak(
      "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
      "encrypted-key",
    );
    expectRefusalWithoutLeak(
      pair.privateKeyPem.replace(/[A-Za-z]{4}/, "!!!!"),
      "invalid-key",
      secrets,
    );
  });

  test("every intermediate OpenSSH key buffer handed to the parser is zeroed on success and on refusal", () => {
    const raw = readEd25519RawPair(generateEd25519Pair());
    const accepted = buildOpensshKeyBytes(raw);
    expect(consumeOpenSshKeyBytes(accepted).ok).toBe(true);
    expect(accepted.every((byte) => byte === 0)).toBe(true);

    for (const keyBytes of [
      buildOpensshKeyBytes(raw, { padding: Buffer.from([1, 2, 3, 4, 5, 7]) }),
      buildOpensshKeyBytes(raw, { cipherName: "aes256-ctr" }),
      buildOpensshKeyBytes(raw, { privateTail: randomBytes(32) }),
      buildOpensshKeyBytes({ seed: raw.seed, publicKey: randomBytes(32) }),
    ]) {
      expect(consumeOpenSshKeyBytes(keyBytes).ok).toBe(false);
      expect(keyBytes.every((byte) => byte === 0)).toBe(true);
    }
  });

  test("strict PKCS#8 parser accepts single LF and CRLF Ed25519 keys, classifies RSA-4096 and ECDSA P-256 as unsupported, and preserves encrypted precedence", () => {
    const pair = generateEd25519Pair();
    const lfParsed = readSshKey(pair.privateKeyPem);
    expect(lfParsed.ok).toBe(true);
    if (lfParsed.ok) {
      expect(lfParsed.publicKeyOpenSsh).toBe(pair.publicKeyOpenSsh);
    }

    const crlfPem = `\r\n  \r\n${pair.privateKeyPem.replace(/\n/g, "\r\n")}\r\n`;
    const crlfParsed = readSshKey(crlfPem);
    expect(crlfParsed.ok).toBe(true);
    if (crlfParsed.ok) {
      expect(crlfParsed.publicKeyOpenSsh).toBe(pair.publicKeyOpenSsh);
    }

    const rsa = generateKeyPairSync("rsa", { modulusLength: 4096 });
    const rsaPkcs8Pem = rsa.privateKey
      .export({ format: "pem", type: "pkcs8" })
      .toString();
    expectRefusalWithoutLeak(rsaPkcs8Pem, "unsupported-key-type");

    const rsaPkcs1Pem = rsa.privateKey
      .export({ format: "pem", type: "pkcs1" })
      .toString();
    expectRefusalWithoutLeak(rsaPkcs1Pem, "invalid-key");

    const ecdsa = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const ecdsaPkcs8Pem = ecdsa.privateKey
      .export({ format: "pem", type: "pkcs8" })
      .toString();
    expectRefusalWithoutLeak(ecdsaPkcs8Pem, "unsupported-key-type");

    const encryptedPem =
      "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
    expectRefusalWithoutLeak(encryptedPem, "encrypted-key");
    expectRefusalWithoutLeak(
      `${pair.privateKeyPem}\n${encryptedPem}`,
      "encrypted-key",
    );
    const opensshPem = wrapOpensshPem(
      buildOpensshKeyBytes(readEd25519RawPair(pair)),
    );
    expectRefusalWithoutLeak(`${opensshPem}\n${encryptedPem}`, "encrypted-key");
  });

  test("NC: strict PKCS#8 parser refuses multi-block PEM, surrounding junk, trailing or concatenated DER, non-canonical base64, and defense-in-depth BER lengths", () => {
    const first = generateEd25519Pair();
    const second = generateEd25519Pair();
    const firstDer = first.privateKey.export({ format: "der", type: "pkcs8" });
    const secondDer = second.privateKey.export({
      format: "der",
      type: "pkcs8",
    });

    expectRefusalWithoutLeak(
      `${first.privateKeyPem}${second.privateKeyPem}`,
      "invalid-key",
    );
    expectRefusalWithoutLeak(`junk\n${first.privateKeyPem}`, "invalid-key");
    expectRefusalWithoutLeak(`${first.privateKeyPem}junk\n`, "invalid-key");

    const trailingDer = Buffer.concat([firstDer, Buffer.from([0x05, 0x00])]);
    expect(
      createPrivateKey({ key: trailingDer, format: "der", type: "pkcs8" })
        .asymmetricKeyType,
    ).toBe("ed25519");
    expectRefusalWithoutLeak(wrapPkcs8Pem(trailingDer), "invalid-key");

    const ecdsa256Der = generateKeyPairSync("ec", {
      namedCurve: "P-256",
    }).privateKey.export({ format: "der", type: "pkcs8" });
    expect(ecdsa256Der.subarray(0, 3)).toEqual(Buffer.from([0x30, 0x81, 0x87]));
    const trailingEcdsaDer = Buffer.concat([
      ecdsa256Der,
      Buffer.from([0x05, 0x00]),
    ]);
    expect(
      createPrivateKey({ key: trailingEcdsaDer, format: "der", type: "pkcs8" })
        .asymmetricKeyType,
    ).toBe("ec");
    expectRefusalWithoutLeak(wrapPkcs8Pem(trailingEcdsaDer), "invalid-key");

    const concatenatedDer = Buffer.concat([firstDer, secondDer]);
    expect(
      createPrivateKey({ key: concatenatedDer, format: "der", type: "pkcs8" })
        .asymmetricKeyType,
    ).toBe("ed25519");
    expectRefusalWithoutLeak(wrapPkcs8Pem(concatenatedDer), "invalid-key");

    const content = firstDer.subarray(2);
    for (const badDer of [
      Buffer.concat([
        Buffer.from([0x30, 0x80]),
        content,
        Buffer.from([0x00, 0x00]),
      ]),
      Buffer.concat([Buffer.from([0x30, 0x81, content.length]), content]),
      Buffer.concat([Buffer.from([0x30, 0x82, 0x00, content.length]), content]),
      Buffer.concat([
        Buffer.from([0x30, 0x82, 0x00, 0x80]),
        Buffer.alloc(0x80),
      ]),
    ]) {
      expectRefusalWithoutLeak(wrapPkcs8Pem(badDer), "invalid-key");
    }

    const base64Body = firstDer.toString("base64");
    const ecdsa384Der = generateKeyPairSync("ec", {
      namedCurve: "P-384",
    }).privateKey.export({ format: "der", type: "pkcs8" });
    const ecdsa384Body = ecdsa384Der.toString("base64");
    const mutatedEcdsaBody = mutateBase64PaddingBit(ecdsa384Body);
    expect(ecdsa384Body.endsWith("=")).toBe(true);
    expect(mutatedEcdsaBody).not.toBe(ecdsa384Body);
    expect(Buffer.from(mutatedEcdsaBody, "base64").equals(ecdsa384Der)).toBe(
      true,
    );
    for (const badPem of [
      `-----BEGIN PRIVATE KEY-----\n${base64Body.slice(0, 32)}\n\n${base64Body.slice(32)}\n-----END PRIVATE KEY-----\n`,
      `-----BEGIN PRIVATE KEY-----\n${base64Body.slice(0, -1)}\n-----END PRIVATE KEY-----\n`,
      wrapPkcs8Body(mutatedEcdsaBody),
    ]) {
      expectRefusalWithoutLeak(badPem, "invalid-key");
    }
  });

  test("NC: SSH key parser enforces exact 65,536-byte UTF-8 ceiling over encrypted markers and refuses pathological whitespace in linear time", () => {
    const pair = generateEd25519Pair();
    const padBytes = 65_536 - Buffer.byteLength(pair.privateKeyPem, "utf8");
    const exactLimitPem = `${" ".repeat(padBytes)}${pair.privateKeyPem}`;
    expect(Buffer.byteLength(exactLimitPem, "utf8")).toBe(65_536);
    expect(readSshKey(exactLimitPem).ok).toBe(true);
    expectRefusalWithoutLeak(` ${exactLimitPem}`, "invalid-key");

    const encryptedPem =
      "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
    const utf8OverCeiling = `${"é".repeat(32_768)}${encryptedPem}`;
    expect(utf8OverCeiling.length).toBeLessThanOrEqual(65_536);
    expect(Buffer.byteLength(utf8OverCeiling, "utf8")).toBeGreaterThan(65_536);
    expectRefusalWithoutLeak(utf8OverCeiling, "invalid-key");

    const startedAt = performance.now();
    expectRefusalWithoutLeak(`x${" ".repeat(65_000)}x`, "invalid-key");
    expect(performance.now() - startedAt).toBeLessThan(250);
  });
});
