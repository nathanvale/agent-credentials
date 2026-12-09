import { type KeyObject, sign, verify } from "node:crypto";

const sshAgentRequestIdentities = 11;
const sshAgentIdentitiesAnswer = 12;
const sshAgentSignRequest = 13;
const sshAgentSignResponse = 14;
const sshAgentExtension = 27;
const sshAgentFailure = 5;
const sshAgentSuccess = 6;

const sessionBindExtension = "session-bind@openssh.com";
const ed25519Algorithm = "ssh-ed25519";
const sshConnectionService = "ssh-connection";
const publickeyMethod = "publickey";
const publickeyHostboundMethod = "publickey-hostbound-v00@openssh.com";
const sshMsgUserauthRequest = 50;
const ed25519SignatureBytes = 64;
const agentIdentityComment = "agent-credentials";
const maxSignatures = 1;

type Cursor = {
  readonly buffer: Buffer;
  offset: number;
};

type ConnectionBindState =
  | { readonly kind: "unbound" }
  | { readonly kind: "bound"; readonly sessionId: Uint8Array };

type SigningSocketRequestState = {
  signCount: number;
  signRejected: number;
  boundOk: number;
  boundRejected: number;
};

type SigningSocketRequestContext = {
  readonly privateKey: KeyObject;
  readonly publicKeyBlob: Uint8Array;
  readonly user: string;
  readonly pinnedHostKeyBlob: Uint8Array;
  readonly pinnedHostKeyObject: KeyObject;
};

function readUint8(cursor: Cursor): number | undefined {
  if (cursor.offset + 1 > cursor.buffer.length) return undefined;
  const value = cursor.buffer[cursor.offset];
  cursor.offset += 1;
  return value;
}

function readUint32(cursor: Cursor): number | undefined {
  if (cursor.offset + 4 > cursor.buffer.length) return undefined;
  const value = cursor.buffer.readUInt32BE(cursor.offset);
  cursor.offset += 4;
  return value;
}

function readSshBytes(cursor: Cursor): Buffer | undefined {
  const length = readUint32(cursor);
  if (length === undefined || cursor.offset + length > cursor.buffer.length) {
    return undefined;
  }
  const slice = cursor.buffer.subarray(cursor.offset, cursor.offset + length);
  cursor.offset += length;
  return slice;
}

function readSshUtf8(cursor: Cursor): string | undefined {
  const bytes = readSshBytes(cursor);
  return bytes === undefined ? undefined : bytes.toString("utf8");
}

function isAtEnd(cursor: Cursor): boolean {
  return cursor.offset === cursor.buffer.length;
}

function encodeSshBytes(bytes: Uint8Array): Buffer {
  const result = Buffer.alloc(4 + bytes.length);
  result.writeUInt32BE(bytes.length, 0);
  Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).copy(result, 4);
  return result;
}

function encodeSshText(text: string): Buffer {
  return encodeSshBytes(Buffer.from(text, "utf8"));
}

function frameAgentReply(payload: Uint8Array): Buffer {
  return encodeSshBytes(payload);
}

function buildFailureReply(): Buffer {
  return frameAgentReply(Buffer.from([sshAgentFailure]));
}

function buildSuccessReply(): Buffer {
  return frameAgentReply(Buffer.from([sshAgentSuccess]));
}

function buildIdentitiesReply(publicKeyBlob: Uint8Array): Buffer {
  const header = Buffer.alloc(5);
  header[0] = sshAgentIdentitiesAnswer;
  header.writeUInt32BE(1, 1);
  return frameAgentReply(
    Buffer.concat([
      header,
      encodeSshBytes(publicKeyBlob),
      encodeSshText(agentIdentityComment),
    ]),
  );
}

function parseEd25519SignatureBlob(blob: Buffer): Buffer | undefined {
  const cursor: Cursor = { buffer: blob, offset: 0 };
  const algorithm = readSshUtf8(cursor);
  const rawSignature = readSshBytes(cursor);
  if (
    algorithm !== ed25519Algorithm ||
    rawSignature === undefined ||
    rawSignature.length !== ed25519SignatureBytes ||
    !isAtEnd(cursor)
  ) {
    return undefined;
  }
  return rawSignature;
}

function verifySessionBindBody(
  body: Buffer,
  pinnedHostKeyBlob: Uint8Array,
  pinnedHostKeyObject: KeyObject,
): Uint8Array | undefined {
  const cursor: Cursor = { buffer: body, offset: 0 };
  const extensionName = readSshUtf8(cursor);
  const hostKeyBlob = readSshBytes(cursor);
  const sessionId = readSshBytes(cursor);
  const signatureBlob = readSshBytes(cursor);
  const isForwarding = readUint8(cursor);
  if (
    extensionName !== sessionBindExtension ||
    hostKeyBlob === undefined ||
    sessionId === undefined ||
    sessionId.length === 0 ||
    signatureBlob === undefined ||
    isForwarding !== 0 ||
    !isAtEnd(cursor)
  ) {
    return undefined;
  }
  if (Buffer.compare(hostKeyBlob, pinnedHostKeyBlob) !== 0) {
    return undefined;
  }
  const rawSignature = parseEd25519SignatureBlob(signatureBlob);
  if (rawSignature === undefined) return undefined;
  try {
    const valid = verify(null, sessionId, pinnedHostKeyObject, rawSignature);
    return valid ? new Uint8Array(sessionId) : undefined;
  } catch {
    return undefined;
  }
}

function verifyUserauthMethodPayload(
  cursor: Cursor,
  method: string,
  clientPublicKeyBlob: Uint8Array,
  pinnedHostKeyBlob: Uint8Array,
): boolean {
  const hasSignature = readUint8(cursor);
  const algorithm = readSshUtf8(cursor);
  const clientKeyBlob = readSshBytes(cursor);
  if (
    hasSignature !== 1 ||
    algorithm !== ed25519Algorithm ||
    clientKeyBlob === undefined ||
    Buffer.compare(clientKeyBlob, clientPublicKeyBlob) !== 0
  ) {
    return false;
  }
  if (method === publickeyMethod) {
    return isAtEnd(cursor);
  }
  if (method === publickeyHostboundMethod) {
    const serverHostKeyBlob = readSshBytes(cursor);
    return (
      serverHostKeyBlob !== undefined &&
      Buffer.compare(serverHostKeyBlob, pinnedHostKeyBlob) === 0 &&
      isAtEnd(cursor)
    );
  }
  return false;
}

function verifyUserauthPayload(
  data: Buffer,
  expectedSessionId: Uint8Array,
  expectedUser: string,
  clientPublicKeyBlob: Uint8Array,
  pinnedHostKeyBlob: Uint8Array,
): boolean {
  const cursor: Cursor = { buffer: data, offset: 0 };
  const sessionId = readSshBytes(cursor);
  const messageType = readUint8(cursor);
  const user = readSshUtf8(cursor);
  const service = readSshUtf8(cursor);
  const method = readSshUtf8(cursor);
  if (
    sessionId === undefined ||
    Buffer.compare(sessionId, expectedSessionId) !== 0 ||
    messageType !== sshMsgUserauthRequest ||
    user !== expectedUser ||
    service !== sshConnectionService ||
    method === undefined
  ) {
    return false;
  }
  return verifyUserauthMethodPayload(
    cursor,
    method,
    clientPublicKeyBlob,
    pinnedHostKeyBlob,
  );
}

function parseSignRequestBody(
  body: Buffer,
): { readonly keyBlob: Buffer; readonly data: Buffer } | undefined {
  const cursor: Cursor = { buffer: body, offset: 0 };
  const keyBlob = readSshBytes(cursor);
  const data = readSshBytes(cursor);
  const flags = readUint32(cursor);
  if (
    keyBlob === undefined ||
    data === undefined ||
    flags !== 0 ||
    !isAtEnd(cursor)
  ) {
    return undefined;
  }
  return { keyBlob, data };
}

function buildSignResponseReply(data: Buffer, privateKey: KeyObject): Buffer {
  const rawSignature = sign(null, data, privateKey);
  const signatureBlob = Buffer.concat([
    encodeSshText(ed25519Algorithm),
    encodeSshBytes(rawSignature),
  ]);
  return frameAgentReply(
    Buffer.concat([
      Buffer.from([sshAgentSignResponse]),
      encodeSshBytes(signatureBlob),
    ]),
  );
}

export function runSigningSocketRequest(
  frame: Buffer,
  connection: { bind: ConnectionBindState },
  state: SigningSocketRequestState,
  context: SigningSocketRequestContext,
): Buffer {
  const opcode = frame[0];
  const body = frame.subarray(1);
  if (opcode === sshAgentRequestIdentities) {
    if (body.length !== 0) {
      return buildFailureReply();
    }
    return buildIdentitiesReply(context.publicKeyBlob);
  }
  if (opcode === sshAgentExtension) {
    if (connection.bind.kind !== "unbound") {
      state.boundRejected += 1;
      return buildFailureReply();
    }
    const sessionId = verifySessionBindBody(
      body,
      context.pinnedHostKeyBlob,
      context.pinnedHostKeyObject,
    );
    if (sessionId === undefined) {
      state.boundRejected += 1;
      return buildFailureReply();
    }
    connection.bind = { kind: "bound", sessionId };
    state.boundOk += 1;
    return buildSuccessReply();
  }
  if (opcode === sshAgentSignRequest) {
    const parsed = parseSignRequestBody(body);
    if (
      state.signCount >= maxSignatures ||
      connection.bind.kind !== "bound" ||
      parsed === undefined ||
      Buffer.compare(parsed.keyBlob, context.publicKeyBlob) !== 0 ||
      !verifyUserauthPayload(
        parsed.data,
        connection.bind.sessionId,
        context.user,
        context.publicKeyBlob,
        context.pinnedHostKeyBlob,
      )
    ) {
      state.signRejected += 1;
      return buildFailureReply();
    }
    state.signCount += 1;
    return buildSignResponseReply(parsed.data, context.privateKey);
  }
  return buildFailureReply();
}
