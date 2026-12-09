import { type KeyObject, sign, verify } from "node:crypto";
import { readSshFields, type SshFieldSource } from "./ssh-fields.ts";

const sshAgentRequestIdentities = 11;
const sshAgentIdentitiesAnswer = 12;
const sshAgentSignRequest = 13;
const sshAgentSignResponse = 14;
const sshAgentExtension = 27;
const sshAgentFailure = 5;
const sshAgentSuccess = 6;
const mutatingAgentRequests: ReadonlySet<number> = new Set([
  17, 18, 19, 20, 21, 22, 23, 25, 26,
]);

const sessionBindExtension = "session-bind@openssh.com";
const ed25519Algorithm = "ssh-ed25519";
const sshConnectionService = "ssh-connection";
const publickeyMethod = "publickey";
const publickeyHostboundMethod = "publickey-hostbound-v00@openssh.com";
const sshMsgUserauthRequest = 50;
const ed25519SignatureBytes = 64;
const agentIdentityComment = "agent-credentials";
const maxSignatures = 1;

type ConnectionBindState =
  | { readonly kind: "unbound" }
  | { readonly kind: "bound"; readonly sessionId: Uint8Array };

type SigningSocketRequestState = {
  signCount: number;
  signRejected: number;
  boundOk: number;
  boundRejected: number;
  mutatingRejected: number;
};

type SigningSocketRequestContext = {
  readonly privateKey: KeyObject;
  readonly publicKeyBlob: Uint8Array;
  readonly user: string;
  readonly pinnedHostKeyBlob: Uint8Array;
  readonly pinnedHostKeyObject: KeyObject;
};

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
  const cursor = readSshFields(blob);
  const algorithm = cursor.text();
  const rawSignature = cursor.bytes();
  if (
    algorithm !== ed25519Algorithm ||
    rawSignature === undefined ||
    rawSignature.length !== ed25519SignatureBytes ||
    !cursor.finished()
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
  const cursor = readSshFields(body);
  const extensionName = cursor.text();
  const hostKeyBlob = cursor.bytes();
  const sessionId = cursor.bytes();
  const signatureBlob = cursor.bytes();
  const isForwarding = cursor.uint8();
  if (
    extensionName !== sessionBindExtension ||
    hostKeyBlob === undefined ||
    sessionId === undefined ||
    sessionId.length === 0 ||
    signatureBlob === undefined ||
    isForwarding !== 0 ||
    !cursor.finished()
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
  cursor: SshFieldSource,
  method: string,
  clientPublicKeyBlob: Uint8Array,
  pinnedHostKeyBlob: Uint8Array,
): boolean {
  const hasSignature = cursor.uint8();
  const algorithm = cursor.text();
  const clientKeyBlob = cursor.bytes();
  if (
    hasSignature !== 1 ||
    algorithm !== ed25519Algorithm ||
    clientKeyBlob === undefined ||
    Buffer.compare(clientKeyBlob, clientPublicKeyBlob) !== 0
  ) {
    return false;
  }
  if (method === publickeyMethod) {
    return cursor.finished();
  }
  if (method === publickeyHostboundMethod) {
    const serverHostKeyBlob = cursor.bytes();
    return (
      serverHostKeyBlob !== undefined &&
      Buffer.compare(serverHostKeyBlob, pinnedHostKeyBlob) === 0 &&
      cursor.finished()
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
  const cursor = readSshFields(data);
  const sessionId = cursor.bytes();
  const messageType = cursor.uint8();
  const user = cursor.text();
  const service = cursor.text();
  const method = cursor.text();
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
  const cursor = readSshFields(body);
  const keyBlob = cursor.bytes();
  const data = cursor.bytes();
  const flags = cursor.uint32();
  if (
    keyBlob === undefined ||
    data === undefined ||
    flags !== 0 ||
    !cursor.finished()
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
  if (opcode === undefined) {
    return buildFailureReply();
  }
  if (mutatingAgentRequests.has(opcode)) {
    state.mutatingRejected += 1;
    return buildFailureReply();
  }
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
