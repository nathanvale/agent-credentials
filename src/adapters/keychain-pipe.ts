import { closeSync, fstatSync, read, write } from "node:fs";
import {
  closeKeychainPipe,
  recordKeychainPipeClose,
} from "../shared/credential-adapter.ts";

const keychainPipeFd = 3;
const keychainPipeGreeting = Buffer.from("ACLP0001", "ascii");
const keychainPipeGreetingLength = 8;
const keychainPipeHeaderLength = 5;
const keychainPipeCallerLimit = 1_024;
const keychainPipeOutputLimit = 65_536;
const defaultGreetingTimeoutMilliseconds = 500;
const retryDelayMilliseconds = 5;

const keychainPipeOpRead = 0x01;
const keychainPipeOpReadiness = 0x02;

const keychainPipeTagReady = 0x00;
const keychainPipeTagMissing = 0x01;
const keychainPipeTagUnavailable = 0x02;

const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

type KeychainPipeSecretRead =
  | { readonly kind: "secret"; readonly value: string }
  | { readonly kind: "missing" }
  | { readonly kind: "unavailable"; readonly reason: string };

type KeychainPipeReadiness =
  | { readonly kind: "ready" }
  | { readonly kind: "missing" }
  | { readonly kind: "unavailable"; readonly reason: string };

type KeychainPipeRequest = {
  readonly service: string;
  readonly account: string;
  readonly timeoutMilliseconds: number;
};

type KeychainPipeReadRequest = KeychainPipeRequest & {
  readonly maxBytes: number;
};

type FdTransfer = (
  fd: number,
  buffer: Uint8Array,
  offset: number,
  length: number,
) => Promise<number>;

type KeychainPipeSeam = {
  readonly platform?: NodeJS.Platform;
  readonly fd?: number;
  readonly greetingTimeoutMilliseconds?: number;
  readonly now?: () => number;
  readonly isSocketFd?: (fd: number) => boolean;
  readonly readFd?: FdTransfer;
  readonly writeFd?: FdTransfer;
  readonly closeFd?: (fd: number) => void;
};

export type KeychainPipe = {
  readonly adopt: () => Promise<boolean>;
  readonly readSecret: (
    input: KeychainPipeReadRequest,
  ) => Promise<KeychainPipeSecretRead>;
  readonly probeSecret: (
    input: KeychainPipeRequest,
  ) => Promise<KeychainPipeReadiness>;
  readonly handOff: (
    input: KeychainPipeExchange,
  ) => Promise<KeychainPipeResponse>;
  readonly close: () => void;
  readonly isAdopted: () => boolean;
};

type PipeState = "uninitialized" | "adopted" | "rejected" | "closed";

type ExactReadResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: string };

type PipeStep =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string };

type KeychainPipeExchange = {
  readonly frame: Uint8Array;
  readonly timeoutMilliseconds: number;
  readonly maxBodyBytes: number;
  readonly bodyTag: number;
  readonly emptyTags: readonly number[];
};

type KeychainPipeResponse =
  | { readonly kind: "ok"; readonly tag: number; readonly body: Uint8Array }
  | { readonly kind: "unavailable"; readonly reason: string };

function isRetryableError(error: unknown): boolean {
  if (
    typeof error !== "object" ||
    error === null ||
    !Object.hasOwn(error, "code")
  ) {
    return false;
  }
  const code: unknown = Reflect.get(error, "code");
  return code === "EAGAIN" || code === "EWOULDBLOCK" || code === "EINTR";
}

function defaultIsSocketFd(fd: number): boolean {
  try {
    return fstatSync(fd).isSocket();
  } catch {
    return false;
  }
}

const defaultReadFd: FdTransfer = (fd, buffer, offset, length) =>
  new Promise<number>((resolve, reject) => {
    read(fd, buffer, offset, length, null, (error, bytesRead) => {
      if (error !== null) {
        reject(error);
        return;
      }
      resolve(bytesRead);
    });
  });

const defaultWriteFd: FdTransfer = (fd, buffer, offset, length) =>
  new Promise<number>((resolve, reject) => {
    write(fd, buffer, offset, length, null, (error, bytesWritten) => {
      if (error !== null) {
        reject(error);
        return;
      }
      resolve(bytesWritten);
    });
  });

function defaultCloseFd(fd: number): void {
  try {
    closeSync(fd);
  } catch {
    return;
  }
}

function sleep(milliseconds: number): Promise<void> {
  return new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, milliseconds);
    timer.unref();
  });
}

async function raceWithDeadline<T>(
  operation: Promise<T>,
  remainingMilliseconds: number,
): Promise<
  | { readonly kind: "resolved"; readonly value: T }
  | { readonly kind: "timed-out" }
  | { readonly kind: "failed"; readonly error: unknown }
> {
  if (remainingMilliseconds <= 0) return { kind: "timed-out" };
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await new Promise((resolve) => {
      let settled = false;
      timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        resolve({ kind: "timed-out" });
      }, remainingMilliseconds);
      timer.unref();
      void operation.then(
        (value) => {
          if (settled) return;
          settled = true;
          resolve({ kind: "resolved", value });
        },
        (error: unknown) => {
          if (settled) return;
          settled = true;
          resolve({ kind: "failed", error });
        },
      );
    });
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function encodeRequestFrame(
  op: number,
  service: string,
  account: string,
): Uint8Array | undefined {
  const serviceBytes = Buffer.from(service, "utf8");
  const accountBytes = Buffer.from(account, "utf8");
  if (
    serviceBytes.length === 0 ||
    accountBytes.length === 0 ||
    serviceBytes.includes(0) ||
    accountBytes.includes(0)
  ) {
    return undefined;
  }
  const payloadLength = 4 + serviceBytes.length + accountBytes.length;
  if (payloadLength > keychainPipeCallerLimit) return undefined;
  const frame = Buffer.allocUnsafe(keychainPipeHeaderLength + payloadLength);
  frame.writeUInt8(op, 0);
  frame.writeUInt32BE(payloadLength, 1);
  frame.writeUInt16BE(serviceBytes.length, 5);
  serviceBytes.copy(frame, 7);
  frame.writeUInt16BE(accountBytes.length, 7 + serviceBytes.length);
  accountBytes.copy(frame, 9 + serviceBytes.length);
  return frame;
}

function requestOf(
  op: number,
  input: KeychainPipeRequest,
): Omit<KeychainPipeExchange, "maxBodyBytes"> | undefined {
  const frame = encodeRequestFrame(op, input.service, input.account);
  if (frame === undefined) return undefined;
  return {
    frame,
    timeoutMilliseconds: input.timeoutMilliseconds,
    bodyTag: keychainPipeTagReady,
    emptyTags: [keychainPipeTagMissing, keychainPipeTagUnavailable],
  };
}

const invalidRequest = {
  kind: "unavailable",
  reason: "keychain-pipe-invalid-request",
} as const;

function matchesGreeting(bytes: Uint8Array): boolean {
  if (bytes.length !== keychainPipeGreetingLength) return false;
  for (let index = 0; index < keychainPipeGreetingLength; index += 1) {
    if (bytes[index] !== keychainPipeGreeting[index]) return false;
  }
  return true;
}

export function buildKeychainPipe(seam: KeychainPipeSeam = {}): KeychainPipe {
  const platform = seam.platform ?? process.platform;
  const fd = seam.fd ?? keychainPipeFd;
  const greetingTimeoutMilliseconds =
    seam.greetingTimeoutMilliseconds ?? defaultGreetingTimeoutMilliseconds;
  const now = seam.now ?? ((): number => performance.now());
  const isSocketFd = seam.isSocketFd ?? defaultIsSocketFd;
  const readFd = seam.readFd ?? defaultReadFd;
  const writeFd = seam.writeFd ?? defaultWriteFd;
  const closeFd = seam.closeFd ?? defaultCloseFd;

  let state: PipeState = "uninitialized";
  let closeRequested = false;
  let queue: Promise<void> = Promise.resolve();

  const closeAdoptedPipe = (): void => {
    closeRequested = true;
    if (state !== "adopted") return;
    state = "closed";
    closeFd(fd);
  };

  const transferAll = async (
    totalLength: number,
    deadlineMs: number,
    step: (offset: number, remainingLength: number) => Promise<number>,
  ): Promise<PipeStep> => {
    let offset = 0;
    while (offset < totalLength) {
      const remaining = Math.floor(deadlineMs - now());
      if (remaining <= 0) {
        return { ok: false, reason: "keychain-pipe-timeout" };
      }
      const outcome = await raceWithDeadline(
        step(offset, totalLength - offset),
        remaining,
      );
      if (outcome.kind === "timed-out") {
        return { ok: false, reason: "keychain-pipe-timeout" };
      }
      if (outcome.kind === "failed") {
        if (isRetryableError(outcome.error)) {
          await sleep(Math.min(retryDelayMilliseconds, remaining));
          continue;
        }
        return { ok: false, reason: "keychain-pipe-unavailable" };
      }
      if (outcome.value <= 0) {
        return { ok: false, reason: "keychain-pipe-closed" };
      }
      offset += outcome.value;
    }
    return { ok: true };
  };

  const readExact = async (
    length: number,
    deadlineMs: number,
  ): Promise<ExactReadResult> => {
    const out = new Uint8Array(length);
    const done = await transferAll(length, deadlineMs, (offset, remaining) =>
      readFd(fd, out, offset, remaining),
    );
    return done.ok ? { ok: true, bytes: out } : done;
  };

  const writeAll = (frame: Uint8Array, deadlineMs: number): Promise<PipeStep> =>
    transferAll(frame.length, deadlineMs, (offset, remaining) =>
      writeFd(fd, frame, offset, remaining),
    );

  const ensureAdopted = async (
    timeoutMilliseconds: number,
  ): Promise<PipeStep> => {
    if (state === "adopted") return { ok: true };
    if (state === "closed" || closeRequested) {
      state = "closed";
      return { ok: false, reason: "keychain-pipe-closed" };
    }
    if (state === "rejected") {
      return { ok: false, reason: "keychain-pipe-unavailable" };
    }
    if (platform !== "darwin" || !isSocketFd(fd)) {
      state = "rejected";
      return { ok: false, reason: "keychain-pipe-unavailable" };
    }
    const greetingLimitMilliseconds = Math.min(
      greetingTimeoutMilliseconds,
      Math.max(1, timeoutMilliseconds),
    );
    const greeting = await readExact(
      keychainPipeGreetingLength,
      now() + greetingLimitMilliseconds,
    );
    if (!greeting.ok || !matchesGreeting(greeting.bytes)) {
      state = "rejected";
      return { ok: false, reason: "keychain-pipe-unavailable" };
    }
    if (closeRequested) {
      state = "closed";
      closeFd(fd);
      return { ok: false, reason: "keychain-pipe-closed" };
    }
    state = "adopted";
    return { ok: true };
  };

  const serialize = <T>(work: () => Promise<T>): Promise<T> => {
    const run = queue.then(work, work);
    queue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };

  const exchangeFrame = async (
    input: KeychainPipeExchange,
  ): Promise<KeychainPipeResponse> => {
    const frame = input.frame;
    const deadlineMs = now() + input.timeoutMilliseconds;
    const adopted = await ensureAdopted(input.timeoutMilliseconds);
    if (!adopted.ok) {
      return { kind: "unavailable", reason: adopted.reason };
    }
    const wrote = await writeAll(frame, deadlineMs);
    if (!wrote.ok) {
      closeAdoptedPipe();
      return { kind: "unavailable", reason: wrote.reason };
    }
    const header = await readExact(keychainPipeHeaderLength, deadlineMs);
    if (!header.ok) {
      closeAdoptedPipe();
      return { kind: "unavailable", reason: header.reason };
    }
    const headerView = new DataView(
      header.bytes.buffer,
      header.bytes.byteOffset,
      header.bytes.byteLength,
    );
    const tag = headerView.getUint8(0);
    const bodyLength = headerView.getUint32(1, false);
    if (input.emptyTags.includes(tag)) {
      if (bodyLength !== 0) {
        closeAdoptedPipe();
        return { kind: "unavailable", reason: "keychain-pipe-protocol-error" };
      }
      return { kind: "ok", tag, body: new Uint8Array(0) };
    }
    if (tag !== input.bodyTag) {
      closeAdoptedPipe();
      return { kind: "unavailable", reason: "keychain-pipe-protocol-error" };
    }
    if (bodyLength > keychainPipeOutputLimit) {
      closeAdoptedPipe();
      return { kind: "unavailable", reason: "keychain-pipe-oversized" };
    }
    if (bodyLength > input.maxBodyBytes) {
      const drained = await readExact(bodyLength, deadlineMs);
      if (!drained.ok) {
        closeAdoptedPipe();
      }
      return { kind: "unavailable", reason: "keychain-pipe-oversized" };
    }
    if (bodyLength === 0) {
      return { kind: "ok", tag, body: new Uint8Array(0) };
    }
    const body = await readExact(bodyLength, deadlineMs);
    if (!body.ok) {
      closeAdoptedPipe();
      return { kind: "unavailable", reason: body.reason };
    }
    return { kind: "ok", tag, body: body.bytes };
  };

  return {
    adopt: (): Promise<boolean> =>
      serialize(async (): Promise<boolean> => {
        const adopted = await ensureAdopted(greetingTimeoutMilliseconds);
        return adopted.ok;
      }),

    readSecret: (
      input: KeychainPipeReadRequest,
    ): Promise<KeychainPipeSecretRead> =>
      serialize(async (): Promise<KeychainPipeSecretRead> => {
        if (!Number.isSafeInteger(input.maxBytes) || input.maxBytes < 0) {
          return {
            kind: "unavailable",
            reason: "keychain-pipe-invalid-request",
          };
        }
        const effectiveMaxBytes = Math.min(
          input.maxBytes,
          keychainPipeOutputLimit,
        );
        const request = requestOf(keychainPipeOpRead, input);
        if (request === undefined) return invalidRequest;
        const response = await exchangeFrame({
          ...request,
          maxBodyBytes: effectiveMaxBytes,
        });
        if (response.kind === "unavailable") return response;
        if (response.tag === keychainPipeTagMissing) return { kind: "missing" };
        if (response.tag === keychainPipeTagUnavailable) {
          return { kind: "unavailable", reason: "keychain-unavailable" };
        }
        let decoded: string;
        try {
          decoded = utf8Decoder.decode(response.body);
        } catch {
          return { kind: "unavailable", reason: "keychain-pipe-invalid-utf8" };
        }
        if (Buffer.byteLength(decoded, "utf8") > effectiveMaxBytes) {
          return { kind: "unavailable", reason: "keychain-pipe-oversized" };
        }
        return { kind: "secret", value: decoded };
      }),

    probeSecret: (input: KeychainPipeRequest): Promise<KeychainPipeReadiness> =>
      serialize(async (): Promise<KeychainPipeReadiness> => {
        const request = requestOf(keychainPipeOpReadiness, input);
        if (request === undefined) return invalidRequest;
        const response = await exchangeFrame({ ...request, maxBodyBytes: 0 });
        if (response.kind === "unavailable") return response;
        if (response.tag === keychainPipeTagMissing) return { kind: "missing" };
        if (response.tag === keychainPipeTagUnavailable) {
          return { kind: "unavailable", reason: "keychain-unavailable" };
        }
        return { kind: "ready" };
      }),

    handOff: (input) => serialize(() => exchangeFrame(input)),
    close: closeAdoptedPipe,
    isAdopted: (): boolean => state === "adopted",
  };
}

let defaultPipe: KeychainPipe | undefined;

export function sharedKeychainPipe(): KeychainPipe {
  if (defaultPipe === undefined) {
    defaultPipe = buildKeychainPipe();
    recordKeychainPipeClose(() => {
      defaultPipe?.close();
    });
  }
  return defaultPipe;
}

export { closeKeychainPipe };
