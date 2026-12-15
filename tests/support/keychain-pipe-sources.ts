export const childProbeSource = `import { readSync, writeSync } from "node:fs";

function readExact(fd: number, length: number): Buffer | null {
  const out = Buffer.alloc(length);
  let offset = 0;
  while (offset < length) {
    let chunk = 0;
    try {
      chunk = readSync(fd, out, offset, length - offset, null);
    } catch {
      return null;
    }
    if (chunk === 0) return null;
    offset += chunk;
  }
  return out;
}

function encodeRequest(op: number, service: string, account: string): Buffer {
  const svc = Buffer.from(service, "utf8");
  const acct = Buffer.from(account, "utf8");
  const payload = Buffer.alloc(4 + svc.length + acct.length);
  payload.writeUInt16BE(svc.length, 0);
  svc.copy(payload, 2);
  payload.writeUInt16BE(acct.length, 2 + svc.length);
  acct.copy(payload, 4 + svc.length);
  const frame = Buffer.alloc(5 + payload.length);
  frame.writeUInt8(op, 0);
  frame.writeUInt32BE(payload.length, 1);
  payload.copy(frame, 5);
  return frame;
}

const args = process.argv.slice(2);
const mode = args[0] ?? "info";

if (mode === "stdio-exit") {
  process.stdout.write("RAW_STDOUT_OK\\n");
  process.stderr.write("RAW_STDERR_OK\\n");
  process.exit(42);
}

if (mode === "sleep-sigterm") {
  process.once("SIGTERM", () => {
    process.stderr.write("CHILD_GOT_SIGTERM\\n");
    process.kill(process.pid, "SIGTERM");
  });
  process.stdout.write("READY\\n");
  await new Promise((resolve) => setTimeout(resolve, 10_000));
  process.exit(0);
}

if (mode === "sleep-sigint") {
  process.on("SIGINT", () => {
    process.stderr.write("CHILD_GOT_SIGINT\\n");
    process.exit(17);
  });
  process.stdout.write("READY\\n");
  await new Promise((resolve) => setTimeout(resolve, 10_000));
  process.exit(0);
}

if (mode === "exec" && args[1] === "pipe-malformed-oversized") {
  const greeting = readExact(3, 8)?.toString("utf8") ?? null;
  const header = Buffer.alloc(5);
  header.writeUInt8(1, 0);
  header.writeUInt32BE(2048, 1);
  let closed = false;
  try {
    writeSync(3, header);
    closed = readExact(3, 5) === null;
  } catch {
    closed = true;
  }
  console.log(JSON.stringify({ greeting, closed }));
  process.exit(0);
}

if (mode === "exec" && args[1] === "pipe-malformed-utf8") {
  const greeting = readExact(3, 8)?.toString("utf8") ?? null;
  const payload = Buffer.from([0x00, 0x02, 0xc0, 0xaf, 0x00, 0x01, 0x61]);
  const frame = Buffer.alloc(5 + payload.length);
  frame.writeUInt8(1, 0);
  frame.writeUInt32BE(payload.length, 1);
  payload.copy(frame, 5);
  let closed = false;
  try {
    writeSync(3, frame);
    closed = readExact(3, 5) === null;
  } catch {
    closed = true;
  }
  console.log(JSON.stringify({ greeting, closed }));
  process.exit(0);
}

const isPipeRead =
  (mode === "exec" && args[1] === "pipe-read") ||
  (mode === "service" && args[1] === "launch" && args[2] === "pipe-read");
if (isPipeRead) {
  const offset = mode === "service" ? 3 : 2;
  const service = args[offset] ?? "";
  const account = args[offset + 1] ?? "";
  const greeting = readExact(3, 8)?.toString("utf8") ?? null;
  let tag = -1;
  let body: string | null = "";
  let readsSucceeded = 0;
  for (let index = 0; index < 8; index += 1) {
    writeSync(3, encodeRequest(1, service, account));
    const header = readExact(3, 5);
    if (header === null) break;
    tag = header.readUInt8(0);
    const len = header.readUInt32BE(1);
    body = len > 0 ? readExact(3, len)?.toString("utf8") ?? null : "";
    if (tag !== 0 || body === null) break;
    readsSucceeded += 1;
  }
  let ninthClosed = false;
  try {
    writeSync(3, encodeRequest(1, service, account));
    ninthClosed = readExact(3, 5) === null;
  } catch {
    ninthClosed = true;
  }
  console.log(
    JSON.stringify({
      greeting,
      tag,
      body,
      readsSucceeded,
      ninthClosed,
      envCount: Object.keys(process.env).length,
    }),
  );
  process.exit(0);
}

const isPipeReadRefused =
  (mode === "check" && args[1] === "pipe-read-refused") ||
  (mode === "service" &&
    (args[1] === "plan" || args[1] === "status" || args[1] === "install") &&
    args[2] === "pipe-read-refused");
if (isPipeReadRefused) {
  const offset = mode === "service" ? 3 : 2;
  const service = args[offset] ?? "";
  const account = args[offset + 1] ?? "";
  const greeting = readExact(3, 8)?.toString("utf8") ?? null;
  writeSync(3, encodeRequest(2, service, account));
  const probeHeader = readExact(3, 5);
  const probeTag = probeHeader === null ? -1 : probeHeader.readUInt8(0);
  const probeLen = probeHeader === null ? -1 : probeHeader.readUInt32BE(1);
  let readClosed = false;
  try {
    writeSync(3, encodeRequest(1, service, account));
    readClosed = readExact(3, 5) === null;
  } catch {
    readClosed = true;
  }
  console.log(JSON.stringify({ greeting, probeTag, probeLen, readClosed }));
  process.exit(0);
}

if (mode === "check" && args[1] === "pipe-probe") {
  const service = args[2] ?? "";
  const account = args[3] ?? "";
  const greeting = readExact(3, 8)?.toString("utf8") ?? null;
  writeSync(3, encodeRequest(2, service, account));
  const header = readExact(3, 5);
  const tag = header === null ? -1 : header.readUInt8(0);
  const len = header === null ? -1 : header.readUInt32BE(1);
  console.log(JSON.stringify({ greeting, tag, len }));
  process.exit(0);
}

if (mode === "check" && args[1] === "pipe-probe-idle") {
  const service = args[2] ?? "";
  const account = args[3] ?? "";
  const delayMs = Number(args[4] ?? "350");
  const greeting = readExact(3, 8)?.toString("utf8") ?? null;
  writeSync(3, encodeRequest(2, service, account));
  const first = readExact(3, 5);
  await new Promise((resolve) => setTimeout(resolve, delayMs));
  writeSync(3, encodeRequest(2, service, account));
  const second = readExact(3, 5);
  console.log(JSON.stringify({
    greeting,
    first: first === null ? null : { tag: first.readUInt8(0), len: first.readUInt32BE(1) },
    second: second === null ? null : { tag: second.readUInt8(0), len: second.readUInt32BE(1) },
  }));
  process.exit(0);
}

console.log(JSON.stringify({
  envCount: Object.keys(process.env).length,
  envKeys: Object.keys(process.env),
  argv: args,
}));
`;
