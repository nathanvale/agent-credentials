import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { dirname, join } from "node:path";
import {
  readSshHost,
  readSshHostKey,
  readSshHostService,
  readSshUser,
} from "../src/shared/secret-references.ts";
import { startSshSigningSocket } from "../src/ssh/signing-socket.ts";
import { readSshKey } from "../src/ssh/ssh-key.ts";
import { buildSshCommandArgv } from "../src/ssh/ssh-run.ts";

const usage =
  "Usage: verify-linux-ssh-socket.ts serve <stateFolder> <socketRoot> <privateKeyFile> <hostKeyFile> <port> <user> <socketGid> | connect <socketPath> | leak-needles <privateKeyFile>";

function fail(cause: string): never {
  throw new Error(
    `${cause} Repair: invoke this helper through scripts/verify-linux-ssh-socket.sh.`,
  );
}

function checkArgumentCount(
  mode: string,
  args: readonly string[],
  expected: number,
): void {
  if (args.length !== expected) {
    fail(
      `The ${mode} mode takes exactly ${String(expected)} positional arguments and got ${String(args.length)}. ${usage}`,
    );
  }
}

function readOnlyArgument(mode: string, args: readonly string[]): string {
  checkArgumentCount(mode, args, 1);
  return args[0] ?? fail(usage);
}

function writeAtomic(target: string, content: string): void {
  const staged = `${target}.tmp`;
  writeFileSync(staged, content, { mode: 0o644 });
  renameSync(staged, target);
}

export function readNonNegativeInteger(
  raw: string | undefined,
  name: string,
): number {
  const value = Number.parseInt(raw ?? "", 10);
  if (!Number.isSafeInteger(value) || value < 0 || String(value) !== raw) {
    fail(`The ${name} argument is not a non-negative integer.`);
  }
  return value;
}

function readPositiveInteger(raw: string | undefined, name: string): number {
  const value = Number.parseInt(raw ?? "", 10);
  if (!Number.isSafeInteger(value) || value <= 0 || String(value) !== raw) {
    fail(`The ${name} argument is not a positive integer.`);
  }
  return value;
}

function readPinnedHostKey(hostKeyFile: string) {
  const fields = readFileSync(hostKeyFile, "utf8").trim().split(/\s+/);
  const hostKey = readSshHostKey(`${fields[0] ?? ""} ${fields[1] ?? ""}`);
  return hostKey ?? fail("The pinned host key file is not an Ed25519 key.");
}

async function serve(args: readonly string[]): Promise<void> {
  checkArgumentCount("serve", args, 7);
  const [stateFolder, socketRoot, privateKeyFile, hostKeyFile] = args;
  if (
    stateFolder === undefined ||
    socketRoot === undefined ||
    privateKeyFile === undefined ||
    hostKeyFile === undefined
  ) {
    fail(usage);
  }
  const host = readSshHost("127.0.0.1");
  const port = readSshHostService(readPositiveInteger(args[4], "port"));
  const user = readSshUser(args[5] ?? "");
  const socketGid = readNonNegativeInteger(args[6], "socketGid");
  if (host === undefined || port === undefined || user === undefined) {
    fail("The host, port, or user argument is not valid.");
  }
  const parsedKey = readSshKey(readFileSync(privateKeyFile, "utf8"));
  if (!parsedKey.ok) {
    fail(`The client private key could not be parsed (${parsedKey.reason}).`);
  }
  const signingSocket = await startSshSigningSocket({
    privateKey: parsedKey.privateKey,
    publicKeyBlob: parsedKey.publicKeyBlob,
    host,
    port,
    user,
    hostKey: readPinnedHostKey(hostKeyFile),
    socketRoot,
    socketDirMode: 0o2710,
    socketMode: 0o660,
    knownHostsMode: 0o640,
    socketGid,
  });
  const socketFolder = dirname(signingSocket.socketPath.value);
  const lockedArgv = buildSshCommandArgv(
    { host, port, user },
    signingSocket.knownHostsPath,
    ["proof"],
  );

  const onStats = (): void => {
    writeAtomic(
      join(stateFolder, "stats"),
      Object.entries(signingSocket.stats())
        .map(([name, count]) => `${name}=${String(count)}\n`)
        .join(""),
    );
  };
  const onStop = (): void => {
    process.off("SIGUSR1", onStats);
    process.off("SIGTERM", onStop);
    void signingSocket.close().then(() => {
      writeAtomic(
        join(stateFolder, "closed"),
        `folderRemoved=${String(!existsSync(socketFolder))}\n`,
      );
      process.exitCode = 0;
    });
  };
  process.on("SIGUSR1", onStats);
  process.on("SIGTERM", onStop);

  writeAtomic(join(stateFolder, "argv"), `${lockedArgv.join("\n")}\n`);
  writeAtomic(
    join(stateFolder, "known-hosts"),
    signingSocket.knownHostsPath.value,
  );
  writeAtomic(join(stateFolder, "socket"), signingSocket.socketPath.value);
}

export function connectProbe(socketPath: string): Promise<string> {
  return new Promise((resolve) => {
    const socket = createConnection(socketPath);
    const report = (outcome: string): void => {
      socket.destroy();
      resolve(`connect=${outcome}`);
    };
    socket.once("connect", () => {
      report("ok");
    });
    socket.once("error", (error) => {
      report(String(Reflect.get(error, "code")));
    });
  });
}

export function readLeakNeedles(pem: string): {
  readonly seedHex: string;
  readonly keyLine: string;
} {
  const parsedKey = readSshKey(pem);
  if (!parsedKey.ok) {
    fail(`The client private key could not be parsed (${parsedKey.reason}).`);
  }
  const seed = Buffer.from(
    parsedKey.privateKey.export({ format: "jwk" }).d ?? "",
    "base64url",
  );
  const bodyLines = pem
    .split(/\r?\n/u)
    .filter((line) => line.length > 0 && !line.startsWith("-----"));
  const seedOffset = Buffer.from(bodyLines.join(""), "base64").indexOf(seed);
  if (seed.length !== 32 || seedOffset < 0) {
    fail("The client private key file does not hold a 32-byte Ed25519 seed.");
  }
  const seedMiddleCharacter = Math.floor(((seedOffset + 16) * 4) / 3);
  let lineEnd = 0;
  const keyLine = bodyLines.find((line) => {
    lineEnd += line.length;
    return seedMiddleCharacter < lineEnd;
  });
  if (keyLine === undefined || keyLine.length < 40) {
    fail("The client private key file has no line that holds seed bytes.");
  }
  return { seedHex: seed.toString("hex"), keyLine };
}

if (import.meta.main) {
  const [mode, ...rest] = process.argv.slice(2);
  switch (mode) {
    case "serve":
      await serve(rest);
      break;
    case "connect":
      process.stdout.write(
        `${await connectProbe(readOnlyArgument("connect", rest))}\n`,
      );
      break;
    case "leak-needles": {
      const needles = readLeakNeedles(
        readFileSync(readOnlyArgument("leak-needles", rest), "utf8"),
      );
      process.stdout.write(`${needles.seedHex}\n${needles.keyLine}\n`);
      break;
    }
    default:
      fail(usage);
  }
}
