import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { userInfo } from "node:os";
import { dirname, join } from "node:path";
import {
  connectProbe,
  readLeakNeedles,
  readNonNegativeInteger,
} from "../../scripts/verify-linux-ssh-socket.ts";
import { readSshKey } from "../../src/ssh/ssh-key.ts";
import { waitForFile } from "../support/live-playground-fixtures.ts";
import { readPrivateKeySeedTail } from "../support/ssh-git-fixtures.ts";
import { generateEd25519Pair } from "../support/ssh-loopback-fixtures.ts";
import { testFolder } from "../support/test-folder.ts";

const repositoryRoot = join(import.meta.dir, "..", "..");
const harnessPath = join(
  repositoryRoot,
  "scripts",
  "verify-linux-ssh-socket.sh",
);
const setupPath = join(
  repositoryRoot,
  "scripts",
  "verify-linux-ssh-socket-setup.sh",
);
const helperPath = join(
  repositoryRoot,
  "scripts",
  "verify-linux-ssh-socket.ts",
);

describe("spec 5 check 5: Linux three-UID Signing socket harness", () => {
  test("verify-linux-ssh-socket.sh passes bash -n, handles its flags, and refuses unknown input with a Repair", () => {
    const stat = statSync(harnessPath);
    expect(stat.isFile()).toBe(true);
    expect((stat.mode & 0o111) !== 0).toBe(true);
    expect(statSync(helperPath).isFile()).toBe(true);

    for (const shellPath of [harnessPath, setupPath]) {
      const syntax = spawnSync("bash", ["-n", shellPath], { encoding: "utf8" });
      expect(syntax.status).toBe(0);
      expect(syntax.stderr).toBe("");
    }
    const setupAlone = spawnSync("bash", [setupPath], { encoding: "utf8" });
    expect(setupAlone.status).toBe(1);
    expect(setupAlone.stderr).toContain("Repair:");

    const helpRun = spawnSync(harnessPath, ["--help"], { encoding: "utf8" });
    expect(helpRun.status).toBe(0);
    expect(helpRun.stdout).toContain("Usage:");
    expect(helpRun.stdout).toContain("--image");
    expect(helpRun.stdout).toContain("--in-container");

    for (const args of [["--bogus-flag"], ["--image", "--in-container"]]) {
      const refused = spawnSync(harnessPath, args, { encoding: "utf8" });
      expect(refused.status).toBe(1);
      expect(refused.stderr).toContain("Repair:");
    }

    const hostRun = spawnSync(harnessPath, ["--in-container"], {
      encoding: "utf8",
      env: { PATH: process.env.PATH ?? "" },
    });
    expect(hostRun.status).toBe(1);
    expect(hostRun.stderr).toContain(
      existsSync(join("/", ".dockerenv"))
        ? "VERIFY_LINUX_SSH_RUN is not set"
        : "Not in container",
    );
  });

  test("the harness and helper hold no personal paths, usernames, 1Password references, or dashes that lint refuses", () => {
    const combined = [harnessPath, setupPath, helperPath]
      .map((filePath) => readFileSync(filePath, "utf8"))
      .join("\n");

    const documentedAccounts = ["cred-runner", "cred-broker", "agent", "root"];
    const hostedCheckAccount = {
      username: "runner",
      homedir: join("/", "home", "runner"),
    };
    for (const { username, homedir } of [userInfo(), hostedCheckAccount]) {
      const personalNames = [username].filter(
        (name) => !documentedAccounts.some((account) => account.includes(name)),
      );
      for (const personalName of personalNames) {
        expect(combined).not.toContain(personalName);
      }
      expect(combined).not.toContain(homedir);
      expect(combined).not.toContain(join("/", "Users", username));
      expect(combined).not.toMatch(
        new RegExp(
          `${RegExp.escape(join("/", "home", username))}(?![A-Za-z0-9._-])`,
          "u",
        ),
      );
    }
    expect(combined).not.toMatch(/\/Users\/|\/home\/(?!cred-runner)/u);
    expect(combined).not.toContain("op://");
    expect(combined).not.toMatch(
      /(?<![A-Za-z0-9+/_-])[a-z2-7]{26}(?![A-Za-z0-9+/=_-])/u,
    );
    expect(combined).not.toMatch(/[–—]/u);
    expect(combined).not.toContain("BEGIN OPENSSH PRIVATE KEY");
  });

  test("the harness carries every Check 5 proof, its negative control, and the three-UID mode options", () => {
    const content = `${readFileSync(harnessPath, "utf8")}\n${readFileSync(setupPath, "utf8")}`;
    const helper = readFileSync(helperPath, "utf8");

    for (const required of [
      "#!/usr/bin/env bash",
      "set -euo pipefail",
      "VERIFY_LINUX_SSH_IMAGE:-contract3-linux:ubuntu24.04-bun1.4.4",
      "docker run --rm --user 0:0",
      "VERIFY_LINUX_SSH_RUN",
      "openssh-server",
      'BROKER_ID="2001"',
      'RUNNER_ID="2002"',
      'RUNNER_HOME="/home/cred-runner"',
      "${RUNNER_HOME}/.ssh/config",
      "ProxyCommand",
      "HOME=/nonexistent",
      "poisonMarkerExists=true",
      "poisonMarkerExists=false",
      '"${locked_argv[@]:2}"',
      "Permission denied",
      "connect=EACCES",
      "connect=ok",
      "GATE_OK",
      "boundRejected",
      "signCount",
      "CapEff",
      "2710 ${BROKER_ID} ${RUNNER_ID}",
      "660 ${BROKER_ID} ${RUNNER_ID}",
      "640 ${BROKER_ID} ${RUNNER_ID}",
      "folderRemoved=true",
      "Proof 1",
      "Proof 2",
      "Proof 3",
      "Proof 4",
      "Proof 5",
      "restrict,command=",
      "trap 'cleanup_container $?' EXIT",
    ]) {
      expect(content).toContain(required);
    }
    for (const required of [
      "socketDirMode: 0o2710",
      "socketMode: 0o660",
      "knownHostsMode: 0o640",
      "socketGid",
      "buildSshCommandArgv",
      "startSshSigningSocket",
    ]) {
      expect(helper).toContain(required);
    }
  });

  test("the leak scan needles hold real private key bytes: sshd private host keys stay outside the scanned public folder, and the scanner proves itself on a planted probe", () => {
    const harness = readFileSync(harnessPath, "utf8");
    const setup = readFileSync(setupPath, "utf8");

    for (const required of [
      'dir="${WORK_TMP}/sshd/${1}"',
      'install -d -m 0700 "${WORK_TMP}/sshd"',
      "leak-needles",
      "KEY_SEED_HEX",
      "KEY_LINE",
    ]) {
      expect(setup).toContain(required);
    }
    for (const required of [
      'ARMOUR_NEEDLE="BEGIN OPENSSH ""PRIVATE KEY"',
      'for needle in "$ARMOUR_NEEDLE" "$KEY_LINE" "$KEY_SEED_HEX"',
      "Leak scanner self-check failed",
      'rm -f "$probe"',
      '"${WORK_TMP}/pub"',
    ]) {
      expect(harness).toContain(required);
    }
    for (const refused of ["KEY_FRAGMENT", "sed -n '2p'", "pub/${1}"]) {
      expect(`${harness}\n${setup}`).not.toContain(refused);
    }
    expect(`${harness}\n${setup}`).not.toMatch(/pub\/(good|rogue)\//u);
  });

  test("leak_found scans only paths that exist, answers 0 for a match and 1 for none, and stops with a Repair when grep cannot read a scanned file", () => {
    const root = testFolder("linux-ssh-leak-scan-");
    try {
      const harness = readFileSync(harnessPath, "utf8");
      const leakFound =
        /^leak_found\(\) \{\n[\s\S]*?\n\}\n/mu.exec(harness)?.[0] ?? "";
      const die = /^die\(\) .*$/mu.exec(harness)?.[0] ?? "";
      expect(leakFound).toContain("grep -rqF");
      expect(die).toContain("Repair:");
      const scan = () =>
        spawnSync(
          "bash",
          [
            "-c",
            [
              "set -euo pipefail",
              die,
              leakFound,
              "ARMOUR_NEEDLE=armour-needle KEY_LINE=key-line-needle KEY_SEED_HEX=seed-needle SETUP=setup",
              "if leak_found; then echo found; else echo clean; fi",
            ].join("\n"),
          ],
          {
            encoding: "utf8",
            env: { PATH: process.env.PATH ?? "", WORK_TMP: root },
          },
        );
      const expectScan = (stdout: string) => {
        const scanned = scan();
        expect(scanned.stderr).toBe("");
        expect(scanned.stdout).toBe(stdout);
        expect(scanned.status).toBe(0);
      };

      expectScan("clean\n");
      writeFileSync(join(root, "run.log"), "nothing secret\n");
      expectScan("clean\n");
      mkdirSync(join(root, "pub"));
      writeFileSync(join(root, "pub", "key.pub"), "holds seed-needle here\n");
      expectScan("found\n");
      rmSync(join(root, "pub"), { recursive: true });

      if (process.getuid?.() !== 0) {
        writeFileSync(join(root, "locked.err"), "unreadable\n", {
          mode: 0o000,
        });
        const failed = scan();
        expect(failed.status).toBe(1);
        expect(failed.stdout).toBe("");
        expect(failed.stderr).toContain(
          "ERROR: Leak scan failed (grep exit 2)",
        );
        expect(failed.stderr).toContain(
          `Repair: Inspect permissions on scanned files in ${root}.`,
        );
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("readNonNegativeInteger takes 0 and positive whole numbers and refuses anything else with a Repair", () => {
    expect(readNonNegativeInteger("0", "socketGid")).toBe(0);
    expect(readNonNegativeInteger("2002", "socketGid")).toBe(2002);
    for (const refused of [
      undefined,
      "",
      "-1",
      "-0",
      "1.5",
      "01",
      "7x",
      " 7",
    ]) {
      expect(() => readNonNegativeInteger(refused, "socketGid")).toThrow(
        /The socketGid argument is not a non-negative integer\. Repair:/u,
      );
    }
  });

  test("leak-needles gives the 32-byte seed in hex and the key file line that holds it, never the fixed header line every OpenSSH key shares", () => {
    const root = testFolder("linux-ssh-needles-");
    try {
      const readKey = (name: string) => {
        const keyFile = join(root, name);
        const made = spawnSync(
          join("/", "usr", "bin", "ssh-keygen"),
          ["-q", "-t", "ed25519", "-N", "", "-f", keyFile],
          { encoding: "utf8" },
        );
        expect(made.status).toBe(0);
        const pem = readFileSync(keyFile, "utf8");
        const parsed = readSshKey(pem);
        if (!parsed.ok) throw new Error(parsed.reason);
        const seed = Buffer.from(
          parsed.privateKey.export({ format: "jwk" }).d ?? "",
          "base64url",
        );
        return { keyFile, pem, lines: pem.split("\n"), seed };
      };
      const first = readKey("first");
      const second = readKey("second");
      const needles = readLeakNeedles(first.pem);

      expect(first.lines[1]).toBe(second.lines[1]);
      expect(first.seed.length).toBe(32);
      expect(needles.seedHex).toBe(first.seed.toString("hex"));
      expect(first.lines.slice(2)).toContain(needles.keyLine);
      expect(second.lines).not.toContain(needles.keyLine);
      expect(readLeakNeedles(second.pem).seedHex).not.toBe(needles.seedHex);

      const pkcs8 = generateEd25519Pair().privateKeyPem;
      expect(pkcs8.split("\n")).toContain(readLeakNeedles(pkcs8).keyLine);
      expect(pkcs8).toContain(readPrivateKeySeedTail(pkcs8));
      expect(readLeakNeedles(pkcs8).keyLine).toContain(
        readPrivateKeySeedTail(pkcs8),
      );

      const printed = spawnSync(
        process.execPath,
        [helperPath, "leak-needles", first.keyFile],
        { cwd: repositoryRoot, encoding: "utf8" },
      );
      expect(printed.stdout).toBe(`${needles.seedHex}\n${needles.keyLine}\n`);
      expect(printed.stderr).toBe("");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("the helper refuses an extra or missing positional argument in every mode with a Repair and starts nothing", () => {
    const root = testFolder("linux-ssh-arity-");
    try {
      const privateKeyFile = join(root, "client-key");
      const hostKeyFile = join(root, "host-key.pub");
      const stateFolder = join(root, "state");
      mkdirSync(stateFolder, { mode: 0o700 });
      writeFileSync(privateKeyFile, generateEd25519Pair().privateKeyPem, {
        mode: 0o600,
      });
      writeFileSync(hostKeyFile, `${generateEd25519Pair().publicKeyOpenSsh}\n`);
      const serveArgs = [
        "serve",
        stateFolder,
        root,
        privateKeyFile,
        hostKeyFile,
        "2222",
        "cred-runner",
        String(process.getgid?.() ?? 0),
      ];

      for (const args of [
        ["connect", join(root, "absent"), "extra"],
        ["connect"],
        ["leak-needles", privateKeyFile, "extra"],
        ["leak-needles"],
        [...serveArgs, "extra"],
        serveArgs.slice(0, -1),
      ]) {
        const refused = spawnSync(process.execPath, [helperPath, ...args], {
          cwd: repositoryRoot,
          encoding: "utf8",
          timeout: 15_000,
        });
        expect(refused.status).toBe(1);
        expect(refused.stdout).toBe("");
        expect(refused.stderr).toContain("Usage:");
        expect(refused.stderr).toContain("Repair:");
      }
      expect(readdirSync(stateFolder)).toEqual([]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 120_000);

  test("the helper serves a group-owned Signing socket, answers a connect probe, and on SIGTERM removes its folder and exits 0 by itself", async () => {
    const root = testFolder("linux-ssh-helper-");
    const stateFolder = join(root, "state");
    mkdirSync(stateFolder, { mode: 0o700 });
    const client = generateEd25519Pair();
    const privateKeyFile = join(root, "client-key");
    const hostKeyFile = join(root, "host-key.pub");
    writeFileSync(privateKeyFile, client.privateKeyPem, { mode: 0o600 });
    writeFileSync(hostKeyFile, `${generateEd25519Pair().publicKeyOpenSsh}\n`);
    const serving = Bun.spawn(
      [
        process.execPath,
        helperPath,
        "serve",
        stateFolder,
        dirname(root),
        privateKeyFile,
        hostKeyFile,
        "2222",
        "cred-runner",
        String(process.getgid?.() ?? 0),
      ],
      { cwd: repositoryRoot, stdout: "pipe", stderr: "pipe" },
    );
    try {
      await waitForFile(stateFolder, "socket", 15_000);
      const socketPath = readFileSync(join(stateFolder, "socket"), "utf8");
      const socketFolder = dirname(socketPath);
      expect((statSync(socketFolder).mode & 0o7777).toString(8)).toBe("2710");
      expect((statSync(socketPath).mode & 0o777).toString(8)).toBe("660");
      expect(
        (statSync(join(socketFolder, "kh")).mode & 0o777).toString(8),
      ).toBe("640");
      const lockedArgv = readFileSync(join(stateFolder, "argv"), "utf8").split(
        "\n",
      );
      expect(lockedArgv[0]).toBe("-F");
      expect(lockedArgv).toContain("cred-runner@127.0.0.1");
      expect(lockedArgv).toContain("proof");

      const probe = spawnSync(
        process.execPath,
        [helperPath, "connect", socketPath],
        { cwd: repositoryRoot, encoding: "utf8" },
      );
      expect(probe.stdout).toBe("connect=ok\n");
      expect(await connectProbe(socketPath)).toBe("connect=ok");
      expect(await connectProbe(join(root, "absent"))).toBe("connect=ENOENT");

      serving.kill("SIGTERM");
      expect(await serving.exited).toBe(0);
      expect(readFileSync(join(stateFolder, "closed"), "utf8")).toBe(
        "folderRemoved=true\n",
      );
      expect(existsSync(socketFolder)).toBe(false);
      const output = `${await new Response(serving.stdout).text()}${await new Response(serving.stderr).text()}`;
      expect(output).toBe("");
    } finally {
      serving.kill("SIGKILL");
      await serving.exited;
      rmSync(root, { recursive: true, force: true });
    }
  }, 30_000);
});
