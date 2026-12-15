import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { writePolicyFile } from "./credentials-fixtures.ts";
import {
  compileServiceFront,
  compileServiceFrontTestBin,
  frontClockSeconds,
  frontFolders,
  frontStateDefines,
  generateCanary,
  makeFrontRoot,
  mustRun,
} from "./service-front-fixtures.ts";

export const ledgerLabel = {
  gate: "actest-gate",
  crashLoop: "actest-crash-loop",
  failedLoop: "actest-failed-loop",
  missingKey: "actest-missing-key",
  unavailable: "actest-unavailable",
  custody: "actest-custody",
} as const;

export const eightKeyNames = Array.from(
  { length: 8 },
  (_unused, index) => `ACTEST_KEY_${String(index + 1)}`,
);

const environmentProbeSource = `#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

extern char **environ;

int main(int argc, char **argv) {
  if (argc < 3) return 64;
  char pending_path[4096];
  snprintf(pending_path, sizeof(pending_path), "%s.pending", argv[2]);
  FILE *out = fopen(pending_path, "w");
  if (out == NULL) return 65;
  struct itimerval timer;
  memset(&timer, 0, sizeof(timer));
  int timer_read = getitimer(ITIMER_REAL, &timer);
  fprintf(out, "pid=%d\\nuid=%u\\nalarm=%u\\ntimer=%d:%ld:%ld\\n", (int)getpid(), (unsigned)getuid(),
          alarm(0), timer_read, (long)timer.it_value.tv_sec, (long)timer.it_interval.tv_sec);
  for (char **entry = environ; entry != NULL && *entry != NULL; entry += 1) {
    const char *equals = strchr(*entry, '=');
    if (equals == NULL) continue;
    uint64_t hash = 14695981039346656037ULL;
    size_t length = 0;
    for (const unsigned char *at = (const unsigned char *)equals + 1; *at != 0; at += 1) {
      hash = (hash ^ *at) * 1099511628211ULL;
      length += 1;
    }
    fprintf(out, "env=%.*s:%zu:%016llx\\n", (int)(equals - *entry), *entry, length, (unsigned long long)hash);
  }
  if (fclose(out) != 0) return 66;
  return rename(pending_path, argv[2]) == 0 ? 0 : 67;
}
`;

const crashingServerSource = "int main(void) { return 1; }\n";

const planSenderSource = `#include <fcntl.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

static int read_all(int fd, unsigned char *buffer, size_t limit) {
  size_t used = 0;
  while (used < limit) {
    ssize_t chunk = read(fd, buffer + used, limit - used);
    if (chunk <= 0) break;
    used += (size_t)chunk;
  }
  return (int)used;
}

int main(void) {
  static unsigned char plan[131072];
  unsigned char greeting[8];
  if (read_all(3, greeting, sizeof(greeting)) != (int)sizeof(greeting)) return 70;
  int plan_fd = open(PLAN_FILE, O_RDONLY);
  if (plan_fd < 0) return 71;
  int plan_limit = read_all(plan_fd, plan, sizeof(plan));
  close(plan_fd);
  int sent = 0;
  while (sent < plan_limit) {
    ssize_t chunk = write(3, plan + sent, (size_t)(plan_limit - sent));
    if (chunk <= 0) break;
    sent += (int)chunk;
  }
  shutdown(3, SHUT_WR);
  unsigned char answer[128];
  int answer_limit = read_all(3, answer, sizeof(answer));
  FILE *out = fopen(ANSWER_FILE ".pending", "w");
  if (out == NULL) return 72;
  fprintf(out, "sent=%d answer=", sent);
  for (int index = 0; index < answer_limit; index += 1) fprintf(out, "%02x", answer[index]);
  fprintf(out, "\\n");
  if (fclose(out) != 0) return 73;
  return rename(ANSWER_FILE ".pending", ANSWER_FILE) == 0 ? 0 : 74;
}
`;

export type FrontLedgerWorkspace = {
  readonly root: string;
  readonly uid: number;
  readonly stateRoot: string;
  readonly serviceState: string;
  readonly logFolder: string;
  readonly runFolder: string;
  readonly workingFolder: string;
  readonly probeBin: string;
  readonly frontBin: string;
  readonly realGateFrontBin: string;
  readonly reportPath: (label: string) => string;
  readonly secretReads: () => number;
  readonly clockSeconds: number;
};

function compileProgram(root: string, name: string, source: string): string {
  const sourcePath = join(root, `${name}.c`);
  const binPath = join(root, "bin", name);
  writeFileSync(sourcePath, source);
  mustRun(["clang", "-O2", sourcePath, "-o", binPath], root);
  chmodSync(binPath, 0o755);
  return binPath;
}

function keychainSecrets(names: readonly string[]): unknown[] {
  return names.map((variable, index) => ({
    scope: "actest-scope",
    reference: `keychain://actest.service/key-${String(index + 1)}`,
    delivery: { kind: "env", variable },
  }));
}

export function setupFrontLedgerWorkspace(
  repoRoot: string,
): FrontLedgerWorkspace {
  const { root, uid } = makeFrontRoot("ac102-front-ledger-");
  const folders = frontFolders(root);
  for (const folder of [
    folders.logFolder,
    folders.runFolder,
    folders.workingFolder,
    join(root, "bin"),
    join(root, "reports"),
    join(root, "tokens"),
  ]) {
    mkdirSync(folder, { recursive: true, mode: 0o700 });
  }
  const reportPath = (label: string): string =>
    join(root, "reports", `${label}.txt`);
  const probeBin = compileProgram(root, "env-probe", environmentProbeSource);
  const crashBin = compileProgram(root, "crash", crashingServerSource);
  const scriptPath = join(root, "bin", "script-server");
  writeFileSync(scriptPath, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  const opPath = join(root, "bin", "op");
  writeFileSync(opPath, "not the op the test build expects\n", {
    mode: 0o755,
  });
  const tokenFile = join(root, "tokens", "service-token");
  writeFileSync(tokenFile, "ops_fixture_service_token\n", { mode: 0o400 });
  chmodSync(tokenFile, 0o400);

  const rule = (
    label: string,
    executable: string,
    secrets: unknown[],
    args: readonly string[] = [],
  ): Readonly<Record<string, unknown>> => ({
    label,
    name: `Ledger test server ${label}`,
    executable,
    args,
    cwd: folders.workingFolder,
    secrets,
  });
  const policyPath = writePolicyFile(join(root, "policy"), "policy.json", {
    scopes: {
      "actest-scope": { adapter: "keychain", service: "actest.service" },
      "actest-memory": { adapter: "in-memory-test" },
      "actest-op": {
        adapter: "service-account",
        vaultId: "o".repeat(26),
        tokenSource: { kind: "host-secret-file", path: tokenFile },
      },
    },
    serviceRules: [
      rule(
        ledgerLabel.gate,
        probeBin,
        keychainSecrets([eightKeyNames[0] ?? "ACTEST_KEY_1"]),
        ["--report", reportPath(ledgerLabel.gate)],
      ),
      rule(ledgerLabel.crashLoop, crashBin, keychainSecrets(eightKeyNames)),
      rule(ledgerLabel.failedLoop, crashBin, keychainSecrets(eightKeyNames)),
      rule(ledgerLabel.missingKey, crashBin, [
        {
          scope: "actest-memory",
          reference: "memory://actest-memory/absent-key",
          delivery: { kind: "env", variable: "ACTEST_KEY_1" },
        },
      ]),
      rule(ledgerLabel.unavailable, crashBin, [
        {
          scope: "actest-op",
          reference: [
            "op:/",
            "o".repeat(26),
            "i".repeat(26),
            "credential",
          ].join("/"),
          delivery: { kind: "env", variable: "ACTEST_KEY_1" },
        },
      ]),
      rule(
        ledgerLabel.custody,
        scriptPath,
        keychainSecrets([eightKeyNames[0] ?? "ACTEST_KEY_1"]),
      ),
    ],
  });

  const recordFile = join(root, "keychain-reads.jsonl");
  const rootBin = join(root, "credentials-bin");
  const agentBin = join(root, "credentials-agent-bin");
  const shared = {
    root,
    policyPath,
    secretValue: generateCanary(),
    workspace: folders,
    opPath,
  };
  compileServiceFrontTestBin({
    ...shared,
    outfile: rootBin,
    hostUid: 0,
    keychainRecordFile: recordFile,
  });
  compileServiceFrontTestBin({ ...shared, outfile: agentBin });

  const stateAndClock = frontStateDefines(folders.serviceState);
  const frontBin = join(root, "credentials");
  const realGateFrontBin = join(root, "credentials-real-gate");
  compileServiceFront({
    repoRoot,
    cwd: root,
    outfile: frontBin,
    targetBin: rootBin,
    expectUid: uid,
    testDefines: ["-DCRED_TEST_SERVICE_USER_SELF=1", ...stateAndClock],
  });
  compileServiceFront({
    repoRoot,
    cwd: root,
    outfile: realGateFrontBin,
    targetBin: agentBin,
    expectUid: uid,
    testDefines: stateAndClock,
  });

  return {
    root,
    uid,
    ...folders,
    probeBin,
    frontBin,
    realGateFrontBin,
    reportPath,
    secretReads: () =>
      existsSync(recordFile)
        ? readFileSync(recordFile, "utf8")
            .split("\n")
            .filter((line) => line.length > 0).length
        : 0,
    clockSeconds: frontClockSeconds,
  };
}

export function plantLedgerRows(
  workspace: Pick<FrontLedgerWorkspace, "serviceState">,
  label: string,
  rows: readonly string[],
): void {
  for (const shelf of ["ledger", "refused"]) {
    mkdirSync(join(workspace.serviceState, shelf), {
      recursive: true,
      mode: 0o700,
    });
  }
  chmodSync(workspace.serviceState, 0o700);
  rmSync(join(workspace.serviceState, "refused", label), { force: true });
  writeFileSync(
    join(workspace.serviceState, "ledger", label),
    rows.map((row) => `${row}\n`).join(""),
    { mode: 0o600 },
  );
}

export function readMarker(
  workspace: Pick<FrontLedgerWorkspace, "serviceState">,
  label: string,
): string | undefined {
  const path = join(workspace.serviceState, "refused", label);
  return existsSync(path) ? readFileSync(path, "utf8") : undefined;
}

export function readLedgerText(
  workspace: Pick<FrontLedgerWorkspace, "serviceState">,
  label: string,
): string {
  const path = join(workspace.serviceState, "ledger", label);
  return existsSync(path) ? readFileSync(path, "utf8") : "";
}

export type PlanSenderWorkspace = {
  readonly root: string;
  readonly serviceState: string;
  readonly logFile: string;
  readonly pidFile: string;
  readonly workingFolder: string;
  readonly probeBin: string;
  readonly frontBin: string;
  readonly reportFile: string;
  readonly sendPlan: (wire: Uint8Array) => void;
  readonly readAnswer: () => string;
};

export function setupPlanSenderWorkspace(
  repoRoot: string,
): PlanSenderWorkspace {
  const { root, uid } = makeFrontRoot("ac102-plan-sender-");
  for (const folder of ["bin", "log", "run", "work", "service-state"]) {
    mkdirSync(join(root, folder), { mode: 0o700 });
  }
  const planFile = join(root, "plan.bin");
  const answerFile = join(root, "answer.txt");
  const senderSource = join(root, "plan-sender.c");
  const senderBin = join(root, "bin", "plan-sender");
  writeFileSync(senderSource, planSenderSource);
  mustRun(
    [
      "clang",
      "-O2",
      `-DPLAN_FILE="${planFile}"`,
      `-DANSWER_FILE="${answerFile}"`,
      senderSource,
      "-o",
      senderBin,
    ],
    root,
  );
  chmodSync(senderBin, 0o755);
  const probeBin = compileProgram(root, "env-probe", environmentProbeSource);
  const frontBin = join(root, "credentials");
  compileServiceFront({
    repoRoot,
    cwd: root,
    outfile: frontBin,
    targetBin: senderBin,
    expectUid: uid,
    testDefines: [
      "-DCRED_TEST_SERVICE_USER_SELF=1",
      ...frontStateDefines(join(root, "service-state")),
    ],
  });
  return {
    root,
    serviceState: join(root, "service-state"),
    logFile: join(root, "log", "server.log"),
    pidFile: join(root, "run", "server.pid"),
    workingFolder: join(root, "work"),
    probeBin,
    frontBin,
    reportFile: join(root, "report.txt"),
    sendPlan: (wire) => {
      rmSync(answerFile, { force: true });
      rmSync(join(root, "report.txt"), { force: true });
      writeFileSync(planFile, wire);
    },
    readAnswer: () =>
      existsSync(answerFile) ? readFileSync(answerFile, "utf8").trim() : "",
  };
}

export function readProbeReport(path: string): {
  readonly pid: number;
  readonly alarm: string;
  readonly timer: string;
  readonly environment: Readonly<Record<string, string>>;
} {
  const lines = readFileSync(path, "utf8").split("\n");
  const valueOf = (key: string): string =>
    lines.find((line) => line.startsWith(`${key}=`))?.slice(key.length + 1) ??
    "";
  return {
    pid: Number(valueOf("pid")),
    alarm: valueOf("alarm"),
    timer: valueOf("timer"),
    environment: Object.fromEntries(
      lines
        .filter((line) => line.startsWith("env="))
        .map((line) => {
          const [name = "", length = "", hash = ""] = line.slice(4).split(":");
          return [name, `${length}:${hash}`];
        }),
    ),
  };
}
