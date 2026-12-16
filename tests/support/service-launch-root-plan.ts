import {
  existsSync,
  readdirSync,
  statSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  formatLaunchdServicePlist,
  formatNewsyslogFile,
} from "../../src/service/service-plan.ts";
import { readServiceUser } from "../../src/shared/launch-plan.ts";
import {
  readSecretLabel,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import { readServerCoreLimitAt } from "./service-front-report.ts";
import {
  type LaunchdWorkspace,
  waitForLaunchdFile,
} from "./service-launch-root-fixtures.ts";

function runCheckedSync(argv: readonly string[], label: string): string {
  const ran = Bun.spawnSync([...argv], {
    stdout: "pipe",
    stderr: "pipe",
    timeout: 30_000,
  });
  if (ran.exitCode !== 0) {
    throw new Error(`${label} failed: ${ran.stderr.toString()}`);
  }
  return ran.stdout.toString();
}

function measureNewsyslogTwoRotations(
  ws: LaunchdWorkspace,
  label: string,
  logPath: string,
  newsyslogConf: string,
): { readonly maxRotatedBytes: number; readonly maxFileCount: number } {
  const chunk = Buffer.alloc(11 * 1_024 * 1_024, 0x41);
  let maxRotatedBytes = 0;
  let maxFileCount = 0;
  for (let round = 0; round < 2; round += 1) {
    writeFileSync(logPath, chunk, { flag: "a" });
    runCheckedSync(
      [join("/", "usr", "sbin", "newsyslog"), "-F", "-f", newsyslogConf],
      "newsyslog",
    );
    const matching = readdirSync(ws.logFolder).filter(
      (name) => name === `${label}.log` || name.startsWith(`${label}.log.`),
    );
    maxFileCount = Math.max(maxFileCount, matching.length);
    const totalBytes = matching.reduce(
      (sum, name) => sum + statSync(join(ws.logFolder, name)).size,
      0,
    );
    maxRotatedBytes = Math.max(maxRotatedBytes, totalBytes);
  }
  return { maxRotatedBytes, maxFileCount };
}

export async function runMacosGoldenPathLifecycle(
  ws: LaunchdWorkspace,
  label: string,
): Promise<{
  readonly planStdout: string;
  readonly statusStdout: string;
  readonly coreLimitHard: number;
  readonly logUid: number;
  readonly logGid: number;
  readonly logMode: number;
  readonly maxRotatedBytes: number;
  readonly maxFileCount: number;
  readonly markerClearedAfterRestart: boolean;
}> {
  const parsedLabel = readSecretLabel(label);
  if (parsedLabel === undefined) {
    throw new Error(`Invalid test label: ${label}`);
  }
  const serviceUser = readServiceUser(parsedLabel);
  if (serviceUser === undefined) {
    throw new Error(`Invalid test service user: ${label}`);
  }

  const planStdout = runCheckedSync(
    [ws.frontBin, "service", "plan", "--label", label, "--json"],
    "service plan",
  );

  const plistPath = join(
    "/",
    "Library",
    "LaunchDaemons",
    `com.nathanvale.agent-credentials.service.${label}.plist`,
  );
  writeFileSync(
    plistPath,
    formatLaunchdServicePlist({
      label: parsedLabel,
      frontPath: requireAbsolutePath(ws.frontBin, "frontBin"),
    }),
    { mode: 0o644 },
  );
  runCheckedSync(
    [join("/", "bin", "launchctl"), "bootstrap", "system", plistPath],
    "launchctl bootstrap",
  );

  await waitForLaunchdFile(
    ws,
    label,
    ws.reportPath(label),
    "the golden-path server report",
  );
  const coreLimitHard = readServerCoreLimitAt(ws.reportPath(label));

  const logPath = join(ws.logFolder, `${label}.log`);
  const logStat = statSync(logPath);

  const newsyslogConf = join(
    "/",
    "private",
    "etc",
    "newsyslog.d",
    `agent-credentials-${label}.conf`,
  );
  let maxRotatedBytes: number;
  let maxFileCount: number;
  let markerClearedAfterRestart: boolean;
  let statusStdout: string;
  try {
    writeFileSync(
      newsyslogConf,
      formatNewsyslogFile({
        label: parsedLabel,
        serviceUser,
        logFile: requireAbsolutePath(logPath, "logPath"),
        pidFile: requireAbsolutePath(
          join(ws.runFolder, `${label}.pid`),
          "pidFile",
        ),
      }),
      { mode: 0o644 },
    );
    const measured = measureNewsyslogTwoRotations(
      ws,
      label,
      logPath,
      newsyslogConf,
    );
    maxRotatedBytes = measured.maxRotatedBytes;
    maxFileCount = measured.maxFileCount;

    const marker = join(ws.serviceState, "refused", label);
    writeFileSync(marker, "crash-loop\n", { mode: 0o600 });
    runCheckedSync(
      [ws.frontBin, "service", "restart", "--label", label, "--json"],
      "service restart",
    );
    markerClearedAfterRestart = !existsSync(marker);
    statusStdout = runCheckedSync(
      [ws.frontBin, "service", "status", "--label", label, "--json"],
      "service status",
    );
  } finally {
    rmSync(newsyslogConf, { force: true });
    for (const entry of readdirSync(ws.logFolder)) {
      if (entry.startsWith(`${label}.log.`)) {
        rmSync(join(ws.logFolder, entry), { force: true });
      }
    }
  }

  return {
    planStdout,
    statusStdout,
    coreLimitHard,
    logUid: logStat.uid,
    logGid: logStat.gid,
    logMode: logStat.mode & 0o777,
    maxRotatedBytes,
    maxFileCount,
    markerClearedAfterRestart,
  };
}
