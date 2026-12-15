import { test } from "bun:test";
import { appendFileSync } from "node:fs";

const rootTestLedgerVariable = "ROOT_TEST_LEDGER";

type RootTestPlatform = "darwin" | "linux";

export async function runRootTestBody(
  title: string,
  body: () => Promise<void>,
  ledger: string | undefined,
): Promise<void> {
  await body();
  if (ledger !== undefined && ledger.length > 0) {
    appendFileSync(ledger, `${JSON.stringify({ title })}\n`);
  }
}

export function rootTest(
  title: string,
  platforms: readonly RootTestPlatform[],
  body: () => Promise<void>,
  timeoutMilliseconds = 60_000,
): void {
  const runs =
    process.getuid?.() === 0 &&
    platforms.some((platform) => platform === process.platform);
  test.skipIf(!runs)(
    title,
    () => runRootTestBody(title, body, process.env[rootTestLedgerVariable]),
    timeoutMilliseconds,
  );
}
