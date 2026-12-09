import { runReleaseCli } from "./builds/release.ts";

if (import.meta.main) {
  await runReleaseCli(process.argv.slice(2));
}
