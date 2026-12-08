import { runProcess } from "agent-cli-kernel";
import { releaseBuild } from "./builds/release.ts";

if (import.meta.main) {
  const { contract, setup } = releaseBuild();
  await runProcess(contract, setup)(process.argv.slice(2));
}
