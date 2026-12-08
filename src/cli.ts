import { runProcess } from "agent-cli-kernel";
import { releaseBuild } from "./builds/release.ts";

const { contract, setup } = releaseBuild();

await runProcess(contract, setup)(process.argv.slice(2));
