import { join } from "node:path";
import { boundary, type ProgramsCapability } from "agent-cli-kernel";
import type { ServiceUser } from "../shared/launch-plan.ts";
import type { ServiceUserRead } from "../shared/owner-chain.ts";

const userIdProgram = join("/", "usr", "bin", "id");
const userIdMilliseconds = 5_000;
const userIdShutdownMilliseconds = 1_000;
const userIdOutputLimitBytes = 64;
const userIdPattern = /^(?:0|[1-9]\d{0,9})$/;

export async function readServiceUserId(
  programs: ProgramsCapability,
  serviceUser: ServiceUser,
): Promise<ServiceUserRead> {
  try {
    const ran = await programs.inspect({
      executable: boundary.path(userIdProgram),
      args: ["-u", serviceUser.value],
      workingFolder: boundary.path("/"),
      environment: {},
      timeoutMilliseconds: userIdMilliseconds,
      outputLimitBytes: userIdOutputLimitBytes,
      shutdownMilliseconds: userIdShutdownMilliseconds,
    });
    const printed = ran.stdout.trim();
    if (
      ran.exitCode !== 0 ||
      !ran.terminationConfirmed ||
      ran.outputTruncated ||
      !userIdPattern.test(printed)
    ) {
      return { kind: "absent" };
    }
    return { kind: "found", uid: Number(printed) };
  } catch {
    return { kind: "absent" };
  }
}
