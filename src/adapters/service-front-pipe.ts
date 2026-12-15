import type {
  LaunchAcknowledgement,
  ServiceFrontSeam,
} from "../shared/launch-plan.ts";
import type { KeychainPipe } from "./keychain-pipe.ts";

const launchReadyTag = 0x10;
const launchFailedTag = 0x11;
const causeLimitBytes = 64;
const causePattern = /^[a-z0-9-]{1,64}$/;
const defaultHandoffMilliseconds = 30_000;

export function buildPipeServiceFront(
  pipe: Pick<KeychainPipe, "handOff" | "close">,
  handoffMilliseconds: number = defaultHandoffMilliseconds,
): ServiceFrontSeam {
  return {
    handOff: async (frames): Promise<LaunchAcknowledgement> => {
      try {
        const response = await pipe.handOff({
          frame: frames.bytes,
          timeoutMilliseconds: handoffMilliseconds,
          maxBodyBytes: causeLimitBytes,
          bodyTag: launchFailedTag,
          emptyTags: [launchReadyTag],
        });
        if (response.kind === "unavailable") return response;
        if (response.tag === launchReadyTag) return { kind: "ready" };
        const cause = Buffer.from(response.body).toString("latin1");
        return causePattern.test(cause)
          ? { kind: "failed", cause }
          : { kind: "unavailable", reason: "keychain-pipe-protocol-error" };
      } finally {
        pipe.close();
      }
    },
  };
}
