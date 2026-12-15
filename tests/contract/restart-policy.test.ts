import { describe, expect, test } from "bun:test";
import {
  formatRestartPolicy,
  restartPolicy,
} from "../../src/service/restart-policy.ts";

describe("the Restart policy a Service rule's launchd job carries", () => {
  test("launchd restarts unconditionally, at most once every 10 seconds", () => {
    expect(restartPolicy).toEqual({
      keepAlive: true,
      throttleIntervalSeconds: 10,
    });
  });

  test("the launchd keys are KeepAlive true and ThrottleInterval 10", () => {
    expect(formatRestartPolicy()).toBe(
      "<key>KeepAlive</key><true/>\n<key>ThrottleInterval</key><integer>10</integer>",
    );
  });
});
