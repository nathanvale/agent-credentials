import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { join } from "node:path";
import {
  buildLaunchPlanFrames,
  buildRefusalFrames,
  type LaunchPlan,
  readServiceUser,
} from "../../src/shared/launch-plan.ts";
import {
  readSafeEnvVarName,
  readSecretLabel,
  requireAbsolutePath,
} from "../../src/shared/secret-references.ts";
import {
  buildLaunchPlanHarness,
  bytesWithoutNul,
  endFrame,
  expectedRefusedOutcomeLine,
  expectedStartLine,
  framesOf,
  generateDeliveryName,
  generateRawLaunchPlan,
  type LaunchPlanHarness,
  launchPlanLimit,
  type Randomness,
  type RawLaunchPlan,
  refusedFrames,
  seededRandomness,
  splitWireFrames,
} from "../support/launch-plan-fixtures.ts";
import {
  launchPlanMutations,
  payloadsOf,
} from "../support/launch-plan-mutations.ts";

const repoRoot = join(import.meta.dir, "../..");
const cCompiler = Bun.which("clang") ?? Bun.which("gcc") ?? Bun.which("cc");
const propertySeed = 0x5eed_0100;

function planWith(
  random: Randomness,
  change: (plan: RawLaunchPlan) => RawLaunchPlan,
): RawLaunchPlan {
  return change(generateRawLaunchPlan(random));
}

function textPlan(random: Randomness): {
  readonly plan: LaunchPlan;
  readonly raw: RawLaunchPlan;
} {
  const label = readSecretLabel(`svc-${String(random.integer(0, 99_999))}`);
  const serviceUser = label === undefined ? undefined : readServiceUser(label);
  const variable = readSafeEnvVarName(
    `KEY_${generateDeliveryName(random, random.integer(1, 20))}`,
  );
  if (serviceUser === undefined || variable === undefined) {
    throw new Error("The generated label or delivery name is not valid.");
  }
  const words = ["plain", "with space", "ünïcödé", "鍵", "🔑", "a=b", ""];
  const args = Array.from({ length: random.integer(0, 6) }, () =>
    random.pick(words),
  );
  const value = `${random.pick(["s3cr3t", "鍵🔑", "line\nbreak"])}-${String(random.integer(0, 99_999))}`;
  const folder = `/srv/${random.pick(["a", "b c", "ü"])}`;
  const plan: LaunchPlan = {
    serviceUser,
    logFile: requireAbsolutePath(`${folder}/server.log`, "logFile"),
    pidFile: requireAbsolutePath(`${folder}/server.pid`, "pidFile"),
    workingFolder: requireAbsolutePath(folder, "workingFolder"),
    executable: requireAbsolutePath(`${folder}/server`, "executable"),
    args,
    deliveries: [{ variable, value }],
  };
  const utf8 = (text: string): Uint8Array => Buffer.from(text, "utf8");
  return {
    plan,
    raw: {
      serviceUser: utf8(serviceUser.value),
      log: utf8(plan.logFile.value),
      pid: utf8(plan.pidFile.value),
      workingFolder: utf8(plan.workingFolder.value),
      executable: utf8(plan.executable.value),
      args: args.map(utf8),
      deliveries: [{ name: utf8(variable.value), secret: utf8(value) }],
    },
  };
}

describe.skipIf(cCompiler === null)(
  "launch-plan frame between credentials and the Service front",
  () => {
    let harness: LaunchPlanHarness | undefined;

    function requireHarness(): LaunchPlanHarness {
      if (harness === undefined) throw new Error("The harness is not built.");
      return harness;
    }

    beforeAll(() => {
      harness = buildLaunchPlanHarness(repoRoot, cCompiler ?? "cc");
    }, 90_000);

    afterAll(() => {
      harness?.remove();
    });

    test("the front's parser reads back every generated plan field for field", () => {
      const random = seededRandomness(propertySeed);
      const plans = Array.from({ length: 150 }, () =>
        generateRawLaunchPlan(random),
      );
      const lines = requireHarness().parse(plans.map(framesOf));
      expect(lines).toHaveLength(150);
      expect(lines).toEqual(plans.map(expectedStartLine));
    });

    test("the front's parser reads back what buildLaunchPlanFrames and buildRefusalFrames write, for generated plans and a refused outcome", () => {
      const random = seededRandomness(propertySeed + 1);
      const generated = Array.from({ length: 100 }, () => textPlan(random));
      const payloads = generated.map(({ plan }) => {
        const wire = buildLaunchPlanFrames(plan);
        if (!wire.ok) throw new Error(`Encoding refused: ${wire.reason}`);
        return splitWireFrames(wire.frames.bytes);
      });
      payloads.push(
        splitWireFrames(
          buildRefusalFrames({ kind: "permanent", cause: "secret-missing" })
            .bytes,
        ),
      );
      expect(requireHarness().parsePayloads(payloads)).toEqual([
        ...generated.map(({ raw }) => expectedStartLine(raw)),
        expectedRefusedOutcomeLine("secret-missing"),
      ]);
    });

    test.each(launchPlanMutations)(
      "the front's parser refuses a generated plan with $name",
      ({ apply }) => {
        const random = seededRandomness(propertySeed + 2);
        const cases = Array.from({ length: 40 }, () =>
          payloadsOf(apply(framesOf(generateRawLaunchPlan(random)), random)),
        );
        const lines = requireHarness().parsePayloads(cases);
        expect(lines).toHaveLength(40);
        for (const line of lines) {
          expect(line).toMatch(/^(?:refused \d+|incomplete)$/);
        }
      },
    );

    test("each field is read at its limit and refused one byte over it", () => {
      const random = seededRandomness(propertySeed + 3);
      const path = (length: number): Uint8Array => {
        const bytes = bytesWithoutNul(random, length);
        bytes[0] = 0x2f;
        return bytes;
      };
      const user = (length: number): Uint8Array =>
        Buffer.from(`_ac-${"a".repeat(length - 4)}`, "ascii");
      const name = (length: number): Uint8Array =>
        Buffer.from("K".repeat(length), "ascii");
      const fullArguments = (extra: number): Uint8Array[] => [
        ...Array.from({ length: 3 }, () =>
          bytesWithoutNul(random, launchPlanLimit.argument),
        ),
        bytesWithoutNul(
          random,
          launchPlanLimit.argumentText -
            3 * (launchPlanLimit.argument + 1) -
            1 +
            extra,
        ),
      ];
      const boundaries: readonly (readonly [
        string,
        (plan: RawLaunchPlan, extra: number) => RawLaunchPlan,
      ])[] = [
        [
          "Service user of 32 bytes",
          (plan, extra) => ({
            ...plan,
            serviceUser: user(launchPlanLimit.serviceUser + extra),
          }),
        ],
        [
          "log path of 1023 bytes",
          (plan, extra) => ({
            ...plan,
            log: path(launchPlanLimit.path + extra),
          }),
        ],
        [
          "pid path of 1023 bytes",
          (plan, extra) => ({
            ...plan,
            pid: path(launchPlanLimit.path + extra),
          }),
        ],
        [
          "Working folder of 1023 bytes",
          (plan, extra) => ({
            ...plan,
            workingFolder: path(launchPlanLimit.path + extra),
          }),
        ],
        [
          "executable of 1023 bytes",
          (plan, extra) => ({
            ...plan,
            executable: path(launchPlanLimit.path + extra),
          }),
        ],
        [
          "one argument of 4096 bytes",
          (plan, extra) => ({
            ...plan,
            args: [bytesWithoutNul(random, launchPlanLimit.argument + extra)],
          }),
        ],
        [
          "64 arguments",
          (plan, extra) => ({
            ...plan,
            args: Array.from(
              { length: launchPlanLimit.argumentCount + extra },
              () => Uint8Array.of(0x61),
            ),
          }),
        ],
        [
          "16384 bytes of argument text",
          (plan, extra) => ({ ...plan, args: fullArguments(extra) }),
        ],
        [
          "delivery name of 64 bytes",
          (plan, extra) => ({
            ...plan,
            deliveries: [
              {
                name: name(launchPlanLimit.delivery + extra),
                secret: Uint8Array.of(0x73),
              },
            ],
          }),
        ],
        [
          "secret of 48 KiB",
          (plan, extra) => ({
            ...plan,
            deliveries: [
              {
                name: name(3),
                secret: bytesWithoutNul(random, launchPlanLimit.secret + extra),
              },
            ],
          }),
        ],
      ];
      for (const [title, change] of boundaries) {
        const atLimit = planWith(random, (plan) => change(plan, 0));
        const overLimit = planWith(random, (plan) => change(plan, 1));
        const [accepted, refused] = requireHarness().parse([
          framesOf(atLimit),
          framesOf(overLimit),
        ]);
        expect(`${title}: ${accepted ?? ""}`).toBe(
          `${title}: ${expectedStartLine(atLimit)}`,
        );
        expect(`${title}, one over: ${refused ?? ""}`).toMatch(
          /, one over: refused \d+$/,
        );
      }
    }, 30_000);

    test("eight deliveries are accepted and a ninth delivery is refused", () => {
      const random = seededRandomness(propertySeed + 4);
      const plan = generateRawLaunchPlan(random);
      const makeDeliveries = (count: number) =>
        Array.from({ length: count }, (_, index) => ({
          name: Buffer.from(`KEY_${String(index + 1)}`),
          secret: Buffer.from(`secret-${String(index + 1)}`),
        }));
      const eight: RawLaunchPlan = {
        ...plan,
        deliveries: makeDeliveries(8),
      };
      const nine: RawLaunchPlan = {
        ...plan,
        deliveries: makeDeliveries(9),
      };
      expect(launchPlanLimit.secretCount).toBe(8);
      const [accepted, refused] = requireHarness().parse([
        framesOf(eight),
        framesOf(nine),
      ]);
      expect(accepted).toBe(expectedStartLine(eight));
      expect(refused).toMatch(/^refused \d+$/);
    });

    test("a refused outcome is read with its cause, and refused when its cause is empty, long or not a plain code", () => {
      const longest = "c".repeat(launchPlanLimit.cause);
      expect(
        requireHarness().parse([
          refusedFrames("secret-missing"),
          refusedFrames(longest),
          refusedFrames(`${longest}c`),
          refusedFrames(""),
          refusedFrames("Secret Missing"),
          [...refusedFrames("secret-missing").slice(0, 1), endFrame(2)],
        ]),
      ).toEqual([
        expectedRefusedOutcomeLine("secret-missing"),
        expectedRefusedOutcomeLine(longest),
        "refused 0",
        "refused 0",
        "refused 0",
        "refused 1",
      ]);
    });

    test("only exec, ssh, and service launch get non-zero value read limits", () => {
      const limitOf = requireHarness().routeLimit;
      const serviceLaunchLimit = 8;
      const execLimit = 8;
      const sshLimit = 1;
      expect(
        limitOf(["credentials", "service", "launch", "--label", "demo"]),
      ).toBe(serviceLaunchLimit);
      expect(
        limitOf(["credentials", "--json", "service", "launch", "--label=demo"]),
      ).toBe(serviceLaunchLimit);
      expect(limitOf(["credentials", "exec", "--label", "demo"])).toBe(
        execLimit,
      );
      expect(limitOf(["credentials", "ssh", "--label", "demo"])).toBe(sshLimit);
      const zeroValueReadRoutes: readonly (readonly string[])[] = [
        ["credentials", "check", "--label", "demo"],
        ["credentials", "service"],
        ["credentials", "service", "plan", "--label", "demo"],
        ["credentials", "service", "status"],
        ["credentials", "service", "install", "--label", "demo"],
        ["credentials", "service", "--label", "launch"],
        ["credentials", "service", "--label", "demo", "launch"],
        ["credentials", "service", "launch", "--help"],
        ["credentials", "service", "--", "launch"],
        ["credentials", "launch", "service"],
        ["credentials", "--label", "service", "launch"],
      ];
      for (const argv of zeroValueReadRoutes) {
        expect(`${argv.join(" ")} -> ${String(limitOf(argv))}`).toBe(
          `${argv.join(" ")} -> 0`,
        );
      }
    });
  },
);

describe("buildLaunchPlanFrames refuses a plan the Service front would refuse", () => {
  const random = seededRandomness(propertySeed + 5);
  const base = textPlan(random).plan;
  const delivery = base.deliveries[0];

  test.each([
    [
      "an argument over 4096 bytes",
      { args: ["a".repeat(4097)] },
      "argument-over-limit",
    ],
    [
      "more than 64 arguments",
      { args: Array.from({ length: 65 }, () => "a") },
      "argument-over-limit",
    ],
    ["an argument holding a NUL", { args: ["a\0b"] }, "text-holds-nul"],
    [
      "arguments whose text passes 16384 bytes",
      { args: Array.from({ length: 4 }, () => "a".repeat(4_096)) },
      "argument-over-limit",
    ],
    [
      "a secret over 48 KiB",
      { deliveries: [{ ...delivery, value: "s".repeat(49_153) }] as const },
      "secret-over-limit",
    ],
    [
      "an empty secret",
      { deliveries: [{ ...delivery, value: "" }] as const },
      "secret-empty",
    ],
    [
      "a secret holding a NUL",
      { deliveries: [{ ...delivery, value: "a\0b" }] as const },
      "text-holds-nul",
    ],
    [
      "nine deliveries",
      {
        deliveries: [
          delivery,
          delivery,
          delivery,
          delivery,
          delivery,
          delivery,
          delivery,
          delivery,
          delivery,
        ] as const,
      },
      "delivery-over-limit",
    ],
    [
      "a path over 1023 bytes",
      {
        executable: requireAbsolutePath(`/${"e".repeat(1023)}`, "executable"),
      },
      "path-over-limit",
    ],
  ] as const)("%s", (_title, change, reason) => {
    expect(buildLaunchPlanFrames({ ...base, ...change })).toEqual({
      ok: false,
      reason,
    });
  });

  test.each([
    [
      "a secret of exactly 48 KiB and an argument of exactly 4096 bytes",
      {
        args: ["a".repeat(4_096)],
        deliveries: [{ ...delivery, value: "s".repeat(49_152) }] as const,
      },
    ],
    ["exactly 64 arguments", { args: Array.from({ length: 64 }, () => "a") }],
    [
      "argument text of exactly 16384 bytes",
      {
        args: [
          ...Array.from({ length: 3 }, () => "a".repeat(4_096)),
          "a".repeat(16_384 - 3 * 4_097 - 1),
        ],
      },
    ],
    [
      "eight deliveries",
      {
        deliveries: [
          delivery,
          delivery,
          delivery,
          delivery,
          delivery,
          delivery,
          delivery,
          delivery,
        ] as const,
      },
    ],
    [
      "a path of exactly 1023 bytes",
      {
        executable: requireAbsolutePath(`/${"e".repeat(1_022)}`, "executable"),
      },
    ],
  ] as const)("%s is encoded", (_title, change) => {
    expect(buildLaunchPlanFrames({ ...base, ...change }).ok).toBe(true);
  });

  test("a label over 28 characters gets no Service user", () => {
    const longest = readSecretLabel("a".repeat(28));
    const tooLong = readSecretLabel("a".repeat(29));
    if (longest === undefined || tooLong === undefined) {
      throw new Error("Both labels are valid Secret labels.");
    }
    expect(readServiceUser(longest)?.value).toBe(`_ac-${"a".repeat(28)}`);
    expect(readServiceUser(tooLong)).toBeUndefined();
  });
});
