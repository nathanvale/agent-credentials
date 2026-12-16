import { describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { launchPlanField } from "../support/launch-plan-fixtures.ts";
import {
  agentScopeName,
  buildServiceFrontDouble,
  fixtureServiceLabel,
  runServiceLaunchCommand,
  type ServiceLaunchWorkspace,
  type ServiceRuleFixture,
  setupServiceLaunchWorkspace,
} from "../support/service-launch-fixtures.ts";

const rootUid = 0;

async function withWorkspace(
  body: (workspace: ServiceLaunchWorkspace) => Promise<void>,
): Promise<void> {
  const workspace = setupServiceLaunchWorkspace();
  try {
    await body(workspace);
  } finally {
    rmSync(workspace.root, { recursive: true, force: true });
  }
}

describe("serviceRules in the credential policy", () => {
  const faults: readonly (readonly [
    string,
    (rule: ServiceRuleFixture) => readonly ServiceRuleFixture[],
  ])[] = [
    [
      "a label of 29 characters",
      (rule) => [{ ...rule, label: "a".repeat(29) }],
    ],
    [
      "standard-input delivery that names a variable",
      (rule) => [
        {
          ...rule,
          secrets: [
            {
              scope: "mem-scope",
              reference: "memory://mem-scope/world-library-key",
              delivery: { kind: "stdin", variable: "WORLD_LIBRARY_KEY" },
            },
          ],
        },
      ],
    ],
    [
      "no delivery",
      (rule) => [
        {
          ...rule,
          secrets: [
            {
              scope: "mem-scope",
              reference: "memory://mem-scope/world-library-key",
            },
          ],
        },
      ],
    ],
    [
      "a denied delivery variable",
      (rule) => [
        {
          ...rule,
          secrets: [
            {
              scope: "mem-scope",
              reference: "memory://mem-scope/world-library-key",
              delivery: { kind: "env", variable: "PATH" },
            },
          ],
        },
      ],
    ],
    ["a timeout", (rule) => [{ ...rule, timeoutMs: 10_000 }]],
    [
      "a program field beside its executable",
      (rule) => [{ ...rule, program: rule.executable }],
    ],
    [
      "a delivery with an extra key",
      (rule) => [
        {
          ...rule,
          secrets: [
            {
              scope: "mem-scope",
              reference: "memory://mem-scope/world-library-key",
              delivery: {
                kind: "env",
                variable: "WORLD_LIBRARY_KEY",
                extra: 1,
              },
            },
          ],
        },
      ],
    ],
    [
      "a relative executable",
      (rule) => [{ ...rule, executable: "bin/server" }],
    ],
    ["a relative Working folder", (rule) => [{ ...rule, cwd: "work" }]],
    ["an argument that is not text", (rule) => [{ ...rule, args: [8080] }]],
    ["an empty name", (rule) => [{ ...rule, name: " " }]],
    [
      "an unknown scope",
      (rule) => [
        {
          ...rule,
          secrets: [
            {
              scope: "other-scope",
              reference: "memory://mem-scope/world-library-key",
              delivery: { kind: "env", variable: "WORLD_LIBRARY_KEY" },
            },
          ],
        },
      ],
    ],
    [
      "a reference outside its scope",
      (rule) => [
        {
          ...rule,
          secrets: [
            {
              scope: "mem-scope",
              reference: "memory://other-scope/key",
              delivery: { kind: "env", variable: "WORLD_LIBRARY_KEY" },
            },
          ],
        },
      ],
    ],
    ["two rules sharing a label", (rule) => [rule, rule]],
    [
      "an argument over 4096 bytes",
      (rule) => [{ ...rule, args: ["a".repeat(4_097)] }],
    ],
    [
      "65 arguments",
      (rule) => [{ ...rule, args: Array.from({ length: 65 }, () => "a") }],
    ],
    [
      "an argument holding a NUL byte",
      (rule) => [{ ...rule, args: ["a\u0000b"] }],
    ],
    [
      "an executable path over 1023 bytes",
      (rule) => [{ ...rule, executable: `/${"e".repeat(1_023)}` }],
    ],
  ];

  test.each(faults)(
    "%s is refused as an invalid policy, no secret is read, and the Service front is told the refusal is permanent",
    async (_title, plant) => {
      await withWorkspace(async (workspace) => {
        const front = buildServiceFrontDouble([{ kind: "ready" }]);
        const ran = await runServiceLaunchCommand({
          workspace,
          policyPath: workspace.writePolicy({
            serviceRules: plant(workspace.serviceRule),
          }),
          uid: rootUid,
          serviceFront: front.seam,
        });
        expect(ran.result).toMatchObject({
          causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
          outcome: "refused",
        });
        expect(ran.secretReads).toBe(0);
        expect(front.handed).toEqual([
          [
            [
              launchPlanField.outcome,
              `01${Buffer.from("policy-invalid").toString("hex")}`,
            ],
            [launchPlanField.end, "00000001"],
          ],
        ]);
      });
    },
  );

  test("a label shared with an Access rule is refused, and a label of 28 characters with no args is accepted", async () => {
    await withWorkspace(async (workspace) => {
      const shared = await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          rules: [
            {
              label: fixtureServiceLabel,
              name: "An Access rule with the same label",
              program: join("/", "bin", "echo"),
              args: [],
              cwd: workspace.workingFolder,
              secrets: [
                {
                  scope: agentScopeName,
                  reference: `memory://${agentScopeName}/agent-key`,
                },
              ],
            },
          ],
          serviceRules: [workspace.serviceRule],
        }),
        uid: rootUid,
        serviceFront: buildServiceFrontDouble([{ kind: "ready" }]).seam,
      });
      expect(shared.result).toMatchObject({
        causeCode: "DOMAIN_CREDENTIALS_POLICY_INVALID",
      });

      const longest = "a".repeat(28);
      const withoutArgs = Object.fromEntries(
        Object.entries(workspace.serviceRule).filter(([key]) => key !== "args"),
      );
      const accepted = await runServiceLaunchCommand({
        workspace,
        policyPath: workspace.writePolicy({
          serviceRules: [
            { ...withoutArgs, label: longest },
            {
              ...workspace.serviceRule,
              label: "at-every-limit",
              args: Array.from({ length: 64 }, () => "a"),
              executable: `/${"e".repeat(1_022)}`,
            },
          ],
        }),
        uid: rootUid,
        serviceFront: buildServiceFrontDouble([{ kind: "ready" }]).seam,
        argv: ["service", "launch", "--label", longest],
      });
      expect(accepted.result).toMatchObject({
        causeCode: "SUCCESS_COMPLETED",
        data: { label: longest, serviceUser: `_ac-${longest}` },
      });
    });
  });
});
