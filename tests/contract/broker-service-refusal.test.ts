import { afterEach, describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { join } from "node:path";
import { brokerCredentialsCli, credentialsCli } from "../../src/commands.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  captureReleaseCli,
  createBrokerTestFixture,
} from "../support/broker-fixtures.ts";
import { writeTrustAnchorFile } from "../support/trust-anchor-fixtures.ts";

const cleanupRoots: string[] = [];

function trackRoot(root: string): string {
  cleanupRoots.push(root);
  return root;
}

afterEach(() => {
  while (cleanupRoots.length > 0) {
    const root = cleanupRoots.pop();
    if (root !== undefined) {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

function listServiceCommands(
  commands: readonly {
    readonly command: {
      readonly commandIdentity: string;
      readonly route: readonly string[];
    };
  }[],
): readonly string[] {
  return commands
    .filter(
      (entry) =>
        entry.command.route[0] === "service" ||
        entry.command.commandIdentity.startsWith("credentials.service."),
    )
    .map((entry) => entry.command.commandIdentity);
}

describe("Spec 8 T4: Credential broker exclusion of service commands", () => {
  test("broker CLI command list excludes every service command at build time, and positive control detects a service command in the full CLI", () => {
    const fx = createBrokerTestFixture("ac103-broker-cmd-gate-");
    trackRoot(fx.root);
    const settings = {
      policyPath: requireAbsolutePath(fx.policyPath, "policyPath"),
      stateRoot: requireAbsolutePath(fx.stateRoot, "stateRoot"),
      adapters: new Map(),
      host: fx.host,
      policyMode: "linux-broker" as const,
    };

    const broker = brokerCredentialsCli(settings);
    const brokerCommands = broker.contract.discoverAll().commands;
    const brokerOperationalIdentities = brokerCommands
      .map((entry) => entry.command.commandIdentity)
      .filter(
        (id) =>
          id === "credentials.check" ||
          id === "credentials.exec" ||
          id === "credentials.pending" ||
          id === "credentials.ssh" ||
          id.startsWith("credentials.service."),
      );
    expect(brokerOperationalIdentities).toEqual([
      "credentials.check",
      "credentials.exec",
      "credentials.pending",
      "credentials.ssh",
    ]);
    expect(listServiceCommands(brokerCommands)).toEqual([]);

    const fullCli = credentialsCli(settings);
    expect(
      listServiceCommands(fullCli.contract.discoverAll().commands),
    ).toEqual([
      "credentials.service.install",
      "credentials.service.launch",
      "credentials.service.plan",
      "credentials.service.restart",
      "credentials.service.status",
      "credentials.service.uninstall",
    ]);
  });

  test.each([
    ["service status", ["service", "status", "--json"]],
    ["service plan", ["service", "plan", "--label", "world-library", "--json"]],
    [
      "service install",
      ["service", "install", "--label", "world-library", "--json"],
    ],
    [
      "service restart",
      ["service", "restart", "--label", "world-library", "--json"],
    ],
    [
      "service uninstall",
      ["service", "uninstall", "--label", "world-library", "--json"],
    ],
    [
      "service launch",
      ["service", "launch", "--label", "world-library", "--json"],
    ],
    ["service status plain", ["service", "status"]],
    ["service plan plain", ["service", "plan", "--label", "world-library"]],
  ] as const)(
    "negative control: invoking %s in broker-client mode returns DOMAIN_CREDENTIALS_SERVICE_BROKER_REFUSED without touching the broker socket",
    async (_title, argv) => {
      const fx = createBrokerTestFixture("ac103-broker-client-refuse-");
      trackRoot(fx.root);
      writeTrustAnchorFile(fx.trustAnchorPath, {
        kind: "broker-client",
        socketPath: fx.socketPath,
      });

      let socketConnected = false;
      const ran = await captureReleaseCli(argv, fx.host, {
        trustAnchorPath: requireAbsolutePath(
          fx.trustAnchorPath,
          "trustAnchorPath",
        ),
        socketSeam: {
          startServer: () => Promise.reject(new Error("unused")),
          connect: () => {
            socketConnected = true;
            return Promise.reject(
              new Error("broker socket must not be dialed"),
            );
          },
        },
      });

      expect(socketConnected).toBe(false);
      expect(ran.exitCode).toBe(3);
      if (argv.some((token) => token === "--json")) {
        expect(ran.stdout).toContain(
          "DOMAIN_CREDENTIALS_SERVICE_BROKER_REFUSED",
        );
      }
      expect(ran.stdout).toContain("repair-custody");
      expect(ran.stdout).toContain(
        join("/", "etc", "agent-credentials", "service-anchor.json"),
      );
    },
  );
});
