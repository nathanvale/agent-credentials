import { afterEach, describe, expect, test } from "bun:test";
import {
  chmodSync,
  mkdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import {
  readTrustAnchor,
  serviceTrustAnchorPath,
} from "../../src/policy/trust-anchor.ts";
import { readCredentialPolicy } from "../../src/policy/credential-policy.ts";
import { buildServiceAccountAdapter } from "../../src/adapters/service-account-adapter.ts";
import { buildSha256Verifier } from "../../src/adapters/one-password-cli.ts";
import {
  type CredentialAdapter,
  type CredentialAdapterName,
} from "../../src/shared/credential-adapter.ts";
import { requireAbsolutePath } from "../../src/shared/secret-references.ts";
import {
  captureReleaseCli,
  createBrokerTestFixture,
} from "../support/broker-fixtures.ts";
import {
  makeFixtureId,
  makeFixtureOpReference,
  sha256Hex,
  writeOpDouble,
  writePolicyFile,
} from "../support/credentials-fixtures.ts";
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

function rootOwnedHostFor(
  base: ReturnType<typeof createBrokerTestFixture>["host"],
  rootPaths: readonly string[],
) {
  const rootSet = new Set(rootPaths);
  return {
    ...base,
    ownerUidForPath: (pathValue: string, statUid: number): number =>
      rootSet.has(pathValue) ? 0 : base.ownerUidForPath(pathValue, statUid),
  };
}

describe("Spec 8 T4: local-linux-service Trust anchor and non-root read isolation", () => {
  test("serviceTrustAnchorPath points to /etc/agent-credentials/service-anchor.json", () => {
    expect(serviceTrustAnchorPath().value).toBe(
      join("/", "etc", "agent-credentials", "service-anchor.json"),
    );
  });

  test("readTrustAnchor parses a valid local-linux-service anchor with policyPath and opSha256 on Linux", () => {
    const fx = createBrokerTestFixture("ac103-service-anchor-ok-");
    trackRoot(fx.root);
    const serviceAnchorFile = join(fx.etcDir, "service-anchor.json");
    const opSha = sha256Hex("op-binary-bytes");
    writeTrustAnchorFile(serviceAnchorFile, {
      kind: "local-linux-service",
      policyPath: fx.policyPath,
      opSha256: opSha,
    });

    const parsed = readTrustAnchor(
      requireAbsolutePath(serviceAnchorFile, "serviceAnchorPath"),
      rootOwnedHostFor(fx.host, [serviceAnchorFile]),
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.anchor.kind).toBe("local-linux-service");
    if (parsed.anchor.kind !== "local-linux-service") return;
    expect(parsed.anchor.policyPath.value).toBe(fx.policyPath);
    expect(parsed.anchor.opSha256.value).toBe(opSha);
    expect(parsed.anchor.opPath.value).toBe(join("/", "usr", "bin", "op"));
  });

  test("local-linux-service anchor rejects darwin platform and rejects invalid or tampered fields across generated cases", () => {
    const fx = createBrokerTestFixture("ac103-service-anchor-bad-");
    trackRoot(fx.root);
    const serviceAnchorFile = join(fx.etcDir, "service-anchor.json");
    const anchorPath = requireAbsolutePath(
      serviceAnchorFile,
      "serviceAnchorPath",
    );
    const opSha = sha256Hex("valid-op");

    const host = rootOwnedHostFor(fx.host, [serviceAnchorFile]);
    writeTrustAnchorFile(serviceAnchorFile, {
      kind: "local-linux-service",
      policyPath: fx.policyPath,
      opSha256: opSha,
    });
    expect(
      readTrustAnchor(anchorPath, { ...host, platform: "darwin" }),
    ).toEqual({
      ok: false,
      reason: "unsupported-platform",
    });

    const invalidPayloads: readonly unknown[] = [
      { kind: "local-linux-service" },
      { kind: "local-linux-service", policyPath: fx.policyPath },
      { kind: "local-linux-service", opSha256: opSha },
      {
        kind: "local-linux-service",
        policyPath: "relative/policy.json",
        opSha256: opSha,
      },
      {
        kind: "local-linux-service",
        policyPath: fx.policyPath,
        opSha256: "not-a-sha256",
      },
      {
        kind: "local-linux-service",
        policyPath: fx.policyPath,
        opSha256: opSha,
        opPath: "relative/op",
      },
      {
        kind: "local-linux-service",
        policyPath: fx.policyPath,
        opSha256: opSha,
        policySha256: "bad-digest",
      },
      {
        kind: "local-linux-service",
        policyPath: fx.policyPath,
        opSha256: opSha,
        unexpectedKey: true,
      },
    ];

    for (const payload of invalidPayloads) {
      writeTrustAnchorFile(serviceAnchorFile, payload);
      expect(readTrustAnchor(anchorPath, host)).toEqual({
        ok: false,
        reason: "anchor-invalid",
      });
    }
  });

  test("negative control: unprivileged tamper (non-root owner, writable mode, or symlink) on service-anchor.json is refused", () => {
    const fx = createBrokerTestFixture("ac103-service-anchor-tamper-");
    trackRoot(fx.root);
    const serviceAnchorFile = join(fx.etcDir, "service-anchor.json");
    const anchorPath = requireAbsolutePath(
      serviceAnchorFile,
      "serviceAnchorPath",
    );
    const opSha = sha256Hex("valid-op");

    const host = rootOwnedHostFor(fx.host, [serviceAnchorFile]);
    writeTrustAnchorFile(serviceAnchorFile, {
      kind: "local-linux-service",
      policyPath: fx.policyPath,
      opSha256: opSha,
    });
    expect(readTrustAnchor(anchorPath, host).ok).toBe(true);

    chmodSync(serviceAnchorFile, 0o664);
    expect(readTrustAnchor(anchorPath, host)).toEqual({
      ok: false,
      reason: "anchor-unreadable",
    });
    chmodSync(serviceAnchorFile, 0o644);

    const nonRootOwnedHost = {
      ...fx.host,
      ownerUidForPath: (pathValue: string, statUid: number): number =>
        pathValue === serviceAnchorFile
          ? 1001
          : fx.host.ownerUidForPath(pathValue, statUid),
    };
    expect(readTrustAnchor(anchorPath, nonRootOwnedHost)).toEqual({
      ok: false,
      reason: "anchor-unreadable",
    });

    const symlinkAnchor = join(fx.etcDir, "service-anchor-link.json");
    symlinkSync(serviceAnchorFile, symlinkAnchor);
    expect(
      readTrustAnchor(
        requireAbsolutePath(symlinkAnchor, "symlinkAnchor"),
        fx.host,
      ),
    ).toEqual({
      ok: false,
      reason: "anchor-unreadable",
    });
  });

  test("non-root caller reads local-linux-service anchor and policy metadata without invoking Credential broker", async () => {
    const fx = createBrokerTestFixture("ac103-service-nonroot-");
    trackRoot(fx.root);
    const op = writeOpDouble(fx.root, {
      recordFile: join(fx.root, "op.jsonl"),
      secretValue: "unused-secret",
    });
    const tokenDir = join(fx.etcDir, "tokens");
    mkdirSync(tokenDir, { recursive: true, mode: 0o700 });
    chmodSync(tokenDir, 0o700);
    const tokenPath = join(tokenDir, "service-token");
    writeFileSync(tokenPath, "ops_fixture_token\n", { mode: 0o400 });
    chmodSync(tokenPath, 0o400);
    const policyPath = writePolicyFile(fx.etcDir, "service-policy.json", {
      scopes: {
        "svc-scope": {
          adapter: "service-account",
          vaultId: makeFixtureId("a"),
          tokenSource: { kind: "host-secret-file", path: tokenPath },
        },
      },
      rules: [],
      serviceRules: [
        {
          label: "world-library",
          name: "World Library",
          executable: join(fx.root, "server"),
          args: [],
          cwd: fx.root,
          secrets: [
            {
              scope: "svc-scope",
              reference: makeFixtureOpReference("a", "b", "api-key"),
              delivery: { kind: "env", variable: "API_KEY" },
            },
          ],
        },
      ],
    });
    chmodSync(policyPath, 0o640);
    const serviceAnchorFile = join(fx.etcDir, "service-anchor.json");
    writeTrustAnchorFile(serviceAnchorFile, {
      kind: "local-linux-service",
      policyPath,
      opPath: op.path,
      opSha256: op.sha256,
    });

    let brokerTouched = false;
    const nonRootHost = {
      ...rootOwnedHostFor(fx.host, [
        serviceAnchorFile,
        policyPath,
        tokenDir,
        tokenPath,
      ]),
      uid: 1001,
    };
    const anchorRead = readTrustAnchor(
      requireAbsolutePath(serviceAnchorFile, "serviceAnchorPath"),
      nonRootHost,
    );
    expect(anchorRead.ok).toBe(true);
    if (!anchorRead.ok || anchorRead.anchor.kind !== "local-linux-service") {
      return;
    }

    const adapter = buildServiceAccountAdapter({
      opPath: anchorRead.anchor.opPath,
      opVerifier: buildSha256Verifier(anchorRead.anchor.opSha256.value),
      userHome: nonRootHost.userHome,
      host: nonRootHost,
      platform: "linux",
    });
    const adapters = new Map<CredentialAdapterName, CredentialAdapter>([
      [adapter.name, adapter],
    ]);
    const policyRead = readCredentialPolicy(
      anchorRead.anchor.policyPath,
      adapters,
      nonRootHost,
      { policyMode: "root-chain" },
    );
    expect(policyRead).toMatchObject({ ok: true });
    if (!policyRead.ok) return;
    expect(policyRead.policy.serviceRules).toHaveLength(1);
    expect(policyRead.policy.serviceRules[0]?.label.value).toBe(
      "world-library",
    );

    const ran = await captureReleaseCli(
      ["service", "launch", "--label", "world-library", "--json"],
      nonRootHost,
      {
        trustAnchorPath: requireAbsolutePath(
          serviceAnchorFile,
          "serviceAnchorPath",
        ),
        socketSeam: {
          startServer: () => Promise.reject(new Error("unused")),
          connect: () => {
            brokerTouched = true;
            return Promise.reject(new Error("broker must not be called"));
          },
        },
      },
    );
    expect(brokerTouched).toBe(false);
    expect(ran.exitCode).toBe(3);
    expect(ran.stdout).toContain("DOMAIN_CREDENTIALS_SERVICE_NOT_ROOT");
  });

  test("local-linux-service anchor routes root service launch locally using anchor policyPath and opSha256", async () => {
    const fx = createBrokerTestFixture("ac103-service-root-route-");
    trackRoot(fx.root);
    const op = writeOpDouble(fx.root, {
      recordFile: join(fx.root, "op.jsonl"),
      secretValue: "unused-secret",
    });
    const policyDir = join(fx.chainTop, "svc-policy");
    mkdirSync(policyDir, { recursive: true, mode: 0o755 });
    const policyPath = writePolicyFile(policyDir, "policy.json", {
      scopes: {},
      rules: [],
      serviceRules: [],
    });
    chmodSync(policyPath, 0o640);
    const serviceAnchorFile = join(fx.etcDir, "service-anchor.json");
    writeTrustAnchorFile(serviceAnchorFile, {
      kind: "local-linux-service",
      policyPath,
      opPath: op.path,
      opSha256: op.sha256,
    });

    const ran = await captureReleaseCli(
      ["service", "launch", "--label", "missing-rule", "--json"],
      {
        ...rootOwnedHostFor(fx.host, [
          serviceAnchorFile,
          policyDir,
          policyPath,
        ]),
        uid: 0,
      },
      {
        trustAnchorPath: requireAbsolutePath(
          serviceAnchorFile,
          "serviceAnchorPath",
        ),
      },
    );
    expect(ran.exitCode).toBe(3);
    expect(ran.stdout).toContain("DOMAIN_CREDENTIALS_UNAPPROVED");
  });
});
