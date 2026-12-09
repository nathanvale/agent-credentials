import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";

const repositoryRoot = join(import.meta.dir, "..", "..");
const harnessPath = join(repositoryRoot, "scripts", "verify-linux-broker.sh");
const serviceTemplatePath = join(
  repositoryRoot,
  "docs",
  "credential-broker-service.txt",
);

describe("spec 4 ticket 3: Linux broker harness and systemd unit template", () => {
  test("verify-linux-broker.sh is executable, valid bash, and enforces custody and negative controls", () => {
    const stat = statSync(harnessPath);
    expect(stat.isFile()).toBe(true);
    expect((stat.mode & 0o111) !== 0).toBe(true);

    const syntax = spawnSync("bash", ["-n", harnessPath], {
      encoding: "utf8",
    });
    expect(syntax.status).toBe(0);
    expect(syntax.stderr).toBe("");

    const content = readFileSync(harnessPath, "utf8");
    expect(content).toContain("#!/usr/bin/env bash");
    expect(content).toContain("set -euo pipefail");
    expect(content).toContain("trap ");
    expect(content).toContain("setpriv");
    expect(content).toContain(
      "--no-compile-autoload-bunfig --no-compile-autoload-dotenv",
    );
    expect(content).toContain("NC1");
    expect(content).toContain("NC2");
    expect(content).toContain("NC3");
    expect(content).toContain("NC4");

    expect(content).not.toContain("setfacl");
    expect(content).not.toContain("pkill");
    expect(content).not.toContain("killall");
    expect(content).not.toMatch(/[\u2013\u2014]/u);
  });

  test("credential-broker-service.txt declares required systemd hardening directives", () => {
    const stat = statSync(serviceTemplatePath);
    expect(stat.isFile()).toBe(true);

    const content = readFileSync(serviceTemplatePath, "utf8");
    const requiredDirectives = [
      "[Unit]",
      "[Service]",
      "[Install]",
      "User=cred-broker",
      "Group=cred-broker",
      "SupplementaryGroups=",
      "CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_KILL",
      "AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_KILL",
      "NoNewPrivileges=no",
      "PrivateTmp=yes",
      "ProtectSystem=strict",
      "ProtectHome=yes",
      "RuntimeDirectory=agent-credentials",
      "RuntimeDirectoryMode=0755",
      "StateDirectory=agent-credentials",
      "StateDirectoryMode=0755",
      "ReadWritePaths=/var/lib/agent-credentials/state /run/agent-credentials",
      "ExecStart=/usr/local/libexec/agent-credentials/credential-broker --manifest /etc/agent-credentials/broker-manifest.json",
      "KillMode=mixed",
      "TimeoutStopSec=15",
    ];
    for (const directive of requiredDirectives) {
      expect(content).toContain(directive);
    }
    expect(content).not.toMatch(/[\u2013\u2014]/u);
  });
});
