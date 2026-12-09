import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import { join, posix } from "node:path";

const repositoryRoot = join(import.meta.dir, "..", "..");
const harnessPath = join(repositoryRoot, "scripts", "verify-linux-broker.sh");
const helperPath = join(repositoryRoot, "scripts", "verify-linux-broker.py");
const serviceTemplatePath = join(
  repositoryRoot,
  "docs",
  "credential-broker-service.txt",
);

type ParsedUnit = {
  readonly sections: ReadonlyMap<string, ReadonlyMap<string, string>>;
  readonly allKeysBySection: ReadonlyMap<string, readonly string[]>;
};

function parseSystemdUnit(content: string): ParsedUnit {
  const sections = new Map<string, Map<string, string>>();
  const allKeysBySection = new Map<string, string[]>();
  let currentSection: string | undefined;

  for (const rawLine of content.split(/\r?\n/u)) {
    const trimmed = rawLine.trim();
    if (
      trimmed.length === 0 ||
      trimmed.startsWith("#") ||
      trimmed.startsWith(";")
    ) {
      continue;
    }
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      currentSection = trimmed.slice(1, -1).trim();
      if (!sections.has(currentSection)) {
        sections.set(currentSection, new Map());
        allKeysBySection.set(currentSection, []);
      }
      continue;
    }
    if (currentSection === undefined) {
      continue;
    }
    const separatorIndex = trimmed.indexOf("=");
    if (separatorIndex <= 0) {
      continue;
    }
    const key = trimmed.slice(0, separatorIndex).trim();
    const value = trimmed.slice(separatorIndex + 1).trim();
    sections.get(currentSection)?.set(key, value);
    allKeysBySection.get(currentSection)?.push(key);
  }

  return { sections, allKeysBySection };
}

describe("spec 4 ticket 3: Linux broker harness and systemd unit template", () => {
  test("systemd unit parser ignores comments and applies last-wins semantics", () => {
    const commentedSample = [
      "[Service]",
      "# NoNewPrivileges=yes",
      "; RestrictSUIDSGID=yes",
      "User=cred-broker",
    ].join("\n");
    const parsedCommented = parseSystemdUnit(commentedSample);
    expect(
      parsedCommented.sections.get("Service")?.get("NoNewPrivileges"),
    ).toBe(undefined);
    expect(
      parsedCommented.sections.get("Service")?.get("RestrictSUIDSGID"),
    ).toBe(undefined);

    const overriddenSample = [
      "[Service]",
      "NoNewPrivileges=yes",
      "NoNewPrivileges=no",
    ].join("\n");
    const parsedOverridden = parseSystemdUnit(overriddenSample);
    expect(
      parsedOverridden.sections.get("Service")?.get("NoNewPrivileges"),
    ).toBe("no");
    expect(parsedOverridden.allKeysBySection.get("Service")).toEqual([
      "NoNewPrivileges",
      "NoNewPrivileges",
    ]);
  });

  test("credential-broker-service.txt parses cleanly with required hardening directives and no StateDirectory", () => {
    const stat = statSync(serviceTemplatePath);
    expect(stat.isFile()).toBe(true);

    const content = readFileSync(serviceTemplatePath, "utf8");
    const etcGroupPath = posix.join("/", "etc", "group");
    const manifestPath = posix.join(
      "/",
      "etc",
      "agent-credentials",
      "broker-manifest.json",
    );
    const statePath = posix.join(
      "/",
      "var",
      "lib",
      "agent-credentials",
      "state",
    );
    const runtimePath = posix.join("/", "run", "agent-credentials");
    const brokerBinaryPath = posix.join(
      "/",
      "usr",
      "local",
      "libexec",
      "agent-credentials",
      "credential-broker",
    );
    expect(content).not.toMatch(/[\u2013\u2014]/u);
    expect(content).toContain(etcGroupPath);

    const parsed = parseSystemdUnit(content);
    const unit = parsed.sections.get("Unit");
    const service = parsed.sections.get("Service");
    const install = parsed.sections.get("Install");

    expect(unit?.get("ConditionPathExists")).toBe(manifestPath);
    expect(service?.get("User")).toBe("cred-broker");
    expect(service?.get("Group")).toBe("cred-broker");
    expect(service?.get("SupplementaryGroups")).toBe("");
    expect(service?.get("CapabilityBoundingSet")).toBe(
      "CAP_SETUID CAP_SETGID CAP_KILL",
    );
    expect(service?.get("AmbientCapabilities")).toBe(
      "CAP_SETUID CAP_SETGID CAP_KILL",
    );
    expect(service?.get("NoNewPrivileges")).toBe("yes");
    expect(service?.get("RestrictSUIDSGID")).toBe("yes");
    expect(service?.get("PrivateTmp")).toBe("yes");
    expect(service?.get("ProtectSystem")).toBe("strict");
    expect(service?.get("ProtectHome")).toBe("yes");
    expect(service?.get("RuntimeDirectory")).toBe("agent-credentials");
    expect(service?.get("RuntimeDirectoryMode")).toBe("0755");
    expect(service?.get("ReadWritePaths")).toBe(`${statePath} ${runtimePath}`);
    expect(service?.get("ExecStart")).toBe(
      `${brokerBinaryPath} --manifest ${manifestPath}`,
    );
    expect(service?.get("KillMode")).toBe("mixed");
    expect(service?.get("TimeoutStopSec")).toBe("15");
    expect(service?.get("SuccessExitStatus")).toBe("143");
    expect(service?.get("StateDirectory")).toBe(undefined);
    expect(service?.get("StateDirectoryMode")).toBe(undefined);
    expect(install?.get("WantedBy")).toBe("multi-user.target");
  });

  test("verify-linux-broker.sh handles CLI flags, syntax, custody guards, and negative controls", () => {
    const stat = statSync(harnessPath);
    expect(stat.isFile()).toBe(true);
    expect((stat.mode & 0o111) !== 0).toBe(true);

    const syntax = spawnSync("bash", ["-n", harnessPath], {
      encoding: "utf8",
    });
    expect(syntax.status).toBe(0);
    expect(syntax.stderr).toBe("");

    const helpRun = spawnSync(harnessPath, ["--help"], {
      encoding: "utf8",
    });
    expect(helpRun.status).toBe(0);
    expect(helpRun.stdout).toContain("Usage:");

    const bogusRun = spawnSync(harnessPath, ["--bogus-flag"], {
      encoding: "utf8",
    });
    expect(bogusRun.status).toBe(1);
    expect(bogusRun.stderr).toContain("Repair:");

    const missingImageValueRun = spawnSync(
      harnessPath,
      ["--image", "--in-container"],
      {
        encoding: "utf8",
      },
    );
    expect(missingImageValueRun.status).toBe(1);
    expect(missingImageValueRun.stderr).toContain("Repair:");

    const helperStat = statSync(helperPath);
    expect(helperStat.isFile()).toBe(true);
    const pyCompile = spawnSync(
      "python3",
      [
        "-B",
        "-c",
        "import sys; compile(open(sys.argv[1], encoding='utf-8').read(), sys.argv[1], 'exec')",
        helperPath,
      ],
      {
        encoding: "utf8",
      },
    );
    expect(pyCompile.status).toBe(0);
    expect(pyCompile.stderr).toBe("");

    const content = readFileSync(harnessPath, "utf8");
    const helperContent = readFileSync(helperPath, "utf8");
    const combined = `${content}\n${helperContent}`;

    expect(content).toContain("#!/usr/bin/env bash");
    expect(content).toContain("set -euo pipefail");
    expect(content).toContain("--no-new-privs");
    expect(content).toContain("NoNewPrivs");
    expect(content).toContain("--init-groups");
    expect(content).toContain("VERIFY_LINUX_BROKER_RUN");
    expect(content).toContain("buildLaunchShim");
    expect(content).toContain("timeout 10");
    expect(content).toContain("manifest-unreadable");
    expect(content).toContain("manifest-invalid");
    expect(content).toContain("hardening failed (root-uid)");
    expect(content).toContain("Proof 5");
    expect(content).toContain("sudo -l -U agent");
    expect(content).toContain("exit 130");
    expect(content).toContain("exit 143");
    expect(content).toContain('[ ! -L "$existing_path" ]');
    expect(content).toContain("verify-agent-caps");
    expect(content).toContain("verify-broker-caps");
    expect(content).toContain("verify-hang-signal");
    expect(content).toContain(
      "--no-compile-autoload-bunfig --no-compile-autoload-dotenv",
    );
    expect(helperContent).toContain("noNewPrivs");
    expect(helperContent).toContain("policy.json");
    expect(helperContent).toContain("broker-manifest.json");
    expect(helperContent).toContain("broker.log");
    expect(helperContent).toContain("hang-signal.json");
    expect(helperContent).toContain("(1 << 5) | (1 << 6) | (1 << 7)");

    expect(combined).not.toContain("setfacl");
    expect(combined).not.toContain("pkill");
    expect(combined).not.toContain("killall");
    expect(combined).not.toMatch(/[\u2013\u2014]/u);
  });
});
