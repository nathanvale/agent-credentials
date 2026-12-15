import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { testFolder } from "../support/test-folder.ts";

const fixedServicePath = [join("/", "usr", "bin"), join("/", "bin")].join(":");
const hardeningFlags = [
  "--no-compile-autoload-dotenv",
  "--no-compile-autoload-bunfig",
] as const;

const serverSource = `import { writeFileSync } from "node:fs";
writeFileSync(
  process.argv[2] ?? "",
  JSON.stringify({
    planted: process.env.ACTEST_PLANTED ?? null,
    preloaded: Reflect.get(globalThis, "ACTEST_PRELOADED") ?? null,
    environmentNames: Object.keys(process.env).sort(),
  }),
);
`;

type ServerReport = {
  readonly planted: string | null;
  readonly preloaded: string | null;
  readonly environmentNames: readonly string[];
};

describe("a compiled server started in a Working folder that holds a planted .env and bunfig.toml", () => {
  let root: string | undefined;

  function requireRoot(): string {
    if (root === undefined) throw new Error("No workspace was built.");
    return root;
  }

  function plant(folder: string): void {
    mkdirSync(folder, { recursive: true });
    writeFileSync(join(folder, ".env"), "ACTEST_PLANTED=from-dotenv\n");
    writeFileSync(join(folder, "bunfig.toml"), 'preload = ["./preload.ts"]\n');
    writeFileSync(
      join(folder, "preload.ts"),
      'Reflect.set(globalThis, "ACTEST_PRELOADED", "ran");\n',
    );
  }

  function compile(name: string, flags: readonly string[]): string {
    const outfile = join(requireRoot(), "bin", name);
    const built = Bun.spawnSync(
      [
        process.execPath,
        "build",
        "--compile",
        ...flags,
        join(requireRoot(), "source", "server.ts"),
        "--outfile",
        outfile,
      ],
      {
        cwd: join(requireRoot(), "source"),
        env: { ...process.env },
        stdout: "pipe",
        stderr: "pipe",
        timeout: 120_000,
      },
    );
    if (built.exitCode !== 0) {
      throw new Error(
        `bun build --compile ${flags.join(" ")} failed (exit ${String(built.exitCode)}): ${built.stderr.toString()} Rerun: bun run test tests/contract/service-working-folder.test.ts`,
      );
    }
    return outfile;
  }

  function runServer(binary: string, workingFolder: string): ServerReport {
    const reportFile = join(
      requireRoot(),
      `${dirname(binary) === workingFolder ? "beside" : "work"}-${String(performance.now())}.json`,
    );
    const ran = Bun.spawnSync([binary, reportFile], {
      cwd: workingFolder,
      env: { PATH: fixedServicePath },
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
      timeout: 30_000,
    });
    if (ran.exitCode !== 0) {
      throw new Error(
        `The fixture server exited ${String(ran.exitCode)}: ${ran.stderr.toString()}`,
      );
    }
    const parsed: unknown = JSON.parse(readFileSync(reportFile, "utf8"));
    const fields = new Map<string, unknown>(
      typeof parsed === "object" && parsed !== null
        ? Object.entries(parsed)
        : [],
    );
    const text = (key: string): string | null => {
      const value = fields.get(key);
      return typeof value === "string" ? value : null;
    };
    const names: unknown = fields.get("environmentNames");
    return {
      planted: text("planted"),
      preloaded: text("preloaded"),
      environmentNames: Array.isArray(names) ? names.map(String) : [],
    };
  }

  let hardened = "";
  let defaultBuild = "";

  beforeAll(() => {
    root = testFolder("ac102-working-folder-");
    mkdirSync(join(root, "source"));
    writeFileSync(join(root, "source", "server.ts"), serverSource);
    plant(join(root, "work"));
    plant(join(root, "bin"));
    hardened = compile("hardened-server", hardeningFlags);
    defaultBuild = compile("default-server", []);
  }, 300_000);

  afterAll(() => {
    if (root !== undefined) rmSync(root, { recursive: true, force: true });
  });

  test("[positive control] a server compiled with Bun's default autoload takes the planted variable and runs the planted preload", () => {
    expect(runServer(defaultBuild, join(requireRoot(), "work"))).toEqual({
      planted: "from-dotenv",
      preloaded: "ran",
      environmentNames: ["ACTEST_PLANTED", "PATH"],
    });
  });

  test("a server compiled with --no-compile-autoload-dotenv --no-compile-autoload-bunfig ignores both, in its Working folder", () => {
    expect(runServer(hardened, join(requireRoot(), "work"))).toEqual({
      planted: null,
      preloaded: null,
      environmentNames: ["PATH"],
    });
  });

  test("the same server ignores a .env and bunfig.toml planted beside the binary when started in that folder", () => {
    expect(runServer(hardened, join(requireRoot(), "bin"))).toEqual({
      planted: null,
      preloaded: null,
      environmentNames: ["PATH"],
    });
  });
});
