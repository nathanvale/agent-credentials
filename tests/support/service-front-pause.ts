import {
  closeSync,
  constants,
  openSync,
  rmSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";
import {
  type FrontRun,
  mustRun,
  pausePointNames,
  waitForPath,
} from "./service-front-fixtures.ts";

type PausePointName = (typeof pausePointNames)[number];

type PauseControl = {
  readonly arm: (name: PausePointName) => void;
  readonly reached: (name: PausePointName, run: FrontRun) => Promise<void>;
  readonly resume: (name: PausePointName) => void;
  readonly release: () => void;
};

export function buildPauseControl(pauseFolder: string): PauseControl {
  const held: number[] = [];
  const resumePath = (name: string): string =>
    join(pauseFolder, `${name}.resume`);
  return {
    arm: (name) => {
      rmSync(join(pauseFolder, `${name}.reached`), { force: true });
      rmSync(resumePath(name), { force: true });
      mustRun(
        [join("/", "usr", "bin", "mkfifo"), resumePath(name)],
        pauseFolder,
      );
    },
    reached: (name, run) =>
      waitForPath(
        join(pauseFolder, `${name}.reached`),
        run,
        `pause point ${name}`,
      ),
    resume: (name) => {
      const fd = openSync(resumePath(name), constants.O_RDWR);
      held.push(fd);
      writeSync(fd, "g");
    },
    release: () => {
      for (const fd of held.splice(0)) closeSync(fd);
      for (const name of pausePointNames) {
        rmSync(resumePath(name), { force: true });
        rmSync(join(pauseFolder, `${name}.reached`), { force: true });
      }
    },
  };
}

export function compileSecretHolder(folder: string): string {
  const source = join(folder, "holder.c");
  const holder = join(folder, "holder");
  writeFileSync(
    source,
    "#include <unistd.h>\nint main(void) { for (;;) pause(); }\n",
  );
  if (process.platform === "darwin") {
    mustRun(
      [
        "clang",
        "-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null",
        source,
        "-o",
        holder,
      ],
      folder,
    );
    mustRun(
      ["codesign", "--force", "--options", "runtime", "--sign", "-", holder],
      folder,
    );
    return holder;
  }
  const compiler = Bun.which("clang") ?? Bun.which("cc") ?? Bun.which("gcc");
  if (compiler === null) {
    throw new Error(
      "A C compiler (clang, cc, or gcc) is required to compile the secret holder on Linux. Repair: install clang or gcc, then rerun the test.",
    );
  }
  mustRun([compiler, source, "-o", holder], folder);
  return holder;
}
