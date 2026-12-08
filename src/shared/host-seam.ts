import { userInfo } from "node:os";
import { join } from "node:path";
import type { AdapterRegistry, OpVerifier } from "./credential-adapter.ts";
import type { AbsolutePath } from "./secret-references.ts";

export type HostSeam = {
  readonly userHome: string;
  readonly callerFolder: () => string;
  readonly environment: Readonly<Record<string, string | undefined>>;
};

export type BuildSettings = {
  readonly policyPath: AbsolutePath;
  readonly stateRoot: AbsolutePath;
  readonly opPath: AbsolutePath;
  readonly adapters: AdapterRegistry;
  readonly opVerifier: OpVerifier;
  readonly host: HostSeam;
};

export function buildChildEnvironment(
  userHome: string,
): Readonly<Record<string, string>> {
  return Object.freeze({
    PATH: [join("/", "usr", "bin"), join("/", "bin")].join(":"),
    LANG: "C",
    HOME: userHome,
  });
}

export function buildHostSeam(): HostSeam {
  return {
    userHome: userInfo().homedir,
    callerFolder: () => process.cwd(),
    environment: process.env,
  };
}
