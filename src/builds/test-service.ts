import type { ServiceFolders } from "../shared/host-seam.ts";
import { requireAbsolutePath } from "../shared/secret-references.ts";

declare const BUILD_HOST_UID: string | undefined;
declare const BUILD_DIAGNOSTICS_HOME: string | undefined;
declare const BUILD_SERVICE_LOG_FOLDER: string | undefined;
declare const BUILD_SERVICE_RUN_FOLDER: string | undefined;
declare const BUILD_SERVICE_STATE_FOLDER: string | undefined;
declare const BUILD_ROOT_OWNED_FOLDER: string | undefined;
declare const BUILD_EPOCH_SECONDS: string | undefined;

type ServiceBuildSettings = {
  readonly uid?: number;
  readonly environment?: Readonly<Record<string, string | undefined>>;
  readonly serviceFolders?: ServiceFolders;
  readonly chainTop?: string;
  readonly ownerUidForPath?: (path: string, statUid: number) => number;
  readonly readServiceUser?: () => Promise<{
    readonly kind: "found";
    readonly uid: number;
  }>;
  readonly epochSeconds?: () => number;
};

const wholeNumber = /^\d+$/;

function readRootOwnedFolder(): Pick<
  ServiceBuildSettings,
  "chainTop" | "ownerUidForPath" | "readServiceUser"
> {
  if (typeof BUILD_ROOT_OWNED_FOLDER !== "string") return {};
  const folder = BUILD_ROOT_OWNED_FOLDER;
  return {
    chainTop: folder,
    ownerUidForPath: (path, statUid) =>
      path === folder || path.startsWith(`${folder}/`) ? 0 : statUid,
    readServiceUser: () => Promise.resolve({ kind: "found", uid: 0 }),
  };
}

function readServiceFolders(): Pick<ServiceBuildSettings, "serviceFolders"> {
  if (
    typeof BUILD_SERVICE_LOG_FOLDER !== "string" ||
    typeof BUILD_SERVICE_RUN_FOLDER !== "string" ||
    typeof BUILD_SERVICE_STATE_FOLDER !== "string"
  ) {
    return {};
  }
  return {
    serviceFolders: {
      log: requireAbsolutePath(BUILD_SERVICE_LOG_FOLDER, "log"),
      run: requireAbsolutePath(BUILD_SERVICE_RUN_FOLDER, "run"),
      state: requireAbsolutePath(BUILD_SERVICE_STATE_FOLDER, "state"),
    },
  };
}

function readWholeNumber(raw: string): number | undefined {
  if (!wholeNumber.test(raw)) return undefined;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) ? parsed : undefined;
}

export function readServiceBuildSettings(): ServiceBuildSettings {
  const epochSeconds =
    typeof BUILD_EPOCH_SECONDS === "string"
      ? readWholeNumber(BUILD_EPOCH_SECONDS)
      : undefined;
  const uid =
    typeof BUILD_HOST_UID === "string"
      ? readWholeNumber(BUILD_HOST_UID)
      : undefined;
  return {
    ...readRootOwnedFolder(),
    ...readServiceFolders(),
    ...(epochSeconds === undefined ? {} : { epochSeconds: () => epochSeconds }),
    ...(uid === undefined ? {} : { uid }),
    ...(typeof BUILD_DIAGNOSTICS_HOME === "string"
      ? { environment: { XDG_STATE_HOME: BUILD_DIAGNOSTICS_HOME } }
      : {}),
  };
}
