import { secretBindingLimit } from "./credential-policy.ts";
import type {
  AbsolutePath,
  SafeEnvVarName,
  SecretLabel,
} from "./secret-references.ts";

const serviceUserBrand: unique symbol = Symbol("ServiceUser");

export type ServiceUser = {
  readonly [serviceUserBrand]: "ServiceUser";
  readonly value: string;
};

const serviceUserPrefix = "_ac-";
const serviceLabelLimit = 28;

export function readServiceUser(label: SecretLabel): ServiceUser | undefined {
  if (label.value.length > serviceLabelLimit) return undefined;
  return Object.freeze({
    [serviceUserBrand]: "ServiceUser" as const,
    value: `${serviceUserPrefix}${label.value}`,
  });
}

type LaunchPlanDelivery = {
  readonly variable: SafeEnvVarName;
  readonly value: string;
};

export type LaunchPlan = {
  readonly serviceUser: ServiceUser;
  readonly logFile: AbsolutePath;
  readonly pidFile: AbsolutePath;
  readonly workingFolder: AbsolutePath;
  readonly executable: AbsolutePath;
  readonly args: readonly string[];
  readonly deliveries: readonly [LaunchPlanDelivery, ...LaunchPlanDelivery[]];
};

export type LaunchRefusal =
  | {
      readonly kind: "permanent";
      readonly cause:
        | "secret-missing"
        | "plan-over-limit"
        | "policy-invalid"
        | "rule-unapproved"
        | "custody-failed";
    }
  | {
      readonly kind: "temporary";
      readonly cause:
        | "secret-unavailable"
        | "state-unavailable"
        | "service-user-unavailable";
    };

export type LaunchAcknowledgement =
  | { readonly kind: "ready" }
  | { readonly kind: "failed"; readonly cause: string }
  | { readonly kind: "unavailable"; readonly reason: string };

const launchPlanFramesBrand: unique symbol = Symbol("LaunchPlanFrames");

type LaunchPlanFrames = {
  readonly [launchPlanFramesBrand]: "LaunchPlanFrames";
  readonly bytes: Uint8Array;
};

export type ServiceFrontSeam = {
  readonly handOff: (
    frames: LaunchPlanFrames,
  ) => Promise<LaunchAcknowledgement>;
};

export type LaunchPlanRefusal =
  | "path-over-limit"
  | "argument-over-limit"
  | "delivery-over-limit"
  | "secret-empty"
  | "secret-over-limit"
  | "text-holds-nul";

type LaunchPlanEncoding =
  | { readonly ok: true; readonly frames: LaunchPlanFrames }
  | { readonly ok: false; readonly reason: LaunchPlanRefusal };

type FieldBodies =
  | {
      readonly ok: true;
      readonly bodies: readonly FieldBody[];
    }
  | { readonly ok: false; readonly reason: LaunchPlanRefusal };

const launchPlanOp = 0x03;
const frameHeaderLength = 5;

const field = {
  outcome: 0x01,
  serviceUser: 0x02,
  log: 0x03,
  pid: 0x04,
  workingFolder: 0x05,
  executable: 0x06,
  argument: 0x07,
  delivery: 0x08,
  secret: 0x09,
  end: 0x0a,
} as const;

const outcomeStart = 0x00;
const outcomeByRefusal = { permanent: 0x01, temporary: 0x02 } as const;

const pathLimitBytes = 1_023;
const argumentLimitBytes = 4_096;
const argumentCountLimit = 64;
const argumentTextLimitBytes = 16_384;
const secretCountLimit = secretBindingLimit;
const secretLimitBytes = 48 * 1_024;

function utf8(text: string): Uint8Array {
  return Buffer.from(text, "utf8");
}

type FieldBody = readonly [number, Uint8Array];

type PathField = readonly [number, AbsolutePath];

function pathRefusal(
  paths: readonly PathField[],
  bodies: FieldBody[],
): LaunchPlanRefusal | undefined {
  for (const [pathField, path] of paths) {
    const body = utf8(path.value);
    if (body.includes(0)) return "text-holds-nul";
    if (body.length > pathLimitBytes) return "path-over-limit";
    bodies.push([pathField, body]);
  }
  return undefined;
}

function argumentRefusal(
  args: readonly string[],
  bodies: FieldBody[],
): LaunchPlanRefusal | undefined {
  if (args.length > argumentCountLimit) return "argument-over-limit";
  let argumentTextBytes = 0;
  for (const argument of args) {
    const body = utf8(argument);
    if (body.includes(0)) return "text-holds-nul";
    argumentTextBytes += body.length + 1;
    if (
      body.length > argumentLimitBytes ||
      argumentTextBytes > argumentTextLimitBytes
    )
      return "argument-over-limit";
    bodies.push([field.argument, body]);
  }
  return undefined;
}

function deliveryRefusal(
  deliveries: LaunchPlan["deliveries"],
  bodies: FieldBody[],
): LaunchPlanRefusal | undefined {
  if (deliveries.length > secretCountLimit) return "delivery-over-limit";
  for (const delivery of deliveries) {
    bodies.push([field.delivery, utf8(delivery.variable.value)]);
  }
  let secretBytes = 0;
  const zeroSecretBodies = (current?: Uint8Array): void => {
    if (current !== undefined) current.fill(0);
    for (const [tag, entry] of bodies) {
      if (tag === field.secret) entry.fill(0);
    }
  };
  for (const delivery of deliveries) {
    const body = utf8(delivery.value);
    if (body.length === 0) {
      zeroSecretBodies(body);
      return "secret-empty";
    }
    if (body.includes(0)) {
      zeroSecretBodies(body);
      return "text-holds-nul";
    }
    secretBytes += body.length;
    if (secretBytes > secretLimitBytes) {
      zeroSecretBodies(body);
      return "secret-over-limit";
    }
    bodies.push([field.secret, body]);
  }
  return undefined;
}

function startBodies(plan: LaunchPlan): FieldBodies {
  const bodies: FieldBody[] = [
    [field.outcome, Uint8Array.of(outcomeStart)],
    [field.serviceUser, utf8(plan.serviceUser.value)],
  ];
  const reason =
    pathRefusal(
      [
        [field.log, plan.logFile],
        [field.pid, plan.pidFile],
        [field.workingFolder, plan.workingFolder],
        [field.executable, plan.executable],
      ],
      bodies,
    ) ??
    argumentRefusal(plan.args, bodies) ??
    deliveryRefusal(plan.deliveries, bodies);
  return reason === undefined ? { ok: true, bodies } : { ok: false, reason };
}

export function checkLaunchPlanLimits(rule: {
  readonly executable: AbsolutePath;
  readonly workingFolder: AbsolutePath;
  readonly args: readonly string[];
}): LaunchPlanRefusal | undefined {
  return (
    pathRefusal(
      [
        [field.workingFolder, rule.workingFolder],
        [field.executable, rule.executable],
      ],
      [],
    ) ?? argumentRefusal(rule.args, [])
  );
}

function writeFrames(bodies: readonly FieldBody[]): LaunchPlanFrames {
  const count = new Uint8Array(4);
  new DataView(count.buffer).setUint32(0, bodies.length, false);
  const all = [...bodies, [field.end, count] as const];
  const total = all.reduce(
    (sum, [, body]) => sum + frameHeaderLength + 1 + body.length,
    0,
  );
  const frames = new Uint8Array(total);
  const view = new DataView(frames.buffer);
  let offset = 0;
  for (const [fieldTag, body] of all) {
    view.setUint8(offset, launchPlanOp);
    view.setUint32(offset + 1, body.length + 1, false);
    view.setUint8(offset + frameHeaderLength, fieldTag);
    frames.set(body, offset + frameHeaderLength + 1);
    if (fieldTag === field.secret) body.fill(0);
    offset += frameHeaderLength + 1 + body.length;
  }
  return { [launchPlanFramesBrand]: "LaunchPlanFrames", bytes: frames };
}

export function buildLaunchPlanFrames(plan: LaunchPlan): LaunchPlanEncoding {
  const fields = startBodies(plan);
  if (!fields.ok) return fields;
  return { ok: true, frames: writeFrames(fields.bodies) };
}

export function buildRefusalFrames(refusal: LaunchRefusal): LaunchPlanFrames {
  return writeFrames([
    [
      field.outcome,
      Buffer.concat([
        Uint8Array.of(outcomeByRefusal[refusal.kind]),
        utf8(refusal.cause),
      ]),
    ],
  ]);
}
