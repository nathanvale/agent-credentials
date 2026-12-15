import {
  endFrame,
  launchPlanField,
  type Randomness,
  type RawFrame,
} from "./launch-plan-fixtures.ts";

type LaunchPlanMutation = {
  readonly name: string;
  readonly apply: (
    frames: readonly RawFrame[],
    random: Randomness,
  ) => RawFrame[];
};

function replaceBody(
  frames: readonly RawFrame[],
  index: number,
  body: Uint8Array,
): RawFrame[] {
  return frames.map((frame, at) =>
    at === index ? { field: frame.field, body } : frame,
  );
}

function indexOfField(frames: readonly RawFrame[], field: number): number {
  const index = frames.findIndex((frame) => frame.field === field);
  if (index < 0) throw new Error(`No frame holds field ${String(field)}.`);
  return index;
}

export const launchPlanMutations: readonly LaunchPlanMutation[] = [
  {
    name: "one frame dropped",
    apply: (frames, random) => {
      const dropped = random.integer(0, frames.length - 2);
      return frames.filter((_frame, at) => at !== dropped);
    },
  },
  {
    name: "end count absent",
    apply: (frames) => frames.slice(0, -1),
  },
  {
    name: "end count one too high",
    apply: (frames) => [...frames.slice(0, -1), endFrame(frames.length)],
  },
  {
    name: "end count one too low",
    apply: (frames) => [...frames.slice(0, -1), endFrame(frames.length - 2)],
  },
  {
    name: "end count with a fifth byte",
    apply: (frames) =>
      replaceBody(
        frames,
        frames.length - 1,
        Buffer.concat([
          frames.at(-1)?.body ?? new Uint8Array(0),
          Uint8Array.of(0),
        ]),
      ),
  },
  {
    name: "a frame after the end count",
    apply: (frames) => [...frames, endFrame(frames.length - 1)],
  },
  {
    name: "two neighbouring fields swapped",
    apply: (frames, random) => {
      const first = random.integer(0, 4);
      const swapped = [...frames];
      const left = swapped[first];
      const right = swapped[first + 1];
      if (left === undefined || right === undefined) {
        throw new Error("A plan holds at least six fields before its count.");
      }
      swapped[first] = right;
      swapped[first + 1] = left;
      return swapped;
    },
  },
  {
    name: "an unknown field",
    apply: (frames, random) => {
      const at = random.integer(0, frames.length - 1);
      return frames.map((frame, index) =>
        index === at
          ? { field: random.pick([0x00, 0x0b, 0x7f, 0xff]), body: frame.body }
          : frame,
      );
    },
  },
  {
    name: "a NUL byte inside a text field",
    apply: (frames, random) => {
      const at = random.integer(1, frames.length - 2);
      const body = frames[at]?.body ?? new Uint8Array(0);
      const cut = random.integer(0, body.length);
      return replaceBody(
        frames,
        at,
        Buffer.concat([
          body.subarray(0, cut),
          Uint8Array.of(0),
          body.subarray(cut),
        ]),
      );
    },
  },
  {
    name: "a relative path",
    apply: (frames, random) => {
      const at = indexOfField(
        frames,
        random.pick([
          launchPlanField.log,
          launchPlanField.pid,
          launchPlanField.workingFolder,
          launchPlanField.executable,
        ]),
      );
      const body = Uint8Array.from(frames[at]?.body ?? new Uint8Array(0));
      body[0] = 0x2e;
      return replaceBody(frames, at, body);
    },
  },
  {
    name: "a Service user without the _ac- prefix",
    apply: (frames) => replaceBody(frames, 1, Buffer.from("root", "ascii")),
  },
  {
    name: "a delivery named PATH",
    apply: (frames) =>
      replaceBody(
        frames,
        indexOfField(frames, launchPlanField.delivery),
        Buffer.from("PATH", "ascii"),
      ),
  },
  {
    name: "a delivery name holding an equals sign",
    apply: (frames) =>
      replaceBody(
        frames,
        indexOfField(frames, launchPlanField.delivery),
        Buffer.from("A=B", "ascii"),
      ),
  },
  {
    name: "a second secret for one delivery",
    apply: (frames) => {
      const at = indexOfField(frames, launchPlanField.secret);
      const secret = frames[at];
      if (secret === undefined) throw new Error("A plan holds a secret.");
      return [...frames.slice(0, at + 1), secret, endFrame(frames.length)];
    },
  },
  {
    name: "an empty secret",
    apply: (frames) =>
      replaceBody(
        frames,
        indexOfField(frames, launchPlanField.secret),
        new Uint8Array(0),
      ),
  },
  {
    name: "an empty frame",
    apply: (frames, random) => {
      const at = random.integer(0, frames.length - 1);
      return frames.map((frame, index) =>
        index === at ? { field: -1, body: new Uint8Array(0) } : frame,
      );
    },
  },
];

export function payloadsOf(frames: readonly RawFrame[]): Uint8Array[] {
  return frames.map((frame) =>
    frame.field < 0
      ? new Uint8Array(0)
      : Buffer.concat([Uint8Array.of(frame.field), frame.body]),
  );
}
