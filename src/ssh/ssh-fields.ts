export type SshFieldSource = {
  readonly uint8: () => number | undefined;
  readonly uint32: () => number | undefined;
  readonly bytes: () => Buffer | undefined;
  readonly text: () => string | undefined;
  readonly rest: () => Buffer;
  readonly finished: () => boolean;
};

export function readSshFields(buffer: Buffer, start = 0): SshFieldSource {
  let offset = start;
  const uint8 = (): number | undefined => {
    if (offset + 1 > buffer.length) return undefined;
    const value = buffer[offset];
    offset += 1;
    return value;
  };
  const uint32 = (): number | undefined => {
    if (offset + 4 > buffer.length) return undefined;
    const value = buffer.readUInt32BE(offset);
    offset += 4;
    return value;
  };
  const bytes = (): Buffer | undefined => {
    const length = uint32();
    if (length === undefined || offset + length > buffer.length) {
      return undefined;
    }
    const slice = buffer.subarray(offset, offset + length);
    offset += length;
    return slice;
  };
  return {
    uint8,
    uint32,
    bytes,
    text: () => bytes()?.toString("utf8"),
    rest: () => buffer.subarray(offset),
    finished: () => offset === buffer.length,
  };
}
