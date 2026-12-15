const readOnceSecretConsumedCode = "READ_ONCE_SECRET_CONSUMED";

export class ReadOnceSecret {
  #value: string | undefined;

  constructor(value: string) {
    this.#value = value;
  }

  consume(): string {
    const current = this.#value;
    this.#value = undefined;
    if (current === undefined) {
      throw new Error(
        `${readOnceSecretConsumedCode}: ReadOnceSecret has already been consumed.`,
      );
    }
    return current;
  }

  discard(): void {
    this.#value = undefined;
  }

  toString(): string {
    return "[REDACTED]";
  }

  toJSON(): string {
    return "[REDACTED]";
  }
}

Object.defineProperty(
  ReadOnceSecret.prototype,
  Symbol.for("nodejs.util.inspect.custom"),
  {
    value: (): string => "[REDACTED]",
    enumerable: false,
    configurable: true,
  },
);
