export const restartPolicy = {
  keepAlive: true,
  throttleIntervalSeconds: 10,
} as const;

export function formatRestartPolicy(): string {
  return [
    `<key>KeepAlive</key><${String(restartPolicy.keepAlive)}/>`,
    `<key>ThrottleInterval</key><integer>${String(restartPolicy.throttleIntervalSeconds)}</integer>`,
  ].join("\n");
}
