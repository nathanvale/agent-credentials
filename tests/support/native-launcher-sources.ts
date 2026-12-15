export const frameHarnessSource = `#include "keychain-pipe-frame.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>

static void test_safe_name(void) {
  const uint8_t ok_ascii[] = "com.example.service";
  assert(keychain_pipe_safe_name(ok_ascii, sizeof(ok_ascii) - 1U));
  const uint8_t ok_utf8[] = {0xC3U, 0xA9U, 0xE2U, 0x82U, 0xACU, 0xF0U, 0x9FU, 0x94U, 0x91U};
  assert(keychain_pipe_safe_name(ok_utf8, sizeof(ok_utf8)));
  assert(!keychain_pipe_safe_name(NULL, 1U));
  assert(!keychain_pipe_safe_name(ok_ascii, 0U));
  const uint8_t has_nul[] = {'a', 0x00U, 'b'};
  assert(!keychain_pipe_safe_name(has_nul, sizeof(has_nul)));
  const uint8_t overlong2[] = {0xC0U, 0xAFU};
  assert(!keychain_pipe_safe_name(overlong2, sizeof(overlong2)));
  const uint8_t overlong3[] = {0xE0U, 0x80U, 0xAFU};
  assert(!keychain_pipe_safe_name(overlong3, sizeof(overlong3)));
  const uint8_t surrogate[] = {0xEDU, 0xA0U, 0x80U};
  assert(!keychain_pipe_safe_name(surrogate, sizeof(surrogate)));
  const uint8_t too_high[] = {0xF4U, 0x90U, 0x80U, 0x80U};
  assert(!keychain_pipe_safe_name(too_high, sizeof(too_high)));
  const uint8_t truncated[] = {0xE2U, 0x82U};
  assert(!keychain_pipe_safe_name(truncated, sizeof(truncated)));
}

static void test_read_reference(void) {
  const uint8_t valid[] = {0x00U, 0x03U, 's', 'v', 'c', 0x00U, 0x04U, 'a', 'c', 'c', 't'};
  KeychainPipeReference ref;
  assert(keychain_pipe_read_reference(valid, sizeof(valid), &ref));
  assert(ref.service_limit == 3U && memcmp(ref.service, "svc", 3U) == 0);
  assert(ref.account_limit == 4U && memcmp(ref.account, "acct", 4U) == 0);

  const uint8_t trailing[] = {0x00U, 0x03U, 's', 'v', 'c', 0x00U, 0x04U, 'a', 'c', 'c', 't', 'x'};
  assert(!keychain_pipe_read_reference(trailing, sizeof(trailing), &ref));
  const uint8_t empty_svc[] = {0x00U, 0x00U, 0x00U, 0x01U, 'a'};
  assert(!keychain_pipe_read_reference(empty_svc, sizeof(empty_svc), &ref));
  const uint8_t empty_acct[] = {0x00U, 0x01U, 's', 0x00U, 0x00U};
  assert(!keychain_pipe_read_reference(empty_acct, sizeof(empty_acct), &ref));
  const uint8_t short_buf[] = {0x00U, 0x01U};
  assert(!keychain_pipe_read_reference(short_buf, sizeof(short_buf), &ref));
  const uint8_t nul_acct[] = {0x00U, 0x01U, 's', 0x00U, 0x02U, 'a', 0x00U};
  assert(!keychain_pipe_read_reference(nul_acct, sizeof(nul_acct), &ref));
}

static bool is_none_cmd(int n, const char *const *a) {
  return keychain_pipe_command_limits(n, a).command == KEYCHAIN_PIPE_COMMAND_NONE;
}

static void test_command_limit(void) {
  assert(is_none_cmd(0, NULL));
  const char *only_prog[] = {"credentials"};
  assert(is_none_cmd(1, only_prog));
  const char *help_cmd[] = {"credentials", "--help"};
  assert(is_none_cmd(2, help_cmd));
  const char *exec_help[] = {"credentials", "exec", "--help"};
  assert(is_none_cmd(3, exec_help));
  const char *check_help[] = {"credentials", "check", "--help"};
  assert(is_none_cmd(3, check_help));
  const char *pending_cmd[] = {"credentials", "pending"};
  assert(is_none_cmd(2, pending_cmd));
  const char *exec_cmd[] = {"credentials", "exec", "--label", "demo"};
  assert(keychain_pipe_command_limits(4, exec_cmd).read_limit == KEYCHAIN_PIPE_EXEC_LIMIT);
  const char *ssh_cmd[] = {"credentials", "ssh", "--label", "demo"};
  assert(keychain_pipe_command_limits(4, ssh_cmd).command == KEYCHAIN_PIPE_COMMAND_SSH);
  assert(keychain_pipe_command_limits(4, ssh_cmd).read_limit == 1U);
  const char *check_cmd[] = {"credentials", "check", "--json"};
  assert(keychain_pipe_command_limits(3, check_cmd).readiness_limit == KEYCHAIN_PIPE_READINESS_LIMIT);
  assert(keychain_pipe_command_limits(3, check_cmd).read_limit == 0U);
  const char *json_exec[] = {"credentials", "--json", "exec", "--label", "demo"};
  assert(keychain_pipe_command_limits(5, json_exec).read_limit == KEYCHAIN_PIPE_EXEC_LIMIT);
  const char *deadline_exec[] = {"credentials", "--deadline-ms", "10000", "exec", "--label", "demo"};
  assert(keychain_pipe_command_limits(6, deadline_exec).read_limit == KEYCHAIN_PIPE_EXEC_LIMIT);
  const char *deadline_eq_ssh[] = {"credentials", "--deadline-ms=10000", "ssh", "--label", "demo"};
  assert(keychain_pipe_command_limits(5, deadline_eq_ssh).command == KEYCHAIN_PIPE_COMMAND_SSH);
  const char *deadline_check[] = {"credentials", "--deadline-ms", "10000", "check", "--json"};
  assert(keychain_pipe_command_limits(5, deadline_check).readiness_limit == KEYCHAIN_PIPE_READINESS_LIMIT);
  const char *unknown_check[] = {"credentials", "--unknown", "check"};
  assert(is_none_cmd(3, unknown_check));
  const char *label_ssh_exec[] = {"credentials", "--label", "ssh", "exec"};
  assert(is_none_cmd(4, label_ssh_exec));
  const char *sep_exec[] = {"credentials", "--", "exec"};
  assert(is_none_cmd(3, sep_exec));
  const char *deadline_zero[] = {"credentials", "--deadline-ms", "0", "exec"};
  assert(is_none_cmd(4, deadline_zero));
  const char *deadline_alpha[] = {"credentials", "--deadline-ms", "abc", "exec"};
  assert(is_none_cmd(4, deadline_alpha));
  const char *deadline_overflow[] = {"credentials", "--deadline-ms", "9007199254740992", "exec"};
  assert(is_none_cmd(4, deadline_overflow));
  const char *deadline_max_safe[] = {"credentials", "--deadline-ms", "9007199254740991", "exec"};
  assert(keychain_pipe_command_limits(4, deadline_max_safe).read_limit == KEYCHAIN_PIPE_EXEC_LIMIT);
  const char *deadline_dup[] = {"credentials", "--deadline-ms=1000", "--deadline-ms=2000", "exec"};
  assert(is_none_cmd(4, deadline_dup));
  const char *deadline_missing[] = {"credentials", "--deadline-ms"};
  assert(is_none_cmd(2, deadline_missing));
  const char *json_value[] = {"credentials", "--json=true", "exec"};
  assert(is_none_cmd(3, json_value));
  const char *exec_literal_help[] = {"credentials", "exec", "--", "--help"};
  assert(keychain_pipe_command_limits(4, exec_literal_help).read_limit == KEYCHAIN_PIPE_EXEC_LIMIT);
  const char *exec_label_check[] = {"credentials", "exec", "--label", "check"};
  assert(keychain_pipe_command_limits(4, exec_label_check).read_limit == KEYCHAIN_PIPE_EXEC_LIMIT);
}

static void test_limit_codec(void) {
  uint8_t encoded[4];
  keychain_pipe_record_limit(encoded, 0x12345678U);
  assert(encoded[0] == 0x12U && encoded[1] == 0x34U && encoded[2] == 0x56U && encoded[3] == 0x78U);
  assert(keychain_pipe_read_limit(encoded) == 0x12345678U);
}

int main(void) {
  test_safe_name();
  test_read_reference();
  test_command_limit();
  test_limit_codec();
  return 0;
}
`;

export const childProbeSource = `import { readSync, writeSync } from "node:fs";

function readExact(fd: number, length: number): Buffer | null {
  const out = Buffer.alloc(length);
  let offset = 0;
  while (offset < length) {
    let chunk = 0;
    try {
      chunk = readSync(fd, out, offset, length - offset, null);
    } catch {
      return null;
    }
    if (chunk === 0) return null;
    offset += chunk;
  }
  return out;
}

function encodeRequest(op: number, service: string, account: string): Buffer {
  const svc = Buffer.from(service, "utf8");
  const acct = Buffer.from(account, "utf8");
  const payload = Buffer.alloc(4 + svc.length + acct.length);
  payload.writeUInt16BE(svc.length, 0);
  svc.copy(payload, 2);
  payload.writeUInt16BE(acct.length, 2 + svc.length);
  acct.copy(payload, 4 + svc.length);
  const frame = Buffer.alloc(5 + payload.length);
  frame.writeUInt8(op, 0);
  frame.writeUInt32BE(payload.length, 1);
  payload.copy(frame, 5);
  return frame;
}

const args = process.argv.slice(2);
const mode = args[0] ?? "info";

if (mode === "stdio-exit") {
  process.stdout.write("RAW_STDOUT_OK\\n");
  process.stderr.write("RAW_STDERR_OK\\n");
  process.exit(42);
}

if (mode === "sleep-sigterm") {
  process.once("SIGTERM", () => {
    process.stderr.write("CHILD_GOT_SIGTERM\\n");
    process.kill(process.pid, "SIGTERM");
  });
  process.stdout.write("READY\\n");
  await new Promise((resolve) => setTimeout(resolve, 10_000));
  process.exit(0);
}

if (mode === "sleep-sigint") {
  process.on("SIGINT", () => {
    process.stderr.write("CHILD_GOT_SIGINT\\n");
    process.exit(17);
  });
  process.stdout.write("READY\\n");
  await new Promise((resolve) => setTimeout(resolve, 10_000));
  process.exit(0);
}

if (mode === "exec" && args[1] === "pipe-malformed-oversized") {
  const greeting = readExact(3, 8)?.toString("utf8") ?? null;
  const header = Buffer.alloc(5);
  header.writeUInt8(1, 0);
  header.writeUInt32BE(2048, 1);
  let closed = false;
  try {
    writeSync(3, header);
    closed = readExact(3, 5) === null;
  } catch {
    closed = true;
  }
  console.log(JSON.stringify({ greeting, closed }));
  process.exit(0);
}

if (mode === "exec" && args[1] === "pipe-malformed-utf8") {
  const greeting = readExact(3, 8)?.toString("utf8") ?? null;
  const payload = Buffer.from([0x00, 0x02, 0xc0, 0xaf, 0x00, 0x01, 0x61]);
  const frame = Buffer.alloc(5 + payload.length);
  frame.writeUInt8(1, 0);
  frame.writeUInt32BE(payload.length, 1);
  payload.copy(frame, 5);
  let closed = false;
  try {
    writeSync(3, frame);
    closed = readExact(3, 5) === null;
  } catch {
    closed = true;
  }
  console.log(JSON.stringify({ greeting, closed }));
  process.exit(0);
}

if (mode === "exec" && args[1] === "pipe-read") {
  const service = args[2] ?? "";
  const account = args[3] ?? "";
  const greeting = readExact(3, 8)?.toString("utf8") ?? null;
  writeSync(3, encodeRequest(1, service, account));
  const header = readExact(3, 5);
  const tag = header === null ? -1 : header.readUInt8(0);
  const len = header === null ? 0 : header.readUInt32BE(1);
  const body = len > 0 ? readExact(3, len)?.toString("utf8") ?? null : "";
  let secondClosed = false;
  try {
    writeSync(3, encodeRequest(1, service, account));
    secondClosed = readExact(3, 5) === null;
  } catch {
    secondClosed = true;
  }
  console.log(JSON.stringify({ greeting, tag, body, secondClosed, envCount: Object.keys(process.env).length }));
  process.exit(0);
}

if (mode === "check" && args[1] === "pipe-probe") {
  const service = args[2] ?? "";
  const account = args[3] ?? "";
  const greeting = readExact(3, 8)?.toString("utf8") ?? null;
  writeSync(3, encodeRequest(2, service, account));
  const header = readExact(3, 5);
  const tag = header === null ? -1 : header.readUInt8(0);
  const len = header === null ? -1 : header.readUInt32BE(1);
  console.log(JSON.stringify({ greeting, tag, len }));
  process.exit(0);
}

if (mode === "check" && args[1] === "pipe-probe-idle") {
  const service = args[2] ?? "";
  const account = args[3] ?? "";
  const delayMs = Number(args[4] ?? "350");
  const greeting = readExact(3, 8)?.toString("utf8") ?? null;
  writeSync(3, encodeRequest(2, service, account));
  const first = readExact(3, 5);
  await new Promise((resolve) => setTimeout(resolve, delayMs));
  writeSync(3, encodeRequest(2, service, account));
  const second = readExact(3, 5);
  console.log(JSON.stringify({
    greeting,
    first: first === null ? null : { tag: first.readUInt8(0), len: first.readUInt32BE(1) },
    second: second === null ? null : { tag: second.readUInt8(0), len: second.readUInt32BE(1) },
  }));
  process.exit(0);
}

console.log(JSON.stringify({
  envCount: Object.keys(process.env).length,
  envKeys: Object.keys(process.env),
  argv: args,
}));
`;

export const dyldInjectDylibSource = `#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor)) static void inject_marker(void) {
  const char *path = getenv("INJECT_MARKER");
  if (path != NULL && path[0] != '\\0') {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd >= 0) {
      (void)write(fd, "INJECTED", 8);
      (void)close(fd);
    }
  }
}
`;

export const argcZeroRunnerSource = `#include <unistd.h>

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  char *empty_argv[1] = { NULL };
  if (argc >= 3 && argv[2][0] == 'e') {
    char *dirty_env[2] = { "BUN_BE_BUN=1", NULL };
    execve(argv[1], empty_argv, dirty_env);
    return 127;
  }
  char *empty_env[1] = { NULL };
  execve(argv[1], empty_argv, empty_env);
  return 127;
}
`;

export const keychainProvisionerSource = `#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>

static void disable_ui(void) {
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
  (void)SecKeychainSetUserInteractionAllowed(false);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
}

int main(int argc, char **argv) {
  if (argc < 6) return 2;
  const char *mode = argv[1];
  const char *kc_path = argv[2];
  const char *service = argv[3];
  const char *account = argv[4];
  const char *secret = argv[5];
  const char *trusted_path = argc >= 7 ? argv[6] : NULL;

  disable_ui();
  SecKeychainRef kc = NULL;
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
  if (SecKeychainOpen(kc_path, &kc) != errSecSuccess || kc == NULL) return 10;
  CFStringRef cf_svc = CFStringCreateWithCString(kCFAllocatorDefault, service, kCFStringEncodingUTF8);
  CFStringRef cf_acct = CFStringCreateWithCString(kCFAllocatorDefault, account, kCFStringEncodingUTF8);
  const void *kcs[1] = { kc };
  CFArrayRef search = CFArrayCreate(kCFAllocatorDefault, kcs, 1, &kCFTypeArrayCallBacks);

  if (strcmp(mode, "read") == 0 || strcmp(mode, "read-value") == 0) {
    CFMutableDictionaryRef q = CFDictionaryCreateMutable(kCFAllocatorDefault, 6, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(q, kSecAttrService, cf_svc);
    CFDictionarySetValue(q, kSecAttrAccount, cf_acct);
    CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
    CFDictionarySetValue(q, kSecMatchSearchList, search);
    CFTypeRef res = NULL;
    OSStatus st = SecItemCopyMatching(q, &res);
    if (strcmp(mode, "read-value") == 0 && st == errSecSuccess && res != NULL && CFGetTypeID(res) == CFDataGetTypeID()) {
      CFDataRef secret_data = (CFDataRef)res;
      (void)fwrite(CFDataGetBytePtr(secret_data), 1U, (size_t)CFDataGetLength(secret_data), stdout);
      printf("\\n");
    } else {
      printf("%d\\n", (int)st);
    }
    if (res != NULL) CFRelease(res);
    CFRelease(q);
    CFRelease(search);
    CFRelease(cf_svc);
    CFRelease(cf_acct);
    CFRelease(kc);
    return st == errSecSuccess ? 0 : 1;
  }

  if (strcmp(mode, "delete-create") == 0) {
    SecKeychainItemRef existing = NULL;
    OSStatus find_st = SecKeychainFindGenericPassword(
        kc,
        (UInt32)strlen(service),
        service,
        (UInt32)strlen(account),
        account,
        NULL,
        NULL,
        &existing);
    if (find_st == errSecSuccess && existing != NULL) {
      OSStatus del_st = SecKeychainItemDelete(existing);
      CFRelease(existing);
      if (del_st != errSecSuccess) {
        printf("%d\\n", (int)del_st);
        CFRelease(search);
        CFRelease(cf_svc);
        CFRelease(cf_acct);
        CFRelease(kc);
        return 1;
      }
    }
  }

  SecTrustedApplicationRef app = NULL;
  if (SecTrustedApplicationCreateFromPath(trusted_path, &app) != errSecSuccess) return 11;
  const void *apps[1] = { app };
  CFArrayRef trusted = CFArrayCreate(kCFAllocatorDefault, apps, 1, &kCFTypeArrayCallBacks);
  SecAccessRef access = NULL;
  if (SecAccessCreate(cf_svc, trusted, &access) != errSecSuccess) return 12;

  CFDataRef data = CFDataCreate(kCFAllocatorDefault, (const UInt8 *)secret, (CFIndex)strlen(secret));
  CFMutableDictionaryRef add = CFDictionaryCreateMutable(kCFAllocatorDefault, 6, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  CFDictionarySetValue(add, kSecClass, kSecClassGenericPassword);
  CFDictionarySetValue(add, kSecAttrService, cf_svc);
  CFDictionarySetValue(add, kSecAttrAccount, cf_acct);
  CFDictionarySetValue(add, kSecValueData, data);
  CFDictionarySetValue(add, kSecUseKeychain, kc);
  CFDictionarySetValue(add, kSecAttrAccess, access);
  OSStatus st = SecItemAdd(add, NULL);
  printf("%d\\n", (int)st);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
  CFRelease(add);
  CFRelease(data);
  CFRelease(access);
  CFRelease(trusted);
  CFRelease(app);
  CFRelease(search);
  CFRelease(cf_svc);
  CFRelease(cf_acct);
  CFRelease(kc);
  return st == errSecSuccess ? 0 : 1;
}
`;
