#define _DARWIN_C_SOURCE
#define __STDC_WANT_LIB_EXT1__ 1

#include "keychain-pipe-frame.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef CRED_TARGET_BIN
#define CRED_TARGET_BIN "/usr/local/libexec/agent-credentials/credentials-bin"
#endif

#ifndef CRED_EXPECT_UID
#define CRED_EXPECT_UID 0U
#endif

#define CRED_LOOKUP_TIMEOUT_MS 15000LL

extern char **environ;

static volatile sig_atomic_t g_child_pid = 0;

static void write_stderr_message(const char *message) {
  size_t length = strlen(message);
  size_t written = 0U;
  while (written < length) {
    ssize_t chunk = write(STDERR_FILENO, message + written, length - written);
    if (chunk < 0) {
      if (errno == EINTR) {
        continue;
      }
      return;
    }
    written += (size_t)chunk;
  }
}

static bool standard_descriptors_open(void) {
  for (int fd = 0; fd <= 2; fd += 1) {
    if (fcntl(fd, F_GETFD) < 0) {
      return false;
    }
  }
  return true;
}

static bool is_ascii_hex_digit(char ch) {
  return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
         (ch >= 'A' && ch <= 'F');
}

static bool is_ascii_decimal_digit(char ch) {
  return ch >= '0' && ch <= '9';
}

static bool is_cf_user_text_encoding_entry(const char *entry) {
  static const char prefix[] = "__CF_USER_TEXT_ENCODING=0x";
  const size_t prefix_len = sizeof(prefix) - 1U;
  if (entry == NULL || strncmp(entry, prefix, prefix_len) != 0) {
    return false;
  }
  const char *cursor = entry + prefix_len;
  size_t hex_count = 0U;
  while (is_ascii_hex_digit(*cursor)) {
    hex_count += 1U;
    cursor += 1;
  }
  if (hex_count < 1U || hex_count > 8U || *cursor != ':') {
    return false;
  }
  cursor += 1;
  size_t first_dec = 0U;
  while (is_ascii_decimal_digit(*cursor)) {
    first_dec += 1U;
    cursor += 1;
  }
  if (first_dec < 1U || first_dec > 10U || *cursor != ':') {
    return false;
  }
  cursor += 1;
  size_t second_dec = 0U;
  while (is_ascii_decimal_digit(*cursor)) {
    second_dec += 1U;
    cursor += 1;
  }
  return second_dec >= 1U && second_dec <= 10U && *cursor == '\0';
}

static bool is_scrubbed_environment(void) {
  if (environ == NULL || environ[0] == NULL) {
    return true;
  }
  return environ[1] == NULL && is_cf_user_text_encoding_entry(environ[0]);
}

static void reexec_with_empty_environment(char **safe_argv) {
  char raw_path[PATH_MAX];
  uint32_t path_size = (uint32_t)sizeof(raw_path);
  if (_NSGetExecutablePath(raw_path, &path_size) != 0) {
    write_stderr_message("credentials: failed to resolve launcher path.\n");
    _exit(3);
  }
  char resolved_path[PATH_MAX];
  const char *exec_path = realpath(raw_path, resolved_path);
  if (exec_path == NULL) {
    exec_path = raw_path;
  }
  char *empty_env[1] = { NULL };
  execve(exec_path, safe_argv, empty_env);
  write_stderr_message("credentials: failed to clear launcher environment.\n");
  _exit(3);
}

static bool verify_directory_custody(const char *dir_path) {
  int fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) {
    return false;
  }
  struct stat st;
  bool ok = fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
            (st.st_uid == (uid_t)CRED_EXPECT_UID || st.st_uid == (uid_t)0U) &&
            (st.st_mode & 0022U) == 0U;
  (void)close(fd);
  return ok;
}

static bool verify_target_custody(const char *target_path) {
  if (target_path == NULL || target_path[0] != '/') {
    return false;
  }
  size_t target_len = strlen(target_path);
  if (target_len < 2U || target_len >= PATH_MAX) {
    return false;
  }
  if (!verify_directory_custody("/")) {
    return false;
  }
  char prefix[PATH_MAX];
  for (size_t index = 1U; index < target_len; index += 1U) {
    if (target_path[index] == '/') {
      memcpy(prefix, target_path, index);
      prefix[index] = '\0';
      if (!verify_directory_custody(prefix)) {
        return false;
      }
    }
  }
  int fd = open(target_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) {
    return false;
  }
  struct stat st;
  bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
            st.st_uid == (uid_t)CRED_EXPECT_UID &&
            (st.st_mode & 0022U) == 0U && (st.st_mode & 0111U) != 0U;
  (void)close(fd);
  return ok;
}

static void forward_signal(int sig) {
  pid_t pid = (pid_t)g_child_pid;
  if (pid > 0) {
    (void)kill(pid, sig);
  }
}

static bool install_signal_forwarders(void) {
  struct sigaction ignore_action;
  memset(&ignore_action, 0, sizeof(ignore_action));
  ignore_action.sa_handler = SIG_IGN;
  sigemptyset(&ignore_action.sa_mask);
  if (sigaction(SIGINT, &ignore_action, NULL) != 0 ||
      sigaction(SIGQUIT, &ignore_action, NULL) != 0) {
    return false;
  }

  struct sigaction action;
  memset(&action, 0, sizeof(action));
  action.sa_handler = forward_signal;
  sigemptyset(&action.sa_mask);
  action.sa_flags = SA_RESTART;
  return sigaction(SIGTERM, &action, NULL) == 0 &&
         sigaction(SIGHUP, &action, NULL) == 0;
}

static int64_t monotonic_milliseconds(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return ((int64_t)ts.tv_sec * 1000LL) + ((int64_t)ts.tv_nsec / 1000000LL);
}

static bool write_all(int fd, const uint8_t *buffer, size_t length) {
  size_t written = 0U;
  while (written < length) {
    ssize_t chunk = write(fd, buffer + written, length - written);
    if (chunk < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    written += (size_t)chunk;
  }
  return true;
}

static bool read_exact_timeout(int fd, uint8_t *buffer, size_t length, int64_t deadline_ms) {
  size_t received = 0U;
  while (received < length) {
    int64_t now_ms = monotonic_milliseconds();
    if (now_ms >= deadline_ms) return false;
    int64_t remaining = deadline_ms - now_ms;
    int timeout_ms = remaining > (int64_t)INT_MAX ? INT_MAX : (int)remaining;
    struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
    int ready = poll(&pfd, 1U, timeout_ms);
    if (ready < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (ready == 0) return false;
    ssize_t chunk = read(fd, buffer + received, length - received);
    if (chunk < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (chunk == 0) return false;
    received += (size_t)chunk;
  }
  return true;
}

static void disable_keychain_interaction(void) {
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
  (void)SecKeychainSetUserInteractionAllowed(false);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
}

/* Interface: kSecReturnData is queried during KEYCHAIN_PIPE_OP_READINESS as
 * well as KEYCHAIN_PIPE_OP_READ because macOS SecItemCopyMatching only enforces
 * the item ACL when data is requested; serve_keychain_pipe wipes secret_buffer
 * with memset_s before sending the zero-byte readiness reply. */
static uint8_t lookup_keychain_secret(
    const KeychainPipeReference *reference,
    uint8_t *secret_buffer,
    size_t secret_capacity,
    size_t *secret_length) {
  *secret_length = 0U;
  CFStringRef cf_service = CFStringCreateWithBytes(
      kCFAllocatorDefault, reference->service, (CFIndex)reference->service_limit,
      kCFStringEncodingUTF8, false);
  CFStringRef cf_account = CFStringCreateWithBytes(
      kCFAllocatorDefault, reference->account, (CFIndex)reference->account_limit,
      kCFStringEncodingUTF8, false);
  if (cf_service == NULL || cf_account == NULL) {
    if (cf_service != NULL) CFRelease(cf_service);
    if (cf_account != NULL) CFRelease(cf_account);
    return KEYCHAIN_PIPE_OUTPUT_ADAPTER;
  }
  CFMutableDictionaryRef query = CFDictionaryCreateMutable(
      kCFAllocatorDefault, 6,
      &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
  if (query == NULL) {
    CFRelease(cf_service);
    CFRelease(cf_account);
    return KEYCHAIN_PIPE_OUTPUT_ADAPTER;
  }
  CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
  CFDictionarySetValue(query, kSecAttrService, cf_service);
  CFDictionarySetValue(query, kSecAttrAccount, cf_account);
  CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
  CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);

#ifdef CRED_TEST_KEYCHAIN_PATH
  SecKeychainRef test_keychain = NULL;
  CFArrayRef search_list = NULL;
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif
  OSStatus open_status = SecKeychainOpen(CRED_TEST_KEYCHAIN_PATH, &test_keychain);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
  if (open_status != errSecSuccess || test_keychain == NULL) {
    CFRelease(query);
    CFRelease(cf_service);
    CFRelease(cf_account);
    return KEYCHAIN_PIPE_OUTPUT_ADAPTER;
  }
  const void *keychains[1] = { test_keychain };
  search_list = CFArrayCreate(kCFAllocatorDefault, keychains, 1, &kCFTypeArrayCallBacks);
  if (search_list == NULL) {
    CFRelease(test_keychain);
    CFRelease(query);
    CFRelease(cf_service);
    CFRelease(cf_account);
    return KEYCHAIN_PIPE_OUTPUT_ADAPTER;
  }
  CFDictionarySetValue(query, kSecMatchSearchList, search_list);
#endif

  CFTypeRef result = NULL;
  OSStatus status = SecItemCopyMatching(query, &result);
  uint8_t tag = KEYCHAIN_PIPE_OUTPUT_ADAPTER;
  if (status == errSecSuccess && result != NULL &&
      CFGetTypeID(result) == CFDataGetTypeID()) {
    CFDataRef data = (CFDataRef)result;
    CFIndex data_length = CFDataGetLength(data);
    if (data_length >= 0 && (size_t)data_length <= secret_capacity) {
      if (data_length > 0) {
        CFDataGetBytes(data, CFRangeMake(0, data_length), secret_buffer);
      }
      *secret_length = (size_t)data_length;
      tag = KEYCHAIN_PIPE_OUTPUT_READ;
    }
  } else if (status == errSecItemNotFound) {
    tag = KEYCHAIN_PIPE_OUTPUT_REFERENCE;
  }
  if (result != NULL) CFRelease(result);
#ifdef CRED_TEST_KEYCHAIN_PATH
  CFRelease(search_list);
  CFRelease(test_keychain);
#endif
  CFRelease(query);
  CFRelease(cf_service);
  CFRelease(cf_account);
  return tag;
}

static bool write_pipe_response(
    int fd,
    uint8_t tag,
    const uint8_t *payload,
    size_t payload_length) {
  uint8_t header[5];
  header[0] = tag;
  keychain_pipe_record_limit(header + 1, (uint32_t)payload_length);
  if (!write_all(fd, header, sizeof(header))) {
    return false;
  }
  if (payload_length == 0U) {
    return true;
  }
  return write_all(fd, payload, payload_length);
}

static void serve_keychain_pipe(int parent_fd, uint32_t request_limit) {
  static uint8_t secret_buffer[KEYCHAIN_PIPE_OUTPUT_LIMIT];
  uint8_t request_payload[KEYCHAIN_PIPE_CALLER_LIMIT];

  if (!write_all(
          parent_fd,
          (const uint8_t *)KEYCHAIN_PIPE_CONTRACT,
          KEYCHAIN_PIPE_CONTRACT_LIMIT)) {
    return;
  }
  if (request_limit == 0U) {
    return;
  }

  for (uint32_t served = 0U; served < request_limit; served += 1U) {
    int64_t deadline_ms = monotonic_milliseconds() + CRED_LOOKUP_TIMEOUT_MS;
    uint8_t header[5];
    if (!read_exact_timeout(parent_fd, header, sizeof(header), deadline_ms)) {
      break;
    }
    uint8_t op = header[0];
    uint32_t payload_length = keychain_pipe_read_limit(header + 1);
    if ((op != KEYCHAIN_PIPE_OP_READ && op != KEYCHAIN_PIPE_OP_READINESS) ||
        payload_length == 0U || payload_length > KEYCHAIN_PIPE_CALLER_LIMIT) {
      break;
    }
    if (!read_exact_timeout(
            parent_fd,
            request_payload,
            payload_length,
            deadline_ms)) {
      break;
    }
    KeychainPipeReference reference;
    if (!keychain_pipe_read_reference(
            request_payload,
            payload_length,
            &reference)) {
      break;
    }
    size_t secret_length = 0U;
    uint8_t tag = lookup_keychain_secret(
        &reference,
        secret_buffer,
        sizeof(secret_buffer),
        &secret_length);
    bool wrote = false;
    if (op == KEYCHAIN_PIPE_OP_READINESS) {
      (void)memset_s(secret_buffer, sizeof(secret_buffer), 0, sizeof(secret_buffer));
      wrote = write_pipe_response(parent_fd, tag, NULL, 0U);
    } else if (tag == KEYCHAIN_PIPE_OUTPUT_READ) {
      wrote = write_pipe_response(parent_fd, tag, secret_buffer, secret_length);
      (void)memset_s(secret_buffer, sizeof(secret_buffer), 0, sizeof(secret_buffer));
    } else {
      (void)memset_s(secret_buffer, sizeof(secret_buffer), 0, sizeof(secret_buffer));
      wrote = write_pipe_response(parent_fd, tag, NULL, 0U);
    }
    if (!wrote) {
      break;
    }
  }
}

static bool spawn_release_child(
    char **safe_argv,
    int child_pipe_fd,
    pid_t *child_pid_out) {
  posix_spawn_file_actions_t actions;
  if (posix_spawn_file_actions_init(&actions) != 0) {
    return false;
  }
  posix_spawnattr_t attr;
  if (posix_spawnattr_init(&attr) != 0) {
    (void)posix_spawn_file_actions_destroy(&actions);
    return false;
  }

  sigset_t empty_mask;
  sigemptyset(&empty_mask);
  sigset_t all_signals;
  sigfillset(&all_signals);
  short flags = (short)(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF |
                        POSIX_SPAWN_SETSIGMASK);

  bool configured =
      posix_spawn_file_actions_addinherit_np(&actions, STDIN_FILENO) == 0 &&
      posix_spawn_file_actions_addinherit_np(&actions, STDOUT_FILENO) == 0 &&
      posix_spawn_file_actions_addinherit_np(&actions, STDERR_FILENO) == 0 &&
      posix_spawn_file_actions_adddup2(&actions, child_pipe_fd, 3) == 0 &&
      posix_spawnattr_setsigmask(&attr, &empty_mask) == 0 &&
      posix_spawnattr_setsigdefault(&attr, &all_signals) == 0 &&
      posix_spawnattr_setflags(&attr, flags) == 0;

  int spawn_rc = -1;
  if (configured) {
    char *empty_env[1] = { NULL };
    spawn_rc = posix_spawn(
        child_pid_out,
        CRED_TARGET_BIN,
        &actions,
        &attr,
        safe_argv,
        empty_env);
  }

  (void)posix_spawnattr_destroy(&attr);
  (void)posix_spawn_file_actions_destroy(&actions);
  return configured && spawn_rc == 0;
}

int main(int argc, char **argv) {
  if (!standard_descriptors_open()) {
    return 3;
  }

  char *empty_argv[1] = { NULL };
  char **safe_argv = (argc > 0 && argv != NULL) ? argv : empty_argv;

  if (!is_scrubbed_environment()) {
    reexec_with_empty_environment(safe_argv);
  }

  disable_keychain_interaction();

  if (!verify_target_custody(CRED_TARGET_BIN)) {
    write_stderr_message("credentials: target binary failed custody check.\n");
    return 3;
  }

  if (!install_signal_forwarders()) {
    write_stderr_message("credentials: failed to configure signal handling.\n");
    return 3;
  }

  int fds[2] = { -1, -1 };
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
    write_stderr_message("credentials: failed to open keychain pipe.\n");
    return 3;
  }
  int one = 1;
  if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) != 0 ||
      setsockopt(fds[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) {
    (void)close(fds[0]);
    (void)close(fds[1]);
    write_stderr_message("credentials: failed to configure keychain pipe.\n");
    return 3;
  }

  sigset_t forwarded_mask;
  sigemptyset(&forwarded_mask);
  sigaddset(&forwarded_mask, SIGTERM);
  sigaddset(&forwarded_mask, SIGHUP);
  if (sigprocmask(SIG_BLOCK, &forwarded_mask, NULL) != 0) {
    (void)close(fds[0]);
    (void)close(fds[1]);
    write_stderr_message("credentials: failed to configure signal mask.\n");
    return 3;
  }

  pid_t child_pid = -1;
  if (!spawn_release_child(safe_argv, fds[1], &child_pid)) {
    (void)sigprocmask(SIG_UNBLOCK, &forwarded_mask, NULL);
    (void)close(fds[0]);
    (void)close(fds[1]);
    write_stderr_message("credentials: failed to start release binary.\n");
    return 3;
  }
  (void)close(fds[1]);
  g_child_pid = (sig_atomic_t)child_pid;
  (void)sigprocmask(SIG_UNBLOCK, &forwarded_mask, NULL);

  uint32_t request_limit =
      keychain_pipe_command_limit(argc, (const char *const *)safe_argv);
  serve_keychain_pipe(fds[0], request_limit);
  (void)close(fds[0]);

  int wait_status = 0;
  while (waitpid(child_pid, &wait_status, 0) < 0) {
    if (errno == EINTR) {
      continue;
    }
    g_child_pid = 0;
    return 3;
  }
  g_child_pid = 0;

  if (WIFEXITED(wait_status)) {
    return WEXITSTATUS(wait_status);
  }
  if (WIFSIGNALED(wait_status)) {
    return 128 + WTERMSIG(wait_status);
  }
  return 1;
}
