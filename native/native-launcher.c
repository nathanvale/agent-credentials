#define _DARWIN_C_SOURCE
#define __STDC_WANT_LIB_EXT1__ 1

#include "keychain-pipe-frame.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <dlfcn.h>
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

static bool write_all(int fd, const uint8_t *buffer, size_t length) {
  size_t written = 0U;
  while (written < length) {
    ssize_t chunk = write(fd, buffer + written, length - written);
    if (chunk < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    written += (size_t)chunk;
  }
  return true;
}

static void write_stderr_message(const char *message) {
  (void)write_all(STDERR_FILENO, (const uint8_t *)message, strlen(message));
}

static bool standard_descriptors_open(void) {
  for (int fd = 0; fd <= 2; fd += 1) {
    if (fcntl(fd, F_GETFD) < 0) return false;
  }
  return true;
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
  if (exec_path == NULL) exec_path = raw_path;
  char *empty_env[1] = { NULL };
  execve(exec_path, safe_argv, empty_env);
  write_stderr_message("credentials: failed to clear launcher environment.\n");
  _exit(3);
}

static bool verify_directory_custody(const char *dir_path) {
  int fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st;
  bool ok = fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
            (st.st_uid == (uid_t)CRED_EXPECT_UID || st.st_uid == (uid_t)0U) &&
            (st.st_mode & 0022U) == 0U;
  (void)close(fd);
  return ok;
}

static bool verify_target_custody(const char *target_path) {
  if (target_path == NULL || target_path[0] != '/') return false;
  size_t target_len = strlen(target_path);
  if (target_len < 2U || target_len >= PATH_MAX || !verify_directory_custody("/")) {
    return false;
  }
  char prefix[PATH_MAX];
  for (size_t index = 1U; index < target_len; index += 1U) {
    if (target_path[index] == '/') {
      memcpy(prefix, target_path, index);
      prefix[index] = '\0';
      if (!verify_directory_custody(prefix)) return false;
    }
  }
  int fd = open(target_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st;
  bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
            st.st_uid == (uid_t)CRED_EXPECT_UID &&
            (st.st_mode & 0022U) == 0U && (st.st_mode & 0111U) != 0U;
  (void)close(fd);
  return ok;
}

static void forward_signal(int sig) {
  pid_t pid = (pid_t)g_child_pid;
  if (pid > 0) (void)kill(pid, sig);
}

static bool install_signal_forwarders(void) {
  struct sigaction ig;
  memset(&ig, 0, sizeof(ig));
  ig.sa_handler = SIG_IGN;
  sigemptyset(&ig.sa_mask);
  if (sigaction(SIGINT, &ig, NULL) != 0 || sigaction(SIGQUIT, &ig, NULL) != 0) return false;
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = forward_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART;
  return sigaction(SIGTERM, &sa, NULL) == 0 && sigaction(SIGHUP, &sa, NULL) == 0;
}

static int64_t monotonic_milliseconds(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return ((int64_t)ts.tv_sec * 1000LL) + ((int64_t)ts.tv_nsec / 1000000LL);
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
    if (ready <= 0) {
      if (ready < 0 && errno == EINTR) continue;
      return false;
    }
    ssize_t chunk = read(fd, buffer + received, length - received);
    if (chunk <= 0) {
      if (chunk < 0 && errno == EINTR) continue;
      return false;
    }
    received += (size_t)chunk;
  }
  return true;
}

typedef struct {
  CFStringRef (*str_create)(CFAllocatorRef, const UInt8 *, CFIndex, CFStringEncoding, Boolean);
  CFMutableDictionaryRef (*dict_create)(
      CFAllocatorRef, CFIndex, const CFDictionaryKeyCallBacks *, const CFDictionaryValueCallBacks *);
  void (*dict_set)(CFMutableDictionaryRef, const void *, const void *);
  CFArrayRef (*array_create)(CFAllocatorRef, const void **, CFIndex, const CFArrayCallBacks *);
  CFTypeID (*get_type_id)(CFTypeRef);
  CFTypeID (*data_type_id)(void);
  CFIndex (*data_len)(CFDataRef);
  void (*data_bytes)(CFDataRef, CFRange, UInt8 *);
  void (*release)(CFTypeRef);
  OSStatus (*set_ui)(Boolean);
  OSStatus (*copy_matching)(CFDictionaryRef, CFTypeRef *);
#ifdef CRED_TEST_KEYCHAIN_PATH
  OSStatus (*kc_open)(const char *, SecKeychainRef *);
#endif
  CFAllocatorRef alloc;
  const CFDictionaryKeyCallBacks *dict_key_cb;
  const CFDictionaryValueCallBacks *dict_val_cb;
  const CFArrayCallBacks *array_cb;
  CFBooleanRef cf_true;
  CFStringRef k_class;
  CFStringRef k_generic_pw;
  CFStringRef k_service;
  CFStringRef k_account;
  CFStringRef k_return_data;
  CFStringRef k_limit;
  CFStringRef k_limit_one;
#ifdef CRED_TEST_KEYCHAIN_PATH
  CFStringRef k_search_list;
#endif
} KeychainApi;

static bool load_fn(void *handle, const char *name, void *dest, size_t size) {
  void *sym = dlsym(handle, name);
  if (sym == NULL || size != sizeof(sym)) return false;
  memcpy(dest, &sym, size);
  return true;
}

static const void *load_ref(void *handle, const char *name, bool allow_null, bool *ok) {
  const void *sym = dlsym(handle, name);
  if (sym == NULL) {
    *ok = false;
    return NULL;
  }
  const void *value = NULL;
  memcpy(&value, sym, sizeof(value));
  if (!allow_null && value == NULL) *ok = false;
  return value;
}

#define LOAD_FN(h, n, f) load_fn((h), (n), &api->f, sizeof(api->f))
#define LOAD_REF(h, n, f) api->f = load_ref((h), (n), false, &refs_ok)

/* Platform: Load frameworks post-scrub so __CFInitialize never sees dirty env. */
static bool load_keychain_api(KeychainApi *api) {
  memset(api, 0, sizeof(*api));
  void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY | RTLD_LOCAL);
  void *sec = cf != NULL ? dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY | RTLD_LOCAL) : NULL;
  if (cf == NULL || sec == NULL) return false;

  bool refs_ok = true;
  api->dict_key_cb = dlsym(cf, "kCFTypeDictionaryKeyCallBacks");
  api->dict_val_cb = dlsym(cf, "kCFTypeDictionaryValueCallBacks");
  api->array_cb = dlsym(cf, "kCFTypeArrayCallBacks");
  api->alloc = load_ref(cf, "kCFAllocatorDefault", true, &refs_ok);
  LOAD_REF(cf, "kCFBooleanTrue", cf_true);
  LOAD_REF(sec, "kSecClass", k_class);
  LOAD_REF(sec, "kSecClassGenericPassword", k_generic_pw);
  LOAD_REF(sec, "kSecAttrService", k_service);
  LOAD_REF(sec, "kSecAttrAccount", k_account);
  LOAD_REF(sec, "kSecReturnData", k_return_data);
  LOAD_REF(sec, "kSecMatchLimit", k_limit);
  LOAD_REF(sec, "kSecMatchLimitOne", k_limit_one);
#ifdef CRED_TEST_KEYCHAIN_PATH
  LOAD_REF(sec, "kSecMatchSearchList", k_search_list);
#endif

  bool loaded = refs_ok && api->dict_key_cb != NULL && api->dict_val_cb != NULL && api->array_cb != NULL &&
      LOAD_FN(cf, "CFStringCreateWithBytes", str_create) &&
      LOAD_FN(cf, "CFDictionaryCreateMutable", dict_create) &&
      LOAD_FN(cf, "CFDictionarySetValue", dict_set) &&
      LOAD_FN(cf, "CFArrayCreate", array_create) &&
      LOAD_FN(cf, "CFGetTypeID", get_type_id) &&
      LOAD_FN(cf, "CFDataGetTypeID", data_type_id) &&
      LOAD_FN(cf, "CFDataGetLength", data_len) &&
      LOAD_FN(cf, "CFDataGetBytes", data_bytes) &&
      LOAD_FN(cf, "CFRelease", release) &&
      LOAD_FN(sec, "SecKeychainSetUserInteractionAllowed", set_ui) &&
      LOAD_FN(sec, "SecItemCopyMatching", copy_matching);
#ifdef CRED_TEST_KEYCHAIN_PATH
  loaded = loaded && LOAD_FN(sec, "SecKeychainOpen", kc_open);
#endif
  if (!loaded) return false;
  (void)api->set_ui(false);
  return true;
}

#undef LOAD_REF
#undef LOAD_FN

/* Interface: Query kSecReturnData for readiness too so macOS enforces item ACL;
 * serve_keychain_pipe wipes secret_buffer with memset_s before replying. */
static uint8_t lookup_keychain_secret(
    const KeychainApi *api,
    const KeychainPipeReference *reference,
    uint8_t *secret_buffer,
    size_t secret_capacity,
    size_t *secret_length) {
  *secret_length = 0U;
  uint8_t tag = KEYCHAIN_PIPE_OUTPUT_ADAPTER;
  CFStringRef cf_service = api->str_create(
      api->alloc, reference->service, (CFIndex)reference->service_limit, kCFStringEncodingUTF8, false);
  CFStringRef cf_account = api->str_create(
      api->alloc, reference->account, (CFIndex)reference->account_limit, kCFStringEncodingUTF8, false);
  CFMutableDictionaryRef query = NULL;
  CFTypeRef result = NULL;
#ifdef CRED_TEST_KEYCHAIN_PATH
  SecKeychainRef test_keychain = NULL;
  CFArrayRef search_list = NULL;
#endif
  if (cf_service == NULL || cf_account == NULL) goto cleanup;

  query = api->dict_create(api->alloc, 6, api->dict_key_cb, api->dict_val_cb);
  if (query == NULL) goto cleanup;
  api->dict_set(query, api->k_class, api->k_generic_pw);
  api->dict_set(query, api->k_service, cf_service);
  api->dict_set(query, api->k_account, cf_account);
  api->dict_set(query, api->k_return_data, api->cf_true);
  api->dict_set(query, api->k_limit, api->k_limit_one);

#ifdef CRED_TEST_KEYCHAIN_PATH
  if (api->kc_open(CRED_TEST_KEYCHAIN_PATH, &test_keychain) != errSecSuccess || test_keychain == NULL) {
    goto cleanup;
  }
  const void *keychains[1] = { test_keychain };
  search_list = api->array_create(api->alloc, keychains, 1, api->array_cb);
  if (search_list == NULL) goto cleanup;
  api->dict_set(query, api->k_search_list, search_list);
#endif

  OSStatus status = api->copy_matching(query, &result);
  if (status == errSecSuccess && result != NULL && api->get_type_id(result) == api->data_type_id()) {
    CFDataRef data = (CFDataRef)result;
    CFIndex data_length = api->data_len(data);
    if (data_length >= 0 && (size_t)data_length <= secret_capacity) {
      if (data_length > 0) api->data_bytes(data, CFRangeMake(0, data_length), secret_buffer);
      *secret_length = (size_t)data_length;
      tag = KEYCHAIN_PIPE_OUTPUT_READ;
    }
  } else if (status == errSecItemNotFound) {
    tag = KEYCHAIN_PIPE_OUTPUT_REFERENCE;
  }

cleanup:
  if (result != NULL) api->release(result);
#ifdef CRED_TEST_KEYCHAIN_PATH
  if (search_list != NULL) api->release(search_list);
  if (test_keychain != NULL) api->release(test_keychain);
#endif
  if (query != NULL) api->release(query);
  if (cf_service != NULL) api->release(cf_service);
  if (cf_account != NULL) api->release(cf_account);
  return tag;
}

static bool write_pipe_response(int fd, uint8_t tag, const uint8_t *payload, size_t len) {
  uint8_t header[5];
  header[0] = tag;
  keychain_pipe_record_limit(header + 1, (uint32_t)len);
  if (!write_all(fd, header, sizeof(header))) return false;
  return len == 0U ? true : write_all(fd, payload, len);
}

static void serve_keychain_pipe(int parent_fd, uint32_t request_limit) {
  static uint8_t secret_buffer[KEYCHAIN_PIPE_OUTPUT_LIMIT];
  uint8_t request_payload[KEYCHAIN_PIPE_CALLER_LIMIT];

  if (!write_all(parent_fd, (const uint8_t *)KEYCHAIN_PIPE_CONTRACT, KEYCHAIN_PIPE_CONTRACT_LIMIT) ||
      request_limit == 0U) {
    return;
  }

  KeychainApi api;
  bool api_ready = load_keychain_api(&api);

  for (uint32_t served = 0U; served < request_limit; served += 1U) {
    int64_t deadline_ms = monotonic_milliseconds() + CRED_LOOKUP_TIMEOUT_MS;
    uint8_t header[5];
    if (!read_exact_timeout(parent_fd, header, sizeof(header), deadline_ms)) break;
    uint8_t op = header[0];
    uint32_t payload_length = keychain_pipe_read_limit(header + 1);
    if ((op != KEYCHAIN_PIPE_OP_READ && op != KEYCHAIN_PIPE_OP_READINESS) ||
        payload_length == 0U || payload_length > KEYCHAIN_PIPE_CALLER_LIMIT) {
      break;
    }
    if (!read_exact_timeout(parent_fd, request_payload, payload_length, deadline_ms)) break;
    KeychainPipeReference reference;
    if (!keychain_pipe_read_reference(request_payload, payload_length, &reference)) break;
    size_t secret_length = 0U;
    uint8_t tag = api_ready
        ? lookup_keychain_secret(&api, &reference, secret_buffer, sizeof(secret_buffer), &secret_length)
        : KEYCHAIN_PIPE_OUTPUT_ADAPTER;
    bool wrote = false;
    if (op == KEYCHAIN_PIPE_OP_READ && tag == KEYCHAIN_PIPE_OUTPUT_READ) {
      wrote = write_pipe_response(parent_fd, tag, secret_buffer, secret_length);
      (void)memset_s(secret_buffer, sizeof(secret_buffer), 0, sizeof(secret_buffer));
    } else {
      (void)memset_s(secret_buffer, sizeof(secret_buffer), 0, sizeof(secret_buffer));
      wrote = write_pipe_response(parent_fd, tag, NULL, 0U);
    }
    if (!wrote) break;
  }
}

static bool spawn_release_child(char **safe_argv, int child_pipe_fd, pid_t *child_pid_out) {
  posix_spawn_file_actions_t actions;
  if (posix_spawn_file_actions_init(&actions) != 0) return false;
  posix_spawnattr_t attr;
  if (posix_spawnattr_init(&attr) != 0) {
    (void)posix_spawn_file_actions_destroy(&actions);
    return false;
  }

  sigset_t empty_mask;
  sigemptyset(&empty_mask);
  sigset_t all_signals;
  sigfillset(&all_signals);
  short flags = (short)(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);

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
    spawn_rc = posix_spawn(child_pid_out, CRED_TARGET_BIN, &actions, &attr, safe_argv, empty_env);
  }
  (void)posix_spawnattr_destroy(&attr);
  (void)posix_spawn_file_actions_destroy(&actions);
  return configured && spawn_rc == 0;
}

static int fail_launch(const sigset_t *mask, const int *fds, const char *msg) {
  if (mask != NULL) (void)sigprocmask(SIG_UNBLOCK, mask, NULL);
  if (fds != NULL) {
    (void)close(fds[0]);
    (void)close(fds[1]);
  }
  write_stderr_message(msg);
  return 3;
}

int main(int argc, char **argv) {
  if (!standard_descriptors_open()) return 3;
  char *empty_argv[1] = { NULL };
  char **safe_argv = (argc > 0 && argv != NULL) ? argv : empty_argv;
  if (environ != NULL && environ[0] != NULL) reexec_with_empty_environment(safe_argv);
  if (!verify_target_custody(CRED_TARGET_BIN))
    return fail_launch(NULL, NULL, "credentials: target binary failed custody check.\n");
  sigset_t mask;
  sigemptyset(&mask);
  sigaddset(&mask, SIGTERM);
  sigaddset(&mask, SIGHUP);
  bool blocked = sigprocmask(SIG_BLOCK, &mask, NULL) == 0;
  if (!blocked || !install_signal_forwarders())
    return fail_launch(blocked ? &mask : NULL, NULL, "credentials: failed to configure signal handling.\n");
  int fds[2] = { -1, -1 };
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
    return fail_launch(&mask, NULL, "credentials: failed to open keychain pipe.\n");
  int one = 1;
  if (fcntl(fds[0], F_SETFD, FD_CLOEXEC) != 0 ||
      setsockopt(fds[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0)
    return fail_launch(&mask, fds, "credentials: failed to configure keychain pipe.\n");
  pid_t child_pid = -1;
  if (!spawn_release_child(safe_argv, fds[1], &child_pid))
    return fail_launch(&mask, fds, "credentials: failed to start release binary.\n");
  (void)close(fds[1]);
  g_child_pid = (sig_atomic_t)child_pid;
  (void)sigprocmask(SIG_UNBLOCK, &mask, NULL);

  uint32_t request_limit = keychain_pipe_command_limit(argc, (const char *const *)safe_argv);
  serve_keychain_pipe(fds[0], request_limit);
  (void)close(fds[0]);

  int wait_status = 0;
  while (waitpid(child_pid, &wait_status, 0) < 0) {
    if (errno == EINTR) continue;
    g_child_pid = 0;
    return 3;
  }
  g_child_pid = 0;
  if (WIFEXITED(wait_status)) return WEXITSTATUS(wait_status);
  if (WIFSIGNALED(wait_status)) return 128 + WTERMSIG(wait_status);
  return 1;
}
