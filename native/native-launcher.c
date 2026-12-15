#define _DARWIN_C_SOURCE
#define __STDC_WANT_LIB_EXT1__ 1

#include "keychain-pipe-frame.h"
#include "root-chain.h"
#include "service-front.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef CRED_TARGET_BIN
#define CRED_TARGET_BIN "/usr/local/libexec/agent-credentials/credentials-bin"
#endif

#ifndef CRED_EXPECT_UID
#define CRED_EXPECT_UID 0U
#endif

#ifndef CRED_LOOKUP_TIMEOUT_MS
#define CRED_LOOKUP_TIMEOUT_MS 15000LL
#endif

#ifdef CRED_TEST_KEYCHAIN_PATH
#define LOGIN_KEYCHAIN_PATH CRED_TEST_KEYCHAIN_PATH
#else
#define LOGIN_KEYCHAIN_PATH NULL
#endif

#ifdef CRED_TEST_SYSTEM_KEYCHAIN_PATH
#define SYSTEM_KEYCHAIN_PATH CRED_TEST_SYSTEM_KEYCHAIN_PATH
#else
#define SYSTEM_KEYCHAIN_PATH "/Library/Keychains/System.keychain"
#endif

extern char **environ;

static volatile sig_atomic_t g_child_pid = 0;

static void forward_signal(int sig) {
  pid_t pid = (pid_t)g_child_pid;
  if (pid > 0) (void)kill(pid, sig);
}

static bool install_signal_forwarders(void) {
  struct sigaction ig = { 0 };
  struct sigaction sa = { 0 };
  ig.sa_handler = SIG_IGN;
  sigemptyset(&ig.sa_mask);
  sa.sa_handler = forward_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_RESTART;
  return sigaction(SIGINT, &ig, NULL) == 0 && sigaction(SIGQUIT, &ig, NULL) == 0 &&
         sigaction(SIGTERM, &sa, NULL) == 0 && sigaction(SIGHUP, &sa, NULL) == 0;
}

static int64_t monotonic_milliseconds(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return ((int64_t)ts.tv_sec * 1000LL) + ((int64_t)ts.tv_nsec / 1000000LL);
}

static bool read_exact_timeout(int fd, uint8_t *buffer, size_t length, int64_t deadline_ms) {
  size_t received = 0U;
  while (received < length) {
    int timeout_ms = -1;
    if (deadline_ms >= 0) {
      int64_t remaining = deadline_ms - monotonic_milliseconds();
      if (remaining <= 0) return false;
      timeout_ms = remaining > (int64_t)INT_MAX ? INT_MAX : (int)remaining;
    }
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
  OSStatus (*kc_open)(const char *, SecKeychainRef *);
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
  CFStringRef k_search_list;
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
  LOAD_REF(sec, "kSecMatchSearchList", k_search_list);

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
      LOAD_FN(sec, "SecItemCopyMatching", copy_matching) &&
      LOAD_FN(sec, "SecKeychainOpen", kc_open);
  if (!loaded) return false;
  (void)api->set_ui(false);
  return true;
}

#undef LOAD_REF
#undef LOAD_FN

/* Interface: Query kSecReturnData for readiness too so macOS enforces item ACL;
 * serve_keychain_pipe wipes secret_buffer with memset_s before replying. A
 * keychain_path searches that one keychain file; NULL searches the caller's
 * own keychain list. */
static uint8_t lookup_keychain_secret(
    const KeychainApi *api,
    const KeychainPipeReference *reference,
    const char *keychain_path,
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
  SecKeychainRef named_keychain = NULL;
  CFArrayRef search_list = NULL;
  if (cf_service == NULL || cf_account == NULL) goto cleanup;

  query = api->dict_create(api->alloc, 6, api->dict_key_cb, api->dict_val_cb);
  if (query == NULL) goto cleanup;
  api->dict_set(query, api->k_class, api->k_generic_pw);
  api->dict_set(query, api->k_service, cf_service);
  api->dict_set(query, api->k_account, cf_account);
  api->dict_set(query, api->k_return_data, api->cf_true);
  api->dict_set(query, api->k_limit, api->k_limit_one);

  if (keychain_path != NULL) {
    if (api->kc_open(keychain_path, &named_keychain) != errSecSuccess || named_keychain == NULL) {
      goto cleanup;
    }
    const void *keychains[1] = { named_keychain };
    search_list = api->array_create(api->alloc, keychains, 1, api->array_cb);
    if (search_list == NULL) goto cleanup;
    api->dict_set(query, api->k_search_list, search_list);
  }

  OSStatus status = api->copy_matching(query, &result);
  if (status == errSecSuccess && result != NULL && api->get_type_id(result) == api->data_type_id()) {
    CFIndex data_length = api->data_len((CFDataRef)result);
    if (data_length >= 0 && (size_t)data_length <= secret_capacity) {
      if (data_length > 0) api->data_bytes((CFDataRef)result, CFRangeMake(0, data_length), secret_buffer);
      *secret_length = (size_t)data_length;
      tag = KEYCHAIN_PIPE_OUTPUT_READ;
    }
  } else if (status == errSecItemNotFound) {
    tag = KEYCHAIN_PIPE_OUTPUT_REFERENCE;
  }

cleanup:
  if (result != NULL) api->release(result);
  if (search_list != NULL) api->release(search_list);
  if (named_keychain != NULL) api->release(named_keychain);
  if (query != NULL) api->release(query);
  if (cf_service != NULL) api->release(cf_service);
  if (cf_account != NULL) api->release(cf_account);
  return tag;
}

/* Interface: Only root reads a token from the System keychain. A test build
 * that names its own keychain file in its place lets its own user read it. */
static bool system_keychain_safe(void) {
#ifdef CRED_TEST_SYSTEM_KEYCHAIN_PATH
  return true;
#else
  return geteuid() == (uid_t)0U;
#endif
}

static bool write_pipe_response(int fd, uint8_t tag, const uint8_t *payload, size_t len) {
  uint8_t header[5] = { tag, 0, 0, 0, 0 };
  keychain_pipe_record_limit(header + 1, (uint32_t)len);
  return root_chain_record_output(fd, header, sizeof(header)) &&
         (len == 0U || root_chain_record_output(fd, payload, len));
}

static void serve_keychain_pipe(int parent_fd, KeychainPipeLimits limits, LaunchPlan *plan) {
  static uint8_t secret_buffer[KEYCHAIN_PIPE_OUTPUT_LIMIT];
  uint8_t request_payload[KEYCHAIN_PIPE_CALLER_LIMIT];

  if (limits.command == KEYCHAIN_PIPE_COMMAND_NONE) return;

  KeychainApi api;
  bool api_ready = load_keychain_api(&api);

  KeychainPipeRecord record = keychain_pipe_record(limits);
  while (keychain_pipe_record_safe(&record, plan != NULL)) {
    uint8_t header[5];
    if (!read_exact_timeout(parent_fd, header, 1U, -1)) break;
    int64_t deadline_ms = monotonic_milliseconds() + CRED_LOOKUP_TIMEOUT_MS;
    if (!read_exact_timeout(parent_fd, header + 1, sizeof(header) - 1U, deadline_ms)) break;
    uint8_t op = header[0];
    uint32_t payload_length = keychain_pipe_read_limit(header + 1);
    if (op == KEYCHAIN_PIPE_OP_LAUNCH_PLAN) {
      if (!limits.allow_launch_plan || plan == NULL || payload_length == 0U ||
          payload_length > sizeof(secret_buffer) ||
          !read_exact_timeout(parent_fd, secret_buffer, payload_length, deadline_ms)) {
        break;
      }
      bool kept = launch_plan_read(plan, secret_buffer, payload_length);
      (void)memset_s(secret_buffer, sizeof(secret_buffer), 0, sizeof(secret_buffer));
      if (!kept || plan->complete) break;
      continue;
    }
    if (payload_length == 0U || payload_length > KEYCHAIN_PIPE_CALLER_LIMIT) {
      break;
    }
    if (!keychain_pipe_record_read(&record, op)) {
      break;
    }
    if (!read_exact_timeout(parent_fd, request_payload, payload_length, deadline_ms)) break;
    KeychainPipeReference reference;
    if (!keychain_pipe_read_reference(request_payload, payload_length, &reference)) break;
    size_t secret_length = 0U;
    bool system_token = op == KEYCHAIN_PIPE_OP_SYSTEM_TOKEN;
    uint8_t tag = api_ready && (!system_token || system_keychain_safe())
        ? lookup_keychain_secret(
              &api, &reference, system_token ? SYSTEM_KEYCHAIN_PATH : LOGIN_KEYCHAIN_PATH,
              secret_buffer, sizeof(secret_buffer), &secret_length)
        : KEYCHAIN_PIPE_OUTPUT_ADAPTER;
    bool wrote = false;
    if (op != KEYCHAIN_PIPE_OP_READINESS && tag == KEYCHAIN_PIPE_OUTPUT_READ) {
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
  root_chain_record_cause(msg);
  return 3;
}

int main(int argc, char **argv) {
  if (!root_chain_safe_launch()) return 3;
  int safe_argc = (argc > 0 && argv != NULL) ? argc : 0;
  char *empty_argv[1] = { NULL };
  char **safe_argv = (safe_argc > 0) ? argv : empty_argv;
  if (environ != NULL && environ[0] != NULL) root_chain_launch_safe_env(safe_argv, "credentials");
  if (!root_chain_safe_path(CRED_TARGET_BIN, (uid_t)CRED_EXPECT_UID))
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
      setsockopt(fds[0], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0 ||
      !root_chain_record_output(fds[0], (const uint8_t *)KEYCHAIN_PIPE_CONTRACT, KEYCHAIN_PIPE_CONTRACT_LIMIT))
    return fail_launch(&mask, fds, "credentials: failed to configure keychain pipe.\n");
  KeychainPipeLimits limits = keychain_pipe_command_limits(safe_argc, (const char *const *)safe_argv);
  int front_exit = 0;
  if (limits.command == KEYCHAIN_PIPE_COMMAND_SERVICE_LAUNCH &&
      !service_front_safe_launch(safe_argc, (const char *const *)safe_argv, (uid_t)CRED_EXPECT_UID, &front_exit)) {
    (void)fail_launch(&mask, fds, "");
    return front_exit;
  }
  pid_t child_pid = -1;
  if (!spawn_release_child(safe_argv, fds[1], &child_pid))
    return fail_launch(&mask, fds, "credentials: failed to start release binary.\n");
  (void)close(fds[1]);
  g_child_pid = (sig_atomic_t)child_pid;
  (void)sigprocmask(SIG_UNBLOCK, &mask, NULL);

  LaunchPlan *plan = limits.command == KEYCHAIN_PIPE_COMMAND_SERVICE_LAUNCH
      ? service_front_plan()
      : NULL;
  serve_keychain_pipe(fds[0], limits, plan);
  if (plan != NULL) return service_front_launch(fds[0], child_pid);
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
