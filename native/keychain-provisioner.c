#define _DARWIN_C_SOURCE
#define __STDC_WANT_LIB_EXT1__ 1

#include "root-chain.h"

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef CRED_DEFAULT_LAUNCHER
#define CRED_DEFAULT_LAUNCHER "/usr/local/bin/credentials"
#endif

#ifndef CRED_EXPECT_UID
#define CRED_EXPECT_UID 0U
#endif

#define PROVISIONER_SECRET_LIMIT 65536U
#define PROVISIONER_USAGE_REPAIR \
  "Repair: pass --service <svc> --account <acct> [--launcher <abs-path>] [--keychain <path>] and pipe the secret on stdin.\n"

extern char **environ;

typedef struct {
  const char *service;
  const char *account;
  const char *launcher;
  const char *keychain;
} ProvisionerOptions;

typedef struct {
  CFStringRef (*str_create)(CFAllocatorRef, const UInt8 *, CFIndex, CFStringEncoding, Boolean);
  CFDataRef (*data_create)(CFAllocatorRef, const UInt8 *, CFIndex);
  CFMutableDictionaryRef (*dict_create)(
      CFAllocatorRef, CFIndex, const CFDictionaryKeyCallBacks *, const CFDictionaryValueCallBacks *);
  void (*dict_set)(CFMutableDictionaryRef, const void *, const void *);
  CFArrayRef (*array_create)(CFAllocatorRef, const void **, CFIndex, const CFArrayCallBacks *);
  void (*release)(CFTypeRef);
  OSStatus (*set_ui)(Boolean);
  OSStatus (*kc_open)(const char *, SecKeychainRef *);
  OSStatus (*kc_copy_default)(SecKeychainRef *);
  OSStatus (*kc_get_status)(SecKeychainRef, SecKeychainStatus *);
  OSStatus (*find_generic_pw)(
      CFTypeRef, UInt32, const char *, UInt32, const char *, UInt32 *, void **, SecKeychainItemRef *);
  OSStatus (*item_delete)(SecKeychainItemRef);
  OSStatus (*trusted_app_create)(const char *, SecTrustedApplicationRef *);
  OSStatus (*access_create)(CFStringRef, CFArrayRef, SecAccessRef *);
  OSStatus (*item_add)(CFDictionaryRef, CFTypeRef *);
  CFAllocatorRef alloc;
  const CFDictionaryKeyCallBacks *dict_key_cb;
  const CFDictionaryValueCallBacks *dict_val_cb;
  const CFArrayCallBacks *array_cb;
  CFStringRef k_class;
  CFStringRef k_generic_pw;
  CFStringRef k_service;
  CFStringRef k_account;
  CFStringRef k_value_data;
  CFStringRef k_attr_access;
  CFStringRef k_use_keychain;
} ProvisionerApi;

static int fail_usage(const char *reason) {
  root_chain_record_cause("credentials-provisioner: ");
  root_chain_record_cause(reason);
  root_chain_record_cause(" ");
  root_chain_record_cause(PROVISIONER_USAGE_REPAIR);
  return 2;
}

static int fail_runtime(const char *reason, const char *repair) {
  root_chain_record_cause("credentials-provisioner: ");
  root_chain_record_cause(reason);
  root_chain_record_cause(" Repair: ");
  root_chain_record_cause(repair);
  root_chain_record_cause("\n");
  return 3;
}

static bool assign_flag_value(const char **slot, const char *value) {
  if (*slot != NULL || value == NULL || value[0] == '\0') return false;
  *slot = value;
  return true;
}

static bool parse_options(int argc, char **argv, ProvisionerOptions *opts) {
  memset(opts, 0, sizeof(*opts));
  for (int index = 1; index < argc; index += 1) {
    const char *flag = argv[index];
    if (flag == NULL || flag[0] != '-' || flag[1] != '-' || flag[2] == '\0') {
      (void)fail_usage("unexpected positional argument.");
      return false;
    }
    if (index + 1 >= argc) {
      (void)fail_usage("missing value for option.");
      return false;
    }
    const char *value = argv[index + 1];
    index += 1;
    if (value[0] == '-' && value[1] == '-') {
      (void)fail_usage("option value is another option.");
      return false;
    }
    if (strcmp(flag, "--service") == 0) {
      if (!assign_flag_value(&opts->service, value)) {
        (void)fail_usage("duplicate or empty --service.");
        return false;
      }
    } else if (strcmp(flag, "--account") == 0) {
      if (!assign_flag_value(&opts->account, value)) {
        (void)fail_usage("duplicate or empty --account.");
        return false;
      }
    } else if (strcmp(flag, "--launcher") == 0) {
      if (!assign_flag_value(&opts->launcher, value)) {
        (void)fail_usage("duplicate or empty --launcher.");
        return false;
      }
    } else if (strcmp(flag, "--keychain") == 0) {
      if (!assign_flag_value(&opts->keychain, value)) {
        (void)fail_usage("duplicate or empty --keychain.");
        return false;
      }
    } else {
      (void)fail_usage("unknown option.");
      return false;
    }
  }
  if (opts->service == NULL || opts->account == NULL) {
    (void)fail_usage("missing required --service or --account.");
    return false;
  }
  if (opts->launcher == NULL) {
    opts->launcher = CRED_DEFAULT_LAUNCHER;
  }
  if (opts->launcher[0] != '/') {
    (void)fail_usage("--launcher must be an absolute path.");
    return false;
  }
  return true;
}

static bool read_secret_stdin(uint8_t *buffer, size_t capacity, size_t *length_out) {
  *length_out = 0U;
  if (isatty(STDIN_FILENO) != 0) {
    (void)fail_runtime(
        "refusing interactive terminal stdin.",
        "pipe secret bytes from a file or command instead of a TTY.");
    return false;
  }
  size_t total = 0U;
  while (total < capacity) {
    ssize_t chunk = read(STDIN_FILENO, buffer + total, capacity - total);
    if (chunk < 0) {
      if (errno == EINTR) continue;
      (void)fail_runtime(
          "failed reading secret from stdin.",
          "verify stdin is readable and rerun credentials-provisioner.");
      return false;
    }
    if (chunk == 0) break;
    total += (size_t)chunk;
  }
  if (total == capacity) {
    for (;;) {
      uint8_t extra = 0U;
      ssize_t chunk = read(STDIN_FILENO, &extra, 1U);
      (void)memset_s(&extra, sizeof(extra), 0, sizeof(extra));
      if (chunk < 0) {
        if (errno == EINTR) continue;
        (void)fail_runtime(
            "failed reading secret from stdin.",
            "verify stdin is readable and rerun credentials-provisioner.");
        return false;
      }
      if (chunk > 0) {
        (void)fail_runtime(
            "secret on stdin exceeds 65536 bytes.",
            "provide a secret between 1 and 65536 bytes on stdin.");
        return false;
      }
      break;
    }
  }
  if (total == 0U) {
    (void)fail_runtime(
        "empty secret on stdin.",
        "pipe 1 to 65536 secret bytes on stdin.");
    return false;
  }
  *length_out = total;
  return true;
}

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
static bool load_provisioner_api(ProvisionerApi *api) {
  memset(api, 0, sizeof(*api));
  void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY | RTLD_LOCAL);
  void *sec = cf != NULL ? dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY | RTLD_LOCAL) : NULL;
  if (cf == NULL || sec == NULL) return false;

  bool refs_ok = true;
  api->dict_key_cb = dlsym(cf, "kCFTypeDictionaryKeyCallBacks");
  api->dict_val_cb = dlsym(cf, "kCFTypeDictionaryValueCallBacks");
  api->array_cb = dlsym(cf, "kCFTypeArrayCallBacks");
  api->alloc = load_ref(cf, "kCFAllocatorDefault", true, &refs_ok);
  LOAD_REF(sec, "kSecClass", k_class);
  LOAD_REF(sec, "kSecClassGenericPassword", k_generic_pw);
  LOAD_REF(sec, "kSecAttrService", k_service);
  LOAD_REF(sec, "kSecAttrAccount", k_account);
  LOAD_REF(sec, "kSecValueData", k_value_data);
  LOAD_REF(sec, "kSecAttrAccess", k_attr_access);
  LOAD_REF(sec, "kSecUseKeychain", k_use_keychain);

  bool loaded = refs_ok && api->dict_key_cb != NULL && api->dict_val_cb != NULL && api->array_cb != NULL &&
      LOAD_FN(cf, "CFStringCreateWithBytes", str_create) &&
      LOAD_FN(cf, "CFDataCreate", data_create) &&
      LOAD_FN(cf, "CFDictionaryCreateMutable", dict_create) &&
      LOAD_FN(cf, "CFDictionarySetValue", dict_set) &&
      LOAD_FN(cf, "CFArrayCreate", array_create) &&
      LOAD_FN(cf, "CFRelease", release) &&
      LOAD_FN(sec, "SecKeychainSetUserInteractionAllowed", set_ui) &&
      LOAD_FN(sec, "SecKeychainOpen", kc_open) &&
      LOAD_FN(sec, "SecKeychainCopyDefault", kc_copy_default) &&
      LOAD_FN(sec, "SecKeychainGetStatus", kc_get_status) &&
      LOAD_FN(sec, "SecKeychainFindGenericPassword", find_generic_pw) &&
      LOAD_FN(sec, "SecKeychainItemDelete", item_delete) &&
      LOAD_FN(sec, "SecTrustedApplicationCreateFromPath", trusted_app_create) &&
      LOAD_FN(sec, "SecAccessCreate", access_create) &&
      LOAD_FN(sec, "SecItemAdd", item_add);
  if (!loaded) return false;
  (void)api->set_ui(false);
  return true;
}

#undef LOAD_REF
#undef LOAD_FN

static bool resolve_keychain_path(const char *path, char *resolved) {
  char joined[PATH_MAX];
  char cwd[PATH_MAX];
  int joined_length = -1;
  if (path[0] == '/') {
    joined_length = snprintf(joined, sizeof(joined), "%s", path);
  } else if (getcwd(cwd, sizeof(cwd)) != NULL) {
    joined_length = snprintf(joined, sizeof(joined), "%s/%s", cwd, path);
  }
  if (joined_length < 0 || (size_t)joined_length >= sizeof(joined)) return false;
  char *name = strrchr(joined, '/');
  if (name == NULL || name[1] == '\0' || strcmp(name, "/.") == 0 || strcmp(name, "/..") == 0) return false;
  char parent[PATH_MAX];
  *name = '\0';
  name += 1;
  if (realpath(joined[0] == '\0' ? "/" : joined, parent) == NULL) return false;
  int resolved_length = snprintf(
      resolved, PATH_MAX, "%s/%s", strcmp(parent, "/") == 0 ? "" : parent, name);
  return resolved_length > 0 && (size_t)resolved_length < PATH_MAX;
}

static bool verify_keychain_file(const char *path) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st;
  bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode);
  (void)close(fd);
  return ok;
}

static int provision_keychain_item(
    const ProvisionerApi *api,
    const ProvisionerOptions *opts,
    const uint8_t *secret_bytes,
    size_t secret_length) {
  int exit_code = 3;
  size_t service_len = strlen(opts->service);
  size_t account_len = strlen(opts->account);
  if (service_len > (size_t)UINT32_MAX || account_len > (size_t)UINT32_MAX) {
    return fail_runtime(
        "service or account name exceeds Keychain limit.",
        "pass shorter --service and --account names.");
  }

  SecKeychainRef kc = NULL;
  CFStringRef cf_service = NULL;
  CFStringRef cf_account = NULL;
  SecTrustedApplicationRef trusted_app = NULL;
  CFArrayRef trusted_apps = NULL;
  SecAccessRef access = NULL;
  CFDataRef cf_secret_data = NULL;
  CFMutableDictionaryRef add_dict = NULL;

  if (opts->keychain != NULL) {
    if (api->kc_open(opts->keychain, &kc) != errSecSuccess || kc == NULL) {
      (void)fail_runtime(
          "failed to open target keychain.",
          "verify --keychain points to an existing unlocked keychain.");
      goto cleanup;
    }
  } else {
    if (api->kc_copy_default(&kc) != errSecSuccess || kc == NULL) {
      (void)fail_runtime(
          "failed to open default keychain.",
          "unlock the default login keychain or pass --keychain <path>.");
      goto cleanup;
    }
  }

  SecKeychainStatus kc_status = 0U;
  if (api->kc_get_status(kc, &kc_status) != errSecSuccess ||
      (kc_status & (SecKeychainStatus)kSecUnlockStateStatus) == 0U) {
    (void)fail_runtime(
        "target keychain is locked or unreadable.",
        "unlock the target keychain and rerun credentials-provisioner.");
    goto cleanup;
  }

  cf_service = api->str_create(
      api->alloc, (const UInt8 *)opts->service, (CFIndex)service_len, kCFStringEncodingUTF8, false);
  cf_account = api->str_create(
      api->alloc, (const UInt8 *)opts->account, (CFIndex)account_len, kCFStringEncodingUTF8, false);
  if (cf_service == NULL || cf_account == NULL) {
    (void)fail_runtime(
        "failed to encode service or account as UTF-8.",
        "pass valid UTF-8 values for --service and --account.");
    goto cleanup;
  }

  if (api->trusted_app_create(opts->launcher, &trusted_app) != errSecSuccess || trusted_app == NULL) {
    (void)fail_runtime(
        "failed to create trusted application requirement for launcher.",
        "verify --launcher is a valid signed macOS binary.");
    goto cleanup;
  }
  const void *apps[1] = { trusted_app };
  trusted_apps = api->array_create(api->alloc, apps, 1, api->array_cb);
  if (trusted_apps == NULL) {
    (void)fail_runtime(
        "failed to allocate trusted application list.",
        "rerun credentials-provisioner.");
    goto cleanup;
  }
  if (api->access_create(cf_service, trusted_apps, &access) != errSecSuccess || access == NULL) {
    (void)fail_runtime(
        "failed to create keychain access control object.",
        "verify the keychain is unlocked and rerun credentials-provisioner.");
    goto cleanup;
  }

  cf_secret_data = api->data_create(api->alloc, secret_bytes, (CFIndex)secret_length);
  add_dict = api->dict_create(api->alloc, 6, api->dict_key_cb, api->dict_val_cb);
  if (cf_secret_data == NULL || add_dict == NULL) {
    (void)fail_runtime(
        "failed to build keychain item attributes.",
        "rerun credentials-provisioner.");
    goto cleanup;
  }

  api->dict_set(add_dict, api->k_class, api->k_generic_pw);
  api->dict_set(add_dict, api->k_service, cf_service);
  api->dict_set(add_dict, api->k_account, cf_account);
  api->dict_set(add_dict, api->k_value_data, cf_secret_data);
  api->dict_set(add_dict, api->k_attr_access, access);
  api->dict_set(add_dict, api->k_use_keychain, kc);

  SecKeychainItemRef existing = NULL;
  OSStatus find_status = api->find_generic_pw(
      kc,
      (UInt32)service_len,
      opts->service,
      (UInt32)account_len,
      opts->account,
      NULL,
      NULL,
      &existing);
  if (find_status == errSecSuccess && existing != NULL) {
    OSStatus del_status = api->item_delete(existing);
    api->release(existing);
    if (del_status != errSecSuccess) {
      (void)fail_runtime(
          "failed to delete existing keychain item.",
          "unlock the keychain and verify permission to delete the item.");
      goto cleanup;
    }
  } else if (find_status != errSecItemNotFound) {
    if (existing != NULL) api->release(existing);
    (void)fail_runtime(
        "failed to query existing keychain item.",
        "unlock the keychain and rerun credentials-provisioner.");
    goto cleanup;
  }

  if (api->item_add(add_dict, NULL) != errSecSuccess) {
    (void)fail_runtime(
        "failed to add keychain item.",
        "unlock the keychain and verify it is writable, then rerun credentials-provisioner.");
    goto cleanup;
  }
  exit_code = 0;

cleanup:
  if (add_dict != NULL) api->release(add_dict);
  if (cf_secret_data != NULL) api->release(cf_secret_data);
  if (access != NULL) api->release(access);
  if (trusted_apps != NULL) api->release(trusted_apps);
  if (trusted_app != NULL) api->release(trusted_app);
  if (cf_account != NULL) api->release(cf_account);
  if (cf_service != NULL) api->release(cf_service);
  if (kc != NULL) api->release(kc);
  return exit_code;
}

int main(int argc, char **argv) {
  static uint8_t secret_buffer[PROVISIONER_SECRET_LIMIT];
  if (!root_chain_safe_launch()) {
    return fail_runtime(
        "stdin, stdout or stderr is closed.",
        "reopen all three standard descriptors and pipe the secret on stdin.");
  }
  int safe_argc = (argc > 0 && argv != NULL) ? argc : 0;
  char *empty_argv[1] = { NULL };
  char **safe_argv = (safe_argc > 0) ? argv : empty_argv;
  if (environ != NULL && environ[0] != NULL) {
    root_chain_launch_safe_env(safe_argv, "credentials-provisioner");
  }

  ProvisionerOptions opts;
  if (!parse_options(safe_argc, safe_argv, &opts)) return 2;

  if (!root_chain_safe_path(opts.launcher, (uid_t)CRED_EXPECT_UID)) {
    return fail_runtime(
        "launcher binary failed root-chain check.",
        "install the signed launcher under a root-owned path and pass --launcher.");
  }

  static char keychain_path[PATH_MAX];
  if (opts.keychain != NULL) {
    if (!resolve_keychain_path(opts.keychain, keychain_path)) {
      return fail_runtime(
          "target keychain path cannot be resolved to an absolute path.",
          "pass --keychain naming a keychain file in an existing folder.");
    }
    opts.keychain = keychain_path;
  }

  if (opts.keychain != NULL && !verify_keychain_file(opts.keychain)) {
    return fail_runtime(
        "target keychain path does not exist or is not a regular file.",
        "pass --keychain pointing to an existing regular keychain file.");
  }

  size_t secret_length = 0U;
  if (!read_secret_stdin(secret_buffer, sizeof(secret_buffer), &secret_length)) {
    (void)memset_s(secret_buffer, sizeof(secret_buffer), 0, sizeof(secret_buffer));
    return 3;
  }

  ProvisionerApi api;
  int exit_code = 3;
  if (!load_provisioner_api(&api)) {
    (void)fail_runtime(
        "failed to load macOS Security framework.",
        "run credentials-provisioner on macOS with standard system frameworks.");
  } else {
    exit_code = provision_keychain_item(&api, &opts, secret_buffer, secret_length);
  }
  (void)memset_s(secret_buffer, sizeof(secret_buffer), 0, sizeof(secret_buffer));
  return exit_code;
}
