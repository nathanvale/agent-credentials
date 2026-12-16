#define _DARWIN_C_SOURCE

#include "keychain-path.h"

#include "root-chain.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef CRED_TEST_SYSTEM_KEYCHAIN_PATH
#define SYSTEM_KEYCHAIN_PATH CRED_TEST_SYSTEM_KEYCHAIN_PATH
#else
#define SYSTEM_KEYCHAIN_PATH "/Library/Keychains/System.keychain"
#endif

static bool refuse(const char *cause, const char *repair) {
  root_chain_record_cause("credentials-provisioner: ");
  root_chain_record_cause(cause);
  root_chain_record_cause(" Repair: ");
  root_chain_record_cause(repair);
  root_chain_record_cause("\n");
  return false;
}

static bool resolve(const char *source, char *resolved) {
  char joined[PATH_MAX];
  char cwd[PATH_MAX];
  int joined_length = -1;
  if (source[0] == '/') {
    joined_length = snprintf(joined, sizeof(joined), "%s", source);
  } else if (getcwd(cwd, sizeof(cwd)) != NULL) {
    joined_length = snprintf(joined, sizeof(joined), "%s/%s", cwd, source);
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

/* Platform: The System keychain is matched by file identity, not by name: the
 * startup volume ignores letter case, and a second hard link is another name
 * for the same keychain. */
static bool is_system_keychain(const struct stat *target) {
  struct stat system_keychain;
  return lstat(SYSTEM_KEYCHAIN_PATH, &system_keychain) == 0 &&
         S_ISREG(system_keychain.st_mode) &&
         system_keychain.st_dev == target->st_dev &&
         system_keychain.st_ino == target->st_ino;
}

#ifdef CRED_TEST_SYSTEM_KEYCHAIN_PATH
/* Interface: Test builds only. The stand-in System keychain is provisioned by
 * the test's own user, and never by root. */
static bool accept_system_caller(void) {
  if (geteuid() != (uid_t)0U) return true;
  return refuse(
      "this test-system-keychain build never provisions as root.",
      "install the release credentials-provisioner and rerun it.");
}
#else
static bool accept_system_caller(void) {
  if (geteuid() == (uid_t)0U) return true;
  return refuse(
      "the System keychain is provisioned only by root.",
      "rerun as root with sudo /usr/local/libexec/agent-credentials/credentials-provisioner"
      " --service <svc> --account <acct> --keychain " SYSTEM_KEYCHAIN_PATH
      " and pipe the secret on stdin.");
}
#endif

bool keychain_path_read(const char *source, KeychainPath *output) {
  output->system = false;
  if (!resolve(source, output->resolved)) {
    return refuse(
        "target keychain path cannot be resolved to an absolute path.",
        "pass --keychain naming a keychain file in an existing folder.");
  }
  int fd = open(output->resolved, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  struct stat target;
  bool regular = fd >= 0 && fstat(fd, &target) == 0 && S_ISREG(target.st_mode);
  if (fd >= 0) (void)close(fd);
  if (!regular) {
    return refuse(
        "target keychain path does not exist or is not a regular file.",
        "pass --keychain pointing to an existing regular keychain file.");
  }
  if (!is_system_keychain(&target)) return true;
  output->system = true;
  (void)snprintf(output->resolved, sizeof(output->resolved), "%s", SYSTEM_KEYCHAIN_PATH);
  return accept_system_caller();
}
