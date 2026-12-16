#define _DARWIN_C_SOURCE

#include "root-chain.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

bool root_chain_record_output(int fd, const uint8_t *buffer, size_t length) {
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

void root_chain_record_cause(const char *message) {
  (void)root_chain_record_output(STDERR_FILENO, (const uint8_t *)message, strlen(message));
}

bool root_chain_safe_launch(void) {
  return fcntl(0, F_GETFD) >= 0 && fcntl(1, F_GETFD) >= 0 && fcntl(2, F_GETFD) >= 0;
}

static void record_launch_failure(const char *prefix, const char *cause) {
  root_chain_record_cause(prefix);
  root_chain_record_cause(cause);
  root_chain_record_cause(" Repair: reinstall ");
  root_chain_record_cause(prefix);
  root_chain_record_cause(" at its supported root-owned path and rerun it.\n");
}

void root_chain_launch_safe_env(char **safe_argv, const char *prefix) {
  char raw_path[PATH_MAX];
  uint32_t path_size = (uint32_t)sizeof(raw_path);
  if (_NSGetExecutablePath(raw_path, &path_size) != 0) {
    record_launch_failure(prefix, ": failed to resolve executable path.");
    _exit(3);
  }
  char resolved_path[PATH_MAX];
  const char *exec_path = realpath(raw_path, resolved_path);
  char *empty_env[1] = { NULL };
  execve(exec_path != NULL ? exec_path : raw_path, safe_argv, empty_env);
  record_launch_failure(prefix, ": failed to clear environment.");
  _exit(3);
}

static bool verify_directory_node(const char *dir_path, uid_t expect_uid) {
  int fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st;
  bool ok = fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
            (st.st_uid == expect_uid || st.st_uid == (uid_t)0U) &&
            (st.st_mode & 0022U) == 0U;
  (void)close(fd);
  return ok;
}

static bool verify_ancestor_folders(const char *target_path, uid_t expect_uid) {
  if (target_path == NULL || target_path[0] != '/') return false;
  size_t target_len = strlen(target_path);
  if (target_len < 2U || target_len >= PATH_MAX || !verify_directory_node("/", expect_uid)) return false;
  char prefix[PATH_MAX];
  for (size_t index = 1U; index < target_len; index += 1U) {
    if (target_path[index] == '/') {
      memcpy(prefix, target_path, index);
      prefix[index] = '\0';
      if (!verify_directory_node(prefix, expect_uid)) return false;
    }
  }
  return true;
}

bool root_chain_safe_folder(const char *folder_path, uid_t expect_uid) {
  if (!verify_ancestor_folders(folder_path, expect_uid)) return false;
  int fd = open(folder_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st;
  bool ok = fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
            (st.st_uid == expect_uid || st.st_uid == (uid_t)0U) &&
            (st.st_mode & 0077U) == 0U;
  (void)close(fd);
  return ok;
}

bool root_chain_safe_path(const char *target_path, uid_t expect_uid) {
  if (!verify_ancestor_folders(target_path, expect_uid)) return false;
  int fd = open(target_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st;
  bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
            st.st_uid == expect_uid &&
            (st.st_mode & 0022U) == 0U && (st.st_mode & 0111U) != 0U;
  (void)close(fd);
  return ok;
}
