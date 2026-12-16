#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#else
#define _GNU_SOURCE
#endif

#include "root-chain.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <spawn.h>
#endif
#include <signal.h>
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
#ifdef __APPLE__
  uint32_t path_size = (uint32_t)sizeof(raw_path);
  if (_NSGetExecutablePath(raw_path, &path_size) != 0) {
    record_launch_failure(prefix, ": failed to resolve executable path.");
    _exit(3);
  }
#else
  ssize_t link_len = readlink("/proc/self/exe", raw_path, sizeof(raw_path) - 1U);
  if (link_len <= 0 || (size_t)link_len >= sizeof(raw_path) - 1U) {
    record_launch_failure(prefix, ": failed to resolve executable path.");
    _exit(3);
  }
  raw_path[link_len] = '\0';
#endif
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
  if (target_len < 2U || target_len >= PATH_MAX) return false;
  size_t start_index = 1U;
#ifdef CRED_TEST_CHAIN_TOP
  const char *chain_top = CRED_TEST_CHAIN_TOP;
  size_t top_len = strlen(chain_top);
  if (top_len < 2U || top_len >= target_len ||
      memcmp(target_path, chain_top, top_len) != 0 ||
      target_path[top_len] != '/' ||
      !verify_directory_node(chain_top, expect_uid)) {
    return false;
  }
  start_index = top_len + 1U;
#else
  if (!verify_directory_node("/", expect_uid)) return false;
#endif
  char prefix[PATH_MAX];
  for (size_t index = start_index; index < target_len; index += 1U) {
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

bool root_chain_launch_child(
    const char *target_path,
    char **safe_argv,
    int child_pipe_fd,
    pid_t *child_pid_out) {
#ifdef __APPLE__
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
    spawn_rc = posix_spawn(child_pid_out, target_path, &actions, &attr, safe_argv, empty_env);
  }
  (void)posix_spawnattr_destroy(&attr);
  (void)posix_spawn_file_actions_destroy(&actions);
  return configured && spawn_rc == 0;
#else
  /* Platform: Linux 5.9+ close_range closes descriptors above fd 3 after dup2
   * so only stdio and the Keychain pipe reach credentials-bin. */
  pid_t pid = fork();
  if (pid < 0) return false;
  if (pid == 0) {
    if (child_pipe_fd != 3) {
      if (dup2(child_pipe_fd, 3) != 3) {
        root_chain_record_cause("credentials: failed to bind Keychain pipe on FD 3. Repair: verify process file descriptor limits and rerun.\n");
        _exit(127);
      }
    } else if (fcntl(3, F_SETFD, 0) != 0) {
      root_chain_record_cause("credentials: failed to clear close-on-exec on FD 3. Repair: verify process file descriptor limits and rerun.\n");
      _exit(127);
    }
    if (close_range(4U, ~0U, 0U) != 0) {
      root_chain_record_cause("credentials: close_range failed before child exec. Repair: run on Linux 5.9 or newer and rerun.\n");
      _exit(127);
    }
    struct sigaction default_action = { 0 };
    default_action.sa_handler = SIG_DFL;
    sigemptyset(&default_action.sa_mask);
    for (int sig = 1; sig < NSIG; sig += 1) {
      if (sig == SIGKILL || sig == SIGSTOP) continue;
      (void)sigaction(sig, &default_action, NULL);
    }
    sigset_t empty_mask;
    sigemptyset(&empty_mask);
    if (sigprocmask(SIG_SETMASK, &empty_mask, NULL) != 0) {
      root_chain_record_cause("credentials: failed to reset child signal mask. Repair: rerun under a standard signal environment.\n");
      _exit(127);
    }
    char *empty_env[1] = { NULL };
    (void)execve(target_path, safe_argv, empty_env);
    root_chain_record_cause("credentials: failed to exec credentials-bin. Repair: reinstall credentials-bin at its supported root-owned path and rerun.\n");
    _exit(127);
  }
  *child_pid_out = pid;
  return true;
#endif
}
