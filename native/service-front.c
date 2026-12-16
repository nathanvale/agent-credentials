#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#else
#define _GNU_SOURCE
#endif
#define __STDC_WANT_LIB_EXT1__ 1

#include "service-front.h"

#include "keychain-pipe-frame.h"
#include "launch-ledger.h"
#include "root-chain.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#ifdef __APPLE__
#include <spawn.h>
#endif
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __APPLE__
/* Platform: glibc omits Annex K memset_s; explicit_bzero guarantees zeroization without dead-store elimination. */
static int memset_s(void *dest, size_t destsz, int ch, size_t count) {
  if (dest == NULL) return EINVAL;
  size_t limit = count < destsz ? count : destsz;
  if (ch == 0) {
    explicit_bzero(dest, limit);
  } else {
    memset(dest, ch, limit);
  }
  return count > destsz ? EINVAL : 0;
}
#endif

#include <stdio.h>

#if defined(CRED_TEST_SERVICE_USER_SELF) && !defined(CRED_TEST_SERVICE_STATE_FOLDER)
#error "A test Service front that stays its own user needs CRED_TEST_SERVICE_STATE_FOLDER."
#endif

#ifdef CRED_TEST_SERVICE_STATE_FOLDER
#define SERVICE_STATE_FOLDER CRED_TEST_SERVICE_STATE_FOLDER
#elif defined(__APPLE__)
#define SERVICE_STATE_FOLDER "/private/var/lib/agent-credentials/service-state"
#else
#define SERVICE_STATE_FOLDER "/var/lib/agent-credentials/service-state"
#endif

#ifdef __APPLE__
#ifdef CRED_TEST_SERVICE_RUN_FOLDER
#define SERVICE_RUN_FOLDER CRED_TEST_SERVICE_RUN_FOLDER
#else
#define SERVICE_RUN_FOLDER "/private/var/lib/agent-credentials/run"
#endif
#endif

#define ANSWER_READY 0x10U
#define ANSWER_FAILED 0x11U
#define FRONT_EXIT 3
#define ARGUMENT_CAPACITY 64U
#define ENVIRONMENT_CAPACITY 8U

static LaunchPlan launch_plan;
static const char *front_label = NULL;
static uid_t front_uid = (uid_t)0U;

LaunchPlan *service_front_plan(void) {
  return &launch_plan;
}

#ifdef CRED_TEST_PAUSE_FOLDER
/* Interface: Test builds only. A pause point is armed by a FIFO the test makes;
 * the front marks the point reached, then blocks until the test writes. */
static void pause_point(const char *name) {
  char resume_path[PATH_MAX];
  char reached_path[PATH_MAX];
  int resume_limit = snprintf(resume_path, sizeof(resume_path), "%s/%s.resume", CRED_TEST_PAUSE_FOLDER, name);
  int reached_limit = snprintf(reached_path, sizeof(reached_path), "%s/%s.reached", CRED_TEST_PAUSE_FOLDER, name);
  if (resume_limit < 0 || reached_limit < 0 || (size_t)resume_limit >= sizeof(resume_path) ||
      (size_t)reached_limit >= sizeof(reached_path) || access(resume_path, F_OK) != 0) {
    return;
  }
  int reached_fd = open(reached_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (reached_fd >= 0) {
    (void)root_chain_record_output(reached_fd, (const uint8_t *)name, strlen(name));
    (void)close(reached_fd);
  }
  int resume_fd = open(resume_path, O_RDONLY | O_CLOEXEC);
  if (resume_fd < 0) return;
  uint8_t byte = 0U;
  (void)read(resume_fd, &byte, 1U);
  (void)close(resume_fd);
}
#else
static void pause_point(const char *name) {
  (void)name;
}
#endif

static void answer_plan(int pipe_fd, uint8_t tag, const char *cause) {
  size_t cause_limit = cause == NULL ? 0U : strlen(cause);
  uint8_t header[5] = { tag, 0U, 0U, 0U, 0U };
  keychain_pipe_record_limit(header + 1, (uint32_t)cause_limit);
  if (root_chain_record_output(pipe_fd, header, sizeof(header)) && cause_limit > 0U) {
    (void)root_chain_record_output(pipe_fd, (const uint8_t *)cause, cause_limit);
  }
}

static const char *find_service_user(const LaunchPlan *plan, uid_t *uid, gid_t *gid) {
#ifdef CRED_TEST_SERVICE_USER_SELF
  (void)plan;
  if (geteuid() == (uid_t)0U) return "test-user-switch-as-root";
  *uid = getuid();
  *gid = getgid();
  return NULL;
#else
  if (geteuid() != (uid_t)0U) return "front-not-root";
  const struct passwd *entry = getpwnam(plan->service_user);
  if (entry == NULL || entry->pw_uid == (uid_t)0U) return "service-user-unknown";
  *uid = entry->pw_uid;
  *gid = entry->pw_gid;
  return NULL;
#endif
}

static int open_log(const LaunchPlan *plan, gid_t gid) {
  int fd = open(plan->log_path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0640);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != (nlink_t)1 ||
      fcntl(fd, F_SETFL, O_WRONLY | O_APPEND) != 0) {
    (void)close(fd);
    return -1;
  }
#ifndef CRED_TEST_SERVICE_USER_SELF
  if (geteuid() == (uid_t)0U) {
    if (fchown(fd, (uid_t)0U, gid) != 0 || fchmod(fd, 0640) != 0) {
      (void)close(fd);
      return -1;
    }
  }
#else
  (void)gid;
#endif
  return fd;
}

#ifdef __APPLE__
/* Interface: The pid file is checked before it is emptied, so a pipe, a
 * device or a second name for another file is refused untouched. */
static int write_pid_file(const LaunchPlan *plan) {
  int fd = open(plan->pid_path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != (nlink_t)1 ||
      fcntl(fd, F_SETFL, O_WRONLY) != 0 || ftruncate(fd, 0) != 0) {
    (void)close(fd);
    return -1;
  }
  uint8_t digits[24];
  size_t used = sizeof(digits);
  digits[--used] = (uint8_t)'\n';
  uint64_t pid = (uint64_t)getpid();
  do {
    digits[--used] = (uint8_t)('0' + (pid % 10U));
    pid /= 10U;
  } while (pid > 0U && used > 0U);
  if (!root_chain_record_output(fd, digits + used, sizeof(digits) - used)) {
    (void)close(fd);
    return -1;
  }
  return fd;
}
#endif

static bool switch_user(const LaunchPlan *plan, uid_t uid, gid_t gid) {
#ifdef CRED_TEST_SERVICE_USER_SELF
  (void)plan;
#elif defined(__APPLE__)
  if (initgroups(plan->service_user, (int)gid) != 0) return false;
#else
  if (initgroups(plan->service_user, gid) != 0) return false;
#endif
  if (setgid(gid) != 0 || setuid(uid) != 0) return false;
  return getuid() == uid && geteuid() == uid && getgid() == gid && getegid() == gid &&
         setuid((uid_t)0U) != 0;
}

static bool is_program(const char *path) {
  struct stat st;
  return stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

static int reap_release(pid_t release_pid) {
  int status = 0;
  while (waitpid(release_pid, &status, 0) < 0) {
    if (errno != EINTR) return FRONT_EXIT;
  }
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1;
}

static void record_failure(const char *cause) {
  root_chain_record_cause("credentials: the Service front could not start the program (");
  root_chain_record_cause(cause);
  root_chain_record_cause("). Repair: fix what the cause names, then let launchd or systemd start the Service rule again.\n");
}

static bool front_is_root(void) {
#ifdef CRED_TEST_SERVICE_USER_SELF
  return true;
#else
  return geteuid() == (uid_t)0U;
#endif
}

static const char *read_label(int argument_count, const char *const *arguments) {
  const char *label = NULL;
  for (int index = 1; index < argument_count; index += 1) {
    const char *token = arguments[index];
    const char *value = NULL;
    if (token == NULL || strcmp(token, "--") == 0) break;
    if (strcmp(token, "--deadline-ms") == 0) {
      index += 1;
    } else if (strcmp(token, "--label") == 0) {
      index += 1;
      if (index >= argument_count || arguments[index] == NULL) return NULL;
      value = arguments[index];
    } else if (strncmp(token, "--label=", 8U) == 0) {
      value = token + 8U;
    }
    if (value != NULL) {
      if (label != NULL) return NULL;
      label = value;
    }
  }
  return label;
}

static void truncate_stale_pid_file(const char *label, uid_t expect_uid) {
#ifdef __APPLE__
  if (label == NULL || label[0] == '\0') return;
  for (const char *cursor = label; *cursor != '\0'; cursor += 1) {
    char ch = *cursor;
    bool ok = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-';
    if (!ok) return;
  }
  char pid_path[PATH_MAX];
  int len = snprintf(pid_path, sizeof(pid_path), "%s/%s.pid", SERVICE_RUN_FOLDER, label);
  if (len <= 0 || (size_t)len >= sizeof(pid_path)) return;
  int fd = open(pid_path, O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return;
  struct stat st;
  if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == expect_uid && st.st_nlink == 1U) {
    (void)ftruncate(fd, 0);
  }
  (void)close(fd);
#else
  (void)label;
  (void)expect_uid;
#endif
}

bool service_front_safe_launch(
    int argument_count,
    const char *const *arguments,
    uid_t expect_uid,
    int *exit_code) {
  if (!front_is_root()) return true;
  const char *label = read_label(argument_count, arguments);
  if (label != NULL) truncate_stale_pid_file(label, expect_uid);
  LaunchLedgerRead ledger = label == NULL
      ? LAUNCH_LEDGER_UNSAFE
      : launch_ledger_read(SERVICE_STATE_FOLDER, label, expect_uid);
  if (ledger == LAUNCH_LEDGER_OPEN) {
    front_label = label;
    front_uid = expect_uid;
    return true;
  }
  if (ledger == LAUNCH_LEDGER_REFUSED) {
    root_chain_record_cause(
        "credentials: a Refused marker stops this Service rule, so no secret was read. Repair: fix what the marker's cause names, then as root remove refused/<label> and ledger/<label> under " SERVICE_STATE_FOLDER ".\n");
    *exit_code = 0;
    return false;
  }
  root_chain_record_cause(
      "credentials: the Service front could not check its Refused marker and launch ledger (label-or-state-unsafe), so no secret was read. Repair: pass exactly one --label and make " SERVICE_STATE_FOLDER " a root-owned 0700 folder under root-owned folders.\n");
  *exit_code = FRONT_EXIT;
  return false;
}

static int give_up(int pipe_fd, pid_t release_pid, int pid_fd, const char *cause) {
  if (pipe_fd >= 0) {
    answer_plan(pipe_fd, ANSWER_FAILED, cause);
    (void)close(pipe_fd);
  }
  record_failure(cause);
  if (pid_fd >= 0) (void)ftruncate(pid_fd, 0);
  (void)memset_s(&launch_plan, sizeof(launch_plan), 0, sizeof(launch_plan));
  if (release_pid > 0) (void)reap_release(release_pid);
  return FRONT_EXIT;
}

/* Interface: ARGUMENT_CAPACITY and ENVIRONMENT_CAPACITY size this file's exec
 * vectors. launch_plan_read owns the plan's real limits, which are no larger; a
 * plan beyond a capacity is not started. */
/* Platform: POSIX_SPAWN_SETEXEC replaces this process, so the program keeps the
 * pid launchd watches; POSIX_SPAWN_CLOEXEC_DEFAULT closes every descriptor the
 * file actions do not name, the Keychain pipe and log_fd itself included. With
 * SETEXEC a dup2 action fails with EBADF when its source is close-on-exec, so
 * log_fd loses that flag just before the spawn. */
static void become_program(const LaunchPlan *plan, int log_fd) {
  static char fixed_path[] = "PATH=/usr/bin:/bin";
  char *arguments[ARGUMENT_CAPACITY + 2U];
  char *environment[ENVIRONMENT_CAPACITY + 2U];
  if (plan->argument_count > ARGUMENT_CAPACITY || plan->secret_count > ENVIRONMENT_CAPACITY ||
      fcntl(log_fd, F_SETFD, 0) != 0) {
    return;
  }

  size_t argument_used = 0U;
  arguments[argument_used++] = (char *)(uintptr_t)plan->executable;
  const char *argument = plan->arguments;
  for (uint32_t index = 0U; index < plan->argument_count; index += 1U) {
    arguments[argument_used++] = (char *)(uintptr_t)argument;
    argument += strlen(argument) + 1U;
  }
  arguments[argument_used] = NULL;

  size_t environment_used = 0U;
  environment[environment_used++] = fixed_path;
  const char *entry = plan->environment;
  for (uint32_t index = 0U; index < plan->secret_count; index += 1U) {
    environment[environment_used++] = (char *)(uintptr_t)entry;
    entry += strlen(entry) + 1U;
  }
  environment[environment_used] = NULL;

#ifdef __APPLE__
  posix_spawn_file_actions_t actions;
  if (posix_spawn_file_actions_init(&actions) != 0) return;
  posix_spawnattr_t attr;
  if (posix_spawnattr_init(&attr) != 0) {
    (void)posix_spawn_file_actions_destroy(&actions);
    return;
  }
  sigset_t empty_mask;
  sigemptyset(&empty_mask);
  sigset_t all_signals;
  sigfillset(&all_signals);
  short flags = (short)(POSIX_SPAWN_SETEXEC | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF |
                        POSIX_SPAWN_SETSIGMASK);
  if (posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 &&
      posix_spawn_file_actions_adddup2(&actions, log_fd, STDOUT_FILENO) == 0 &&
      posix_spawn_file_actions_adddup2(&actions, log_fd, STDERR_FILENO) == 0 &&
      posix_spawnattr_setsigmask(&attr, &empty_mask) == 0 &&
      posix_spawnattr_setsigdefault(&attr, &all_signals) == 0 &&
      posix_spawnattr_setflags(&attr, flags) == 0) {
    pid_t unused_pid = 0;
    (void)posix_spawn(&unused_pid, plan->executable, &actions, &attr, arguments, environment);
  }
  (void)posix_spawnattr_destroy(&attr);
  (void)posix_spawn_file_actions_destroy(&actions);
#else
  /* Platform: Linux 5.9+ close_range closes every descriptor from 3 upward
   * before execve so no Keychain pipe, log_fd or pid_fd leaks to the server. */
  int dev_null_fd = open("/dev/null", O_RDONLY);
  if (dev_null_fd < 0) return;
  if (dup2(dev_null_fd, STDIN_FILENO) != STDIN_FILENO ||
      dup2(log_fd, STDOUT_FILENO) != STDOUT_FILENO ||
      dup2(log_fd, STDERR_FILENO) != STDERR_FILENO) {
    (void)close(dev_null_fd);
    return;
  }
  if (close_range(3U, ~0U, 0U) != 0) return;
  struct sigaction default_action = { 0 };
  default_action.sa_handler = SIG_DFL;
  sigemptyset(&default_action.sa_mask);
  for (int sig = 1; sig < NSIG; sig += 1) {
    if (sig == SIGKILL || sig == SIGSTOP) continue;
    (void)sigaction(sig, &default_action, NULL);
  }
  sigset_t empty_mask;
  sigemptyset(&empty_mask);
  if (sigprocmask(SIG_SETMASK, &empty_mask, NULL) != 0) return;
  (void)execve(plan->executable, arguments, environment);
#endif
}

int service_front_launch(int pipe_fd, pid_t release_pid) {
  const LaunchPlan *plan = &launch_plan;
  if (!plan->complete) {
    (void)memset_s(&launch_plan, sizeof(launch_plan), 0, sizeof(launch_plan));
    (void)close(pipe_fd);
    return reap_release(release_pid);
  }
  pause_point("plan-read");
  if (plan->refused) {
    if (front_label != NULL) truncate_stale_pid_file(front_label, front_uid);
    if (plan->permanent && front_label != NULL &&
        !refused_marker_record(SERVICE_STATE_FOLDER, front_label, plan->cause, front_uid)) {
      root_chain_record_cause(
          "credentials: the Service front could not write the Refused marker (marker-unwritable). Repair: make " SERVICE_STATE_FOLDER " a root-owned 0700 folder.\n");
    }
    return give_up(pipe_fd, release_pid, -1, plan->cause);
  }

  uid_t uid = (uid_t)0U;
  gid_t gid = (gid_t)0U;
  const char *cause = find_service_user(plan, &uid, &gid);
  if (cause != NULL) return give_up(pipe_fd, release_pid, -1, cause);
  int log_fd = open_log(plan, gid);
  if (log_fd < 0) return give_up(pipe_fd, release_pid, -1, "log-unavailable");
#ifdef __APPLE__
  int pid_fd = write_pid_file(plan);
  if (pid_fd < 0) return give_up(pipe_fd, release_pid, -1, "pid-file-unavailable");
#else
  int pid_fd = -1;
#endif
  if (!switch_user(plan, uid, gid)) return give_up(pipe_fd, release_pid, pid_fd, "user-switch-failed");
  if (chdir(plan->working_folder) != 0)
    return give_up(pipe_fd, release_pid, pid_fd, "working-folder-unavailable");
  if (!is_program(plan->executable)) return give_up(pipe_fd, release_pid, pid_fd, "executable-missing");

  pause_point("before-ready");
  sigset_t forwarded;
  sigemptyset(&forwarded);
  sigaddset(&forwarded, SIGTERM);
  sigaddset(&forwarded, SIGHUP);
  (void)sigprocmask(SIG_BLOCK, &forwarded, NULL);
  answer_plan(pipe_fd, ANSWER_READY, NULL);
  (void)close(pipe_fd);
  if (reap_release(release_pid) != 0) return give_up(-1, 0, pid_fd, "release-build-failed");

  pause_point("before-exec");
  become_program(plan, log_fd);
  return give_up(-1, 0, pid_fd, "exec-failed");
}
