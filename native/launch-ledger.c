#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#else
#define _GNU_SOURCE
#endif

#include "launch-ledger.h"

#include "root-chain.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SECONDS_DIGIT_LIMIT 15U

static const char *const row_kinds[] = { "launch", "restart", "started", "failed", "refused", "unavailable" };

static bool read_row(
    const uint8_t *row,
    size_t row_limit,
    size_t *kind_index,
    int64_t *seconds) {
  const uint8_t *space = memchr(row, ' ', row_limit);
  if (space == NULL) return false;
  size_t kind_limit = (size_t)(space - row);
  size_t found = sizeof(row_kinds) / sizeof(row_kinds[0]);
  for (size_t index = 0U; index < sizeof(row_kinds) / sizeof(row_kinds[0]); index += 1U) {
    if (strlen(row_kinds[index]) == kind_limit && memcmp(row, row_kinds[index], kind_limit) == 0) {
      found = index;
    }
  }
  size_t digit_limit = row_limit - kind_limit - 1U;
  const uint8_t *digits = space + 1U;
  if (found == sizeof(row_kinds) / sizeof(row_kinds[0]) || digit_limit == 0U ||
      digit_limit > SECONDS_DIGIT_LIMIT || (digit_limit > 1U && digits[0] == '0')) {
    return false;
  }
  int64_t parsed = 0;
  for (size_t index = 0U; index < digit_limit; index += 1U) {
    if (digits[index] < '0' || digits[index] > '9') return false;
    parsed = (parsed * 10) + (int64_t)(digits[index] - '0');
  }
  *kind_index = found;
  *seconds = parsed;
  return true;
}

bool launch_ledger_window(
    const uint8_t *source,
    size_t source_limit,
    int64_t now_seconds,
    uint32_t *launch_count) {
  if (launch_count == NULL || (source == NULL && source_limit > 0U) || source_limit > LAUNCH_LEDGER_LIMIT) {
    return false;
  }
  int64_t window_start = now_seconds - LAUNCH_LEDGER_WINDOW;
  uint32_t counted = 0U;
  size_t offset = 0U;
  while (offset < source_limit) {
    const uint8_t *end = memchr(source + offset, '\n', source_limit - offset);
    if (end == NULL) return false;
    size_t row_limit = (size_t)(end - (source + offset));
    size_t kind_index = 0U;
    int64_t seconds = 0;
    if (!read_row(source + offset, row_limit, &kind_index, &seconds)) return false;
    if (kind_index == 1U) {
      counted = 0U;
    } else if (kind_index == 0U && seconds > window_start) {
      counted += 1U;
    }
    offset += row_limit + 1U;
  }
  *launch_count = counted;
  return true;
}

static bool safe_label(const char *label) {
  if (label == NULL || label[0] == '\0' || label[0] == '-') return false;
  size_t limit = strlen(label);
  if (limit > 64U) return false;
  for (size_t index = 0U; index < limit; index += 1U) {
    char ch = label[index];
    if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-')) return false;
  }
  return true;
}

static bool join_path(char *output, const char *state_folder, const char *shelf, const char *label) {
  int limit = label == NULL
      ? snprintf(output, PATH_MAX, "%s/%s", state_folder, shelf)
      : snprintf(output, PATH_MAX, "%s/%s/%s", state_folder, shelf, label);
  return limit > 0 && (size_t)limit < PATH_MAX;
}

static bool safe_record(int fd, uid_t expect_uid, off_t *size) {
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != (nlink_t)1 ||
      (st.st_uid != expect_uid && st.st_uid != (uid_t)0U) || (st.st_mode & 0022U) != 0U) {
    return false;
  }
  *size = st.st_size;
  return true;
}

static int64_t now_seconds(void) {
#ifdef CRED_TEST_CLOCK_SECONDS
  return (int64_t)CRED_TEST_CLOCK_SECONDS;
#else
  return (int64_t)time(NULL);
#endif
}

bool refused_marker_record(
    const char *state_folder,
    const char *label,
    const char *cause,
    uid_t expect_uid) {
  char shelf[PATH_MAX];
  char path[PATH_MAX];
  if (state_folder == NULL || cause == NULL || cause[0] == '\0' || !safe_label(label) ||
      !root_chain_safe_folder(state_folder, expect_uid) ||
      !join_path(shelf, state_folder, "refused", NULL) || !join_path(path, state_folder, "refused", label)) {
    return false;
  }
  if (mkdir(shelf, 0700) != 0 && errno != EEXIST) return false;
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) return errno == EEXIST;
  bool wrote = root_chain_record_output(fd, (const uint8_t *)cause, strlen(cause)) &&
               root_chain_record_output(fd, (const uint8_t *)"\n", 1U);
  if (close(fd) != 0) wrote = false;
  if (!wrote) (void)unlink(path);
  return wrote;
}

LaunchLedgerRead launch_ledger_read(const char *state_folder, const char *label, uid_t expect_uid) {
  char path[PATH_MAX];
  struct stat st;
  if (state_folder == NULL || !safe_label(label)) return LAUNCH_LEDGER_UNSAFE;
  if (lstat(state_folder, &st) != 0) return errno == ENOENT ? LAUNCH_LEDGER_OPEN : LAUNCH_LEDGER_UNSAFE;
  if (!root_chain_safe_folder(state_folder, expect_uid) || !join_path(path, state_folder, "refused", label)) {
    return LAUNCH_LEDGER_UNSAFE;
  }
  if (lstat(path, &st) == 0) return LAUNCH_LEDGER_REFUSED;
  if (errno != ENOENT || !join_path(path, state_folder, "ledger", label)) return LAUNCH_LEDGER_UNSAFE;

  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0 && errno == ENOENT) return LAUNCH_LEDGER_OPEN;
  static uint8_t text[LAUNCH_LEDGER_LIMIT];
  off_t size = 0;
  uint32_t launch_count = 0U;
  bool counted = fd >= 0 && safe_record(fd, expect_uid, &size) && size >= 0 && (size_t)size <= sizeof(text);
  size_t used = 0U;
  while (counted && used < (size_t)size) {
    ssize_t chunk = read(fd, text + used, (size_t)size - used);
    if (chunk < 0 && errno == EINTR) continue;
    if (chunk <= 0) counted = false;
    else used += (size_t)chunk;
  }
  if (fd >= 0) (void)close(fd);
  counted = counted && launch_ledger_window(text, used, now_seconds(), &launch_count);
  if (counted && launch_count < LAUNCH_LEDGER_LAUNCH_LIMIT) return LAUNCH_LEDGER_OPEN;
  return refused_marker_record(state_folder, label, counted ? "crash-loop" : "ledger-invalid", expect_uid)
      ? LAUNCH_LEDGER_REFUSED
      : LAUNCH_LEDGER_UNSAFE;
}
