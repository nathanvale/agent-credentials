export const serverProbeSource = `#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

extern char **environ;

static volatile sig_atomic_t stop_requested = 0;

static void on_terminate(int sig) {
  (void)sig;
  stop_requested = 1;
}

static void print_text(FILE *out, const char *text) {
  fputc('"', out);
  for (const unsigned char *at = (const unsigned char *)text; *at != 0; at += 1) {
    if (*at == '"' || *at == '\\\\' || *at < 0x20) {
      fprintf(out, "\\\\u%04x", *at);
    } else {
      fputc(*at, out);
    }
  }
  fputc('"', out);
}

static void print_signals(FILE *out, const char *name, int ignored) {
  sigset_t blocked;
  sigemptyset(&blocked);
  sigprocmask(SIG_BLOCK, NULL, &blocked);
  fprintf(out, "  \\"%s\\": [", name);
  int first = 1;
  for (int sig = 1; sig < 32; sig += 1) {
    int hit = 0;
    if (ignored) {
      struct sigaction current;
      hit = sigaction(sig, NULL, &current) == 0 && current.sa_handler == SIG_IGN;
    } else {
      hit = sigismember(&blocked, sig) == 1;
    }
    if (hit) {
      fprintf(out, "%s%d", first ? "" : ", ", sig);
      first = 0;
    }
  }
  fprintf(out, "],\\n");
}

int main(int argc, char **argv) {
  if (argc < 3) return 64;
  const char *report_path = argv[1];
  const char *secret_name = argv[2];
  char pending_path[4096];
  snprintf(pending_path, sizeof(pending_path), "%s.pending", report_path);
  FILE *out = fopen(pending_path, "w");
  if (out == NULL) return 65;
  int report_fd = fileno(out);

  fprintf(out, "{\\n  \\"pid\\": %d,\\n  \\"uid\\": %u,\\n  \\"euid\\": %u,\\n  \\"gid\\": %u,\\n  \\"egid\\": %u,\\n",
          (int)getpid(), (unsigned)getuid(), (unsigned)geteuid(), (unsigned)getgid(), (unsigned)getegid());

  gid_t groups[64];
  int group_count = getgroups(64, groups);
  fprintf(out, "  \\"groups\\": [");
  for (int index = 0; index < group_count; index += 1) {
    fprintf(out, "%s%u", index == 0 ? "" : ", ", (unsigned)groups[index]);
  }
  fprintf(out, "],\\n");

  char folder[4096];
  fprintf(out, "  \\"workingFolder\\": ");
  print_text(out, getcwd(folder, sizeof(folder)) != NULL ? folder : "");
  fprintf(out, ",\\n  \\"argv\\": [");
  for (int index = 0; index < argc; index += 1) {
    if (index > 0) fprintf(out, ", ");
    print_text(out, argv[index]);
  }
  fprintf(out, "],\\n  \\"environmentNames\\": [");
  for (char **entry = environ; entry != NULL && *entry != NULL; entry += 1) {
    char name[256];
    const char *equals = strchr(*entry, '=');
    size_t length = equals == NULL ? strlen(*entry) : (size_t)(equals - *entry);
    if (length >= sizeof(name)) length = sizeof(name) - 1;
    memcpy(name, *entry, length);
    name[length] = 0;
    if (entry != environ) fprintf(out, ", ");
    print_text(out, name);
  }
  fprintf(out, "],\\n  \\"path\\": ");
  const char *path = getenv("PATH");
  print_text(out, path != NULL ? path : "");

  const char *secret = getenv(secret_name);
  uint64_t hash = 14695981039346656037ULL;
  size_t secret_length = 0;
  if (secret != NULL) {
    for (const unsigned char *at = (const unsigned char *)secret; *at != 0; at += 1) {
      hash = (hash ^ *at) * 1099511628211ULL;
      secret_length += 1;
    }
  }
  fprintf(out, ",\\n  \\"secretPresent\\": %s,\\n  \\"secretLength\\": %zu,\\n  \\"secretHash\\": \\"%016llx\\",\\n",
          secret != NULL ? "true" : "false", secret_length, (unsigned long long)hash);

  fprintf(out, "  \\"openDescriptors\\": [");
  int first = 1;
  for (int fd = 0; fd < 256; fd += 1) {
    if (fd == report_fd) continue;
    if (fcntl(fd, F_GETFD) != -1 || errno != EBADF) {
      fprintf(out, "%s%d", first ? "" : ", ", fd);
      first = 0;
    }
    errno = 0;
  }
  fprintf(out, "],\\n  \\"standardOutputAppends\\": %s,\\n",
          (fcntl(STDOUT_FILENO, F_GETFL) & O_APPEND) != 0 ? "true" : "false");
  print_signals(out, "blockedSignals", 0);
  print_signals(out, "ignoredSignals", 1);
  struct rlimit core_limit;
  unsigned long long core_hard =
      getrlimit(RLIMIT_CORE, &core_limit) == 0 ? (unsigned long long)core_limit.rlim_max : 999999ULL;
  fprintf(out, "  \\"coreLimitHard\\": %llu,\\n", core_hard);
  fprintf(out, "  \\"parentPid\\": %d\\n}\\n", (int)getppid());
  if (fclose(out) != 0) return 66;

  printf("SERVER_STANDARD_OUTPUT_LINE\\n");
  fflush(stdout);
  fprintf(stderr, "SERVER_STANDARD_ERROR_LINE\\n");
  signal(SIGTERM, on_terminate);
  if (rename(pending_path, report_path) != 0) return 67;
  while (!stop_requested) pause();
  return 0;
}
`;
