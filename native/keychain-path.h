#ifndef KEYCHAIN_PATH_INTERFACE
#define KEYCHAIN_PATH_INTERFACE

#include <limits.h>
#include <stdbool.h>

/* Interface: A --keychain value that keychain_path_read accepted. resolved is
 * absolute, with a real parent folder. system is true when the file is the
 * System keychain, whatever name reached it; resolved then holds the System
 * keychain's own path. */
typedef struct {
  bool system;
  char resolved[PATH_MAX];
} KeychainPath;

/* Interface: Resolves source and checks that it is a regular file, opened
 * without following a link. The System keychain is accepted only for a root
 * caller. On refusal it writes the cause and its Repair to standard error and
 * returns false, having read no secret and opened no keychain. */
bool keychain_path_read(const char *source, KeychainPath *output);

#endif
