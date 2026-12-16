#ifndef LAUNCH_LEDGER_INTERFACE
#define LAUNCH_LEDGER_INTERFACE

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Interface: The Crash-loop bound: LAUNCH_LEDGER_LAUNCH_LIMIT launches inside
 * a window of LAUNCH_LEDGER_WINDOW seconds. LAUNCH_LEDGER_LIMIT is the most
 * bytes a ledger file may hold. */
#define LAUNCH_LEDGER_WINDOW 900LL
#define LAUNCH_LEDGER_LAUNCH_LIMIT 5U
#define LAUNCH_LEDGER_LIMIT 4096U

typedef enum {
  LAUNCH_LEDGER_OPEN = 0,
  LAUNCH_LEDGER_REFUSED = 1,
  LAUNCH_LEDGER_UNSAFE = 2
} LaunchLedgerRead;

/* Interface: A ledger is rows of "<kind> <seconds>\n", kind one of launch,
 * restart, started, failed, refused or unavailable. It counts the launch rows
 * that follow the last restart row and are later than now minus the window. A
 * launch row dated after now still counts. It returns false for text that is
 * not a ledger, and never reads past source_limit. */
bool launch_ledger_window(
    const uint8_t *source,
    size_t source_limit,
    int64_t now_seconds,
    uint32_t *launch_count);

/* Interface: Call as root before any secret is read. OPEN means the label may
 * launch. REFUSED means a Refused marker stops it: one was already there, or
 * this call wrote one because the ledger holds the launch limit inside the
 * window (cause crash-loop) or cannot be read as a ledger (cause
 * ledger-invalid). UNSAFE means the state folder is not a private folder of
 * expect_uid under a Root chain, so nothing was read or written. A state
 * folder that does not exist yet is OPEN. */
LaunchLedgerRead launch_ledger_read(const char *state_folder, const char *label, uid_t expect_uid);

/* Interface: Writes the Refused marker for label, holding cause and a newline,
 * unless one is already there. It returns false when no marker is in place
 * afterwards. */
bool refused_marker_record(
    const char *state_folder,
    const char *label,
    const char *cause,
    uid_t expect_uid);

#endif
