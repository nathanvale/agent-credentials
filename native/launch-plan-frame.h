#ifndef LAUNCH_PLAN_INTERFACE
#define LAUNCH_PLAN_INTERFACE

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define LAUNCH_PLAN_LIMIT 73728U

/* Interface: Start from zeroed storage and never copy a LaunchPlan: its text
 * pointers point into its own text. Lists (arguments, deliveries, environment)
 * are consecutive NUL-terminated entries. A plan is usable only once complete.
 * A refused plan is permanent when only a changed policy, secret or file can
 * clear it, and not permanent when a later start may simply succeed. */
typedef struct {
  uint8_t stage;
  bool refused;
  bool permanent;
  bool complete;
  uint32_t frame_count;
  uint32_t argument_count;
  uint32_t delivery_count;
  uint32_t secret_count;
  size_t argument_used;
  size_t secret_used;
  size_t text_used;
  const char *cause;
  const char *service_user;
  const char *log_path;
  const char *pid_path;
  const char *working_folder;
  const char *executable;
  const char *arguments;
  const char *deliveries;
  const char *environment;
  char text[LAUNCH_PLAN_LIMIT];
} LaunchPlan;

bool launch_plan_read(
    LaunchPlan *plan,
    const uint8_t *source,
    size_t source_limit);

#endif
