#ifndef SERVICE_FRONT_INTERFACE
#define SERVICE_FRONT_INTERFACE

#include "launch-plan-frame.h"

#include <sys/types.h>

/* Interface: The one launch plan a Service front holds. The caller feeds it
 * frames with launch_plan_read and passes it on only once it is complete. */
LaunchPlan *service_front_plan(void);

/* Interface: Call only with a complete plan, as root, holding the Keychain
 * pipe and the release build's process id. It opens the log, writes the pid
 * file, switches to the Service user, answers the plan ready or failed, waits
 * for the release build to exit 0 and then becomes the plan's program. It
 * returns, with a non-zero exit code, only when it did not become the program;
 * the plan is wiped and the pid file emptied by then. */
int service_front_launch(int pipe_fd, pid_t release_pid);

#endif
