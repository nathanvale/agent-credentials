#ifndef SERVICE_FRONT_INTERFACE
#define SERVICE_FRONT_INTERFACE

#include "launch-plan-frame.h"

#include <sys/types.h>

/* Interface: The one launch plan a Service front holds. The caller feeds it
 * frames with launch_plan_read and passes it on only once it is complete. */
LaunchPlan *service_front_plan(void);

/* Interface: Call as root once the release build has stopped sending frames,
 * holding the Keychain pipe and the release build's process id. With a
 * complete plan it opens the log, writes the pid file, switches to the Service
 * user, answers the plan ready or failed, waits for the release build to exit
 * 0 and then becomes the plan's program. It returns only when it did not
 * become the program: the plan is wiped and the pid file emptied by then.
 * With no complete plan it wipes what it holds and returns the release
 * build's own exit code. */
int service_front_launch(int pipe_fd, pid_t release_pid);

#endif
