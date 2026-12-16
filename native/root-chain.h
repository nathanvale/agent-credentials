#ifndef ROOT_CHAIN_INTERFACE
#define ROOT_CHAIN_INTERFACE

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

bool root_chain_record_output(int fd, const uint8_t *buffer, size_t length);

void root_chain_record_cause(const char *message);

bool root_chain_safe_launch(void);

void root_chain_launch_safe_env(char **safe_argv, const char *prefix);

bool root_chain_safe_path(const char *target_path, uid_t expect_uid);

/* Interface: True when every ancestor of folder_path is a real folder owned
 * by root or expect_uid that group and world cannot write, and folder_path
 * itself is such a folder that group and world cannot read, write or enter. */
bool root_chain_safe_folder(const char *folder_path, uid_t expect_uid);

/* Interface: Starts target_path with an empty environment, stdio inherited,
 * child_pipe_fd on descriptor 3, every higher descriptor closed, and default
 * signal dispositions. */
bool root_chain_launch_child(
    const char *target_path,
    char **safe_argv,
    int child_pipe_fd,
    pid_t *child_pid_out);

#endif
