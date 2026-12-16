#ifndef KEYCHAIN_PIPE_INTERFACE
#define KEYCHAIN_PIPE_INTERFACE

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KEYCHAIN_PIPE_CONTRACT "ACLP0001"
#define KEYCHAIN_PIPE_CONTRACT_LIMIT 8U
#define KEYCHAIN_PIPE_CALLER_LIMIT 1024U
#define KEYCHAIN_PIPE_OUTPUT_LIMIT 65536U
#define KEYCHAIN_PIPE_EXEC_LIMIT 8U
#define KEYCHAIN_PIPE_TOKEN_LIMIT 8U
#define KEYCHAIN_PIPE_READINESS_TOKEN_LIMIT 64U
#define KEYCHAIN_PIPE_READINESS_LIMIT 64U
#define KEYCHAIN_PIPE_SERVICE_LAUNCH_LIMIT 8U

#define KEYCHAIN_PIPE_OP_READ 0x01U
#define KEYCHAIN_PIPE_OP_READINESS 0x02U
#define KEYCHAIN_PIPE_OP_LAUNCH_PLAN 0x03U
#define KEYCHAIN_PIPE_OP_TOKEN 0x04U
#define KEYCHAIN_PIPE_OP_SYSTEM_TOKEN 0x05U

#define KEYCHAIN_PIPE_OUTPUT_READ 0x00U
#define KEYCHAIN_PIPE_OUTPUT_REFERENCE 0x01U
#define KEYCHAIN_PIPE_OUTPUT_ADAPTER 0x02U

typedef enum {
  KEYCHAIN_PIPE_COMMAND_NONE = 0,
  KEYCHAIN_PIPE_COMMAND_EXEC = 1,
  KEYCHAIN_PIPE_COMMAND_SSH = 2,
  KEYCHAIN_PIPE_COMMAND_READINESS = 3,
  KEYCHAIN_PIPE_COMMAND_SERVICE_LAUNCH = 4
} KeychainPipeCommand;

typedef struct {
  KeychainPipeCommand command;
  uint32_t read_limit;
  uint32_t token_limit;
  uint32_t readiness_limit;
  bool allow_launch_plan;
} KeychainPipeLimits;

typedef struct {
  KeychainPipeLimits limits;
  uint32_t read_count;
  uint32_t token_count;
  uint32_t readiness_count;
} KeychainPipeRecord;

typedef struct {
  const uint8_t *service;
  size_t service_limit;
  const uint8_t *account;
  size_t account_limit;
} KeychainPipeReference;

KeychainPipeRecord keychain_pipe_record(KeychainPipeLimits limits);

bool keychain_pipe_record_safe(const KeychainPipeRecord *record, bool has_plan);

bool keychain_pipe_record_read(KeychainPipeRecord *record, uint8_t operation);

bool keychain_pipe_safe_name(const uint8_t *source, size_t source_limit);

bool keychain_pipe_read_reference(
    const uint8_t *source,
    size_t source_limit,
    KeychainPipeReference *output);

KeychainPipeLimits keychain_pipe_command_limits(
    int argument_count,
    const char *const *arguments);

bool keychain_pipe_service_launch(
    int argument_count,
    const char *const *arguments);

uint32_t keychain_pipe_read_limit(const uint8_t source[4]);

void keychain_pipe_record_limit(uint8_t output[4], uint32_t limit);

#endif
