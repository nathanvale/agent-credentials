#include "keychain-pipe-frame.h"

#include <string.h>

#define KEYCHAIN_PIPE_SSH_LIMIT 1U

static bool is_continuation_byte(uint8_t byte) {
  return (byte & 0xC0U) == 0x80U;
}

bool keychain_pipe_safe_name(const uint8_t *source, size_t source_limit) {
  if (source == NULL || source_limit == 0U) {
    return false;
  }
  size_t index = 0U;
  while (index < source_limit) {
    uint8_t b0 = source[index];
    if (b0 == 0x00U) {
      return false;
    }
    if (b0 <= 0x7FU) {
      index += 1U;
      continue;
    }
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
      if (index + 1U >= source_limit ||
          !is_continuation_byte(source[index + 1U])) {
        return false;
      }
      index += 2U;
      continue;
    }
    if (b0 >= 0xE0U && b0 <= 0xEFU) {
      if (index + 2U >= source_limit) {
        return false;
      }
      uint8_t b1 = source[index + 1U];
      uint8_t b2 = source[index + 2U];
      if (!is_continuation_byte(b1) || !is_continuation_byte(b2)) {
        return false;
      }
      if (b0 == 0xE0U && b1 < 0xA0U) {
        return false;
      }
      if (b0 == 0xEDU && b1 >= 0xA0U) {
        return false;
      }
      index += 3U;
      continue;
    }
    if (b0 >= 0xF0U && b0 <= 0xF4U) {
      if (index + 3U >= source_limit) {
        return false;
      }
      uint8_t b1 = source[index + 1U];
      uint8_t b2 = source[index + 2U];
      uint8_t b3 = source[index + 3U];
      if (!is_continuation_byte(b1) || !is_continuation_byte(b2) ||
          !is_continuation_byte(b3)) {
        return false;
      }
      if (b0 == 0xF0U && b1 < 0x90U) {
        return false;
      }
      if (b0 == 0xF4U && b1 >= 0x90U) {
        return false;
      }
      index += 4U;
      continue;
    }
    return false;
  }
  return true;
}

bool keychain_pipe_read_reference(
    const uint8_t *source,
    size_t source_limit,
    KeychainPipeReference *output) {
  if (source == NULL || output == NULL || source_limit < 4U ||
      source_limit > KEYCHAIN_PIPE_CALLER_LIMIT) {
    return false;
  }
  size_t service_limit = ((size_t)source[0] << 8U) | (size_t)source[1];
  if (service_limit == 0U || service_limit > source_limit - 4U) {
    return false;
  }
  size_t account_offset = 2U + service_limit;
  size_t account_limit =
      ((size_t)source[account_offset] << 8U) |
      (size_t)source[account_offset + 1U];
  if (account_limit == 0U ||
      account_limit != source_limit - account_offset - 2U) {
    return false;
  }
  const uint8_t *service = source + 2U;
  const uint8_t *account = source + account_offset + 2U;
  if (!keychain_pipe_safe_name(service, service_limit) ||
      !keychain_pipe_safe_name(account, account_limit)) {
    return false;
  }
  output->service = service;
  output->service_limit = service_limit;
  output->account = account;
  output->account_limit = account_limit;
  return true;
}

static bool is_discovery_switch(const char *token) {
  return strcmp(token, "--help") == 0 || strcmp(token, "-h") == 0 ||
         strcmp(token, "--version") == 0 ||
         strcmp(token, "--discover") == 0 ||
         strcmp(token, "--discover-all") == 0 ||
         strcmp(token, "--discover-command") == 0 ||
         strncmp(token, "--discover-command=", 19U) == 0;
}

static bool is_unexpected_boolean_switch(const char *token) {
  return strncmp(token, "--json=", 7U) == 0 ||
         strncmp(token, "--help=", 7U) == 0 ||
         strncmp(token, "-h=", 3U) == 0 ||
         strncmp(token, "--version=", 10U) == 0 ||
         strncmp(token, "--discover=", 11U) == 0 ||
         strncmp(token, "--discover-all=", 15U) == 0;
}

static bool is_safe_positive_deadline(const char *value) {
  if (value == NULL || value[0] < '1' || value[0] > '9') {
    return false;
  }
  uint64_t parsed = 0U;
  for (size_t index = 0U; value[index] != '\0'; index += 1U) {
    char ch = value[index];
    if (ch < '0' || ch > '9') {
      return false;
    }
    uint64_t digit = (uint64_t)(ch - '0');
    if (parsed > (9007199254740991ULL - digit) / 10ULL) {
      return false;
    }
    parsed = parsed * 10ULL + digit;
  }
  return parsed > 0ULL;
}

static KeychainPipeLimits no_limits(void) {
  KeychainPipeLimits limits = {
    .command = KEYCHAIN_PIPE_COMMAND_NONE,
    .read_limit = 0U,
    .token_limit = 0U,
    .readiness_limit = 0U,
    .allow_launch_plan = false,
  };
  return limits;
}

static KeychainPipeLimits readiness_limits(void) {
  KeychainPipeLimits limits = {
    .command = KEYCHAIN_PIPE_COMMAND_READINESS,
    .read_limit = 0U,
    .token_limit = KEYCHAIN_PIPE_READINESS_TOKEN_LIMIT,
    .readiness_limit = KEYCHAIN_PIPE_READINESS_LIMIT,
    .allow_launch_plan = false,
  };
  return limits;
}

KeychainPipeLimits keychain_pipe_command_limits(
    int argument_count,
    const char *const *arguments) {
  if (argument_count <= 1 || arguments == NULL) {
    return no_limits();
  }
  const char *subcommand = NULL;
  const char *subcommand_action = NULL;
  bool deadline_seen = false;
  for (int index = 1; index < argument_count; index += 1) {
    const char *token = arguments[index];
    if (token == NULL) {
      return no_limits();
    }
    if (strcmp(token, "--") == 0) {
      break;
    }
    if (is_discovery_switch(token) || is_unexpected_boolean_switch(token)) {
      return no_limits();
    }
    if (strcmp(token, "--json") == 0) {
      continue;
    }
    if (strcmp(token, "--deadline-ms") == 0) {
      if (deadline_seen || index + 1 >= argument_count) {
        return no_limits();
      }
      index += 1;
      if (!is_safe_positive_deadline(arguments[index])) {
        return no_limits();
      }
      deadline_seen = true;
      continue;
    }
    if (strncmp(token, "--deadline-ms=", 14U) == 0) {
      if (deadline_seen || !is_safe_positive_deadline(token + 14U)) {
        return no_limits();
      }
      deadline_seen = true;
      continue;
    }
    if (subcommand == NULL) {
      if (token[0] == '-') {
        return no_limits();
      }
      subcommand = token;
      subcommand_action = index + 1 < argument_count ? arguments[index + 1] : NULL;
    }
  }
  if (subcommand == NULL) {
    return no_limits();
  }
  if (strcmp(subcommand, "exec") == 0) {
    KeychainPipeLimits limits = {
      .command = KEYCHAIN_PIPE_COMMAND_EXEC,
      .read_limit = KEYCHAIN_PIPE_EXEC_LIMIT,
      .token_limit = KEYCHAIN_PIPE_TOKEN_LIMIT,
      .readiness_limit = 0U,
      .allow_launch_plan = false,
    };
    return limits;
  }
  if (strcmp(subcommand, "ssh") == 0) {
    KeychainPipeLimits limits = {
      .command = KEYCHAIN_PIPE_COMMAND_SSH,
      .read_limit = KEYCHAIN_PIPE_SSH_LIMIT,
      .token_limit = 1U,
      .readiness_limit = 0U,
      .allow_launch_plan = false,
    };
    return limits;
  }
  if (strcmp(subcommand, "check") == 0) {
    return readiness_limits();
  }
  if (strcmp(subcommand, "service") == 0 && subcommand_action != NULL) {
    if (strcmp(subcommand_action, "launch") == 0) {
      KeychainPipeLimits limits = {
        .command = KEYCHAIN_PIPE_COMMAND_SERVICE_LAUNCH,
        .read_limit = KEYCHAIN_PIPE_SERVICE_LAUNCH_LIMIT,
        .token_limit = KEYCHAIN_PIPE_TOKEN_LIMIT,
        .readiness_limit = 0U,
        .allow_launch_plan = true,
      };
      return limits;
    }
    if (strcmp(subcommand_action, "plan") == 0 ||
        strcmp(subcommand_action, "status") == 0 ||
        strcmp(subcommand_action, "install") == 0) {
      return readiness_limits();
    }
  }
  return no_limits();
}

bool keychain_pipe_service_launch(
    int argument_count,
    const char *const *arguments) {
  return keychain_pipe_command_limits(argument_count, arguments).command ==
         KEYCHAIN_PIPE_COMMAND_SERVICE_LAUNCH;
}

KeychainPipeRecord keychain_pipe_record(KeychainPipeLimits limits) {
  KeychainPipeRecord record = {
    .limits = limits,
    .read_count = 0U,
    .token_count = 0U,
    .readiness_count = 0U,
  };
  return record;
}

bool keychain_pipe_record_safe(const KeychainPipeRecord *record, bool has_plan) {
  if (record == NULL || record->limits.command == KEYCHAIN_PIPE_COMMAND_NONE) {
    return false;
  }
  return record->read_count < record->limits.read_limit ||
         record->token_count < record->limits.token_limit ||
         record->readiness_count < record->limits.readiness_limit ||
         (record->limits.allow_launch_plan && has_plan);
}

bool keychain_pipe_record_read(KeychainPipeRecord *record, uint8_t operation) {
  if (record == NULL || record->limits.command == KEYCHAIN_PIPE_COMMAND_NONE) {
    return false;
  }
  if (operation == KEYCHAIN_PIPE_OP_READ) {
    if (record->read_count >= record->limits.read_limit) {
      return false;
    }
    record->read_count += 1U;
    return true;
  }
  if (operation == KEYCHAIN_PIPE_OP_TOKEN || operation == KEYCHAIN_PIPE_OP_SYSTEM_TOKEN) {
    if (record->token_count >= record->limits.token_limit) {
      return false;
    }
    record->token_count += 1U;
    return true;
  }
  if (operation == KEYCHAIN_PIPE_OP_READINESS) {
    if (record->readiness_count >= record->limits.readiness_limit) {
      return false;
    }
    record->readiness_count += 1U;
    return true;
  }
  return false;
}

uint32_t keychain_pipe_read_limit(const uint8_t source[4]) {
  return ((uint32_t)source[0] << 24U) | ((uint32_t)source[1] << 16U) |
         ((uint32_t)source[2] << 8U) | (uint32_t)source[3];
}

void keychain_pipe_record_limit(uint8_t output[4], uint32_t limit) {
  output[0] = (uint8_t)((limit >> 24U) & 0xFFU);
  output[1] = (uint8_t)((limit >> 16U) & 0xFFU);
  output[2] = (uint8_t)((limit >> 8U) & 0xFFU);
  output[3] = (uint8_t)(limit & 0xFFU);
}
