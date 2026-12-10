#include "keychain-pipe-frame.h"

#include <string.h>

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

uint32_t keychain_pipe_command_limit(
    int argument_count,
    const char *const *arguments) {
  if (argument_count <= 1 || arguments == NULL) {
    return 0U;
  }
  const char *subcommand = NULL;
  for (int index = 1; index < argument_count; index += 1) {
    const char *token = arguments[index];
    if (token == NULL) {
      return 0U;
    }
    if (strcmp(token, "--") == 0) {
      break;
    }
    if (is_discovery_switch(token)) {
      return 0U;
    }
    if (subcommand == NULL && token[0] != '-') {
      subcommand = token;
    }
  }
  if (subcommand == NULL) {
    return 0U;
  }
  if (strcmp(subcommand, "exec") == 0 || strcmp(subcommand, "ssh") == 0) {
    return KEYCHAIN_PIPE_EXEC_LIMIT;
  }
  if (strcmp(subcommand, "check") == 0) {
    return KEYCHAIN_PIPE_READINESS_LIMIT;
  }
  return 0U;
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
