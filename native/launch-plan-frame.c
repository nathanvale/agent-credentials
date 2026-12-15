#include "launch-plan-frame.h"

#include <string.h>

#define FIELD_OUTCOME 0x01U
#define FIELD_SERVICE_USER 0x02U
#define FIELD_LOG 0x03U
#define FIELD_PID 0x04U
#define FIELD_WORKING_FOLDER 0x05U
#define FIELD_EXECUTABLE 0x06U
#define FIELD_ARGUMENT 0x07U
#define FIELD_DELIVERY 0x08U
#define FIELD_SECRET 0x09U
#define FIELD_END 0x0AU

#define OUTCOME_START 0x00U
#define OUTCOME_REFUSED 0x01U
#define OUTCOME_UNAVAILABLE 0x02U

#define STAGE_OPEN 0x00U
#define STAGE_REFUSE 0xFFU

#define CAUSE_LIMIT 64U
#define SERVICE_USER_LIMIT 32U
#define PATH_LIMIT 1023U
#define ARGUMENT_LIMIT 4096U
#define ARGUMENT_COUNT_LIMIT 64U
#define ARGUMENT_TEXT_LIMIT 16384U
#define DELIVERY_LIMIT 64U
#define SECRET_COUNT_LIMIT 8U
#define SECRET_LIMIT 49152U

_Static_assert(
    LAUNCH_PLAN_LIMIT >=
        (CAUSE_LIMIT + 1U) + (SERVICE_USER_LIMIT + 1U) + (4U * (PATH_LIMIT + 1U)) +
            ARGUMENT_TEXT_LIMIT + (2U * SECRET_COUNT_LIMIT * (DELIVERY_LIMIT + 1U)) +
            SECRET_LIMIT + SECRET_COUNT_LIMIT,
    "a plan at every field limit fits its text");

static const char service_user_prefix[] = "_ac-";

static bool is_lower_or_digit(uint8_t byte) {
  return (byte >= 'a' && byte <= 'z') || (byte >= '0' && byte <= '9');
}

static bool is_upper_or_digit(uint8_t byte) {
  return (byte >= 'A' && byte <= 'Z') || (byte >= '0' && byte <= '9');
}

static const char *keep_text(
    LaunchPlan *plan,
    const uint8_t *body,
    size_t body_limit,
    size_t field_limit) {
  if (body_limit > field_limit ||
      body_limit + 1U > LAUNCH_PLAN_LIMIT - plan->text_used ||
      (body_limit > 0U && memchr(body, 0, body_limit) != NULL)) {
    return NULL;
  }
  char *output = plan->text + plan->text_used;
  if (body_limit > 0U) {
    memcpy(output, body, body_limit);
  }
  output[body_limit] = '\0';
  plan->text_used += body_limit + 1U;
  return output;
}

static const char *entry_at(const char *entries, uint32_t index) {
  const char *entry = entries;
  for (uint32_t skipped = 0U; skipped < index; skipped += 1U) {
    entry += strlen(entry) + 1U;
  }
  return entry;
}

static bool read_outcome(LaunchPlan *plan, const uint8_t *body, size_t body_limit) {
  if (body_limit == 1U && body[0] == OUTCOME_START) {
    return true;
  }
  if (body_limit < 2U || (body[0] != OUTCOME_REFUSED && body[0] != OUTCOME_UNAVAILABLE)) {
    return false;
  }
  for (size_t index = 1U; index < body_limit; index += 1U) {
    if (!is_lower_or_digit(body[index]) && body[index] != '-') {
      return false;
    }
  }
  plan->cause = keep_text(plan, body + 1U, body_limit - 1U, CAUSE_LIMIT);
  plan->refused = plan->cause != NULL;
  plan->permanent = plan->refused && body[0] == OUTCOME_REFUSED;
  return plan->refused;
}

static bool read_service_user(LaunchPlan *plan, const uint8_t *body, size_t body_limit) {
  size_t prefix_limit = sizeof(service_user_prefix) - 1U;
  if (body_limit <= prefix_limit ||
      memcmp(body, service_user_prefix, prefix_limit) != 0 ||
      !is_lower_or_digit(body[prefix_limit])) {
    return false;
  }
  for (size_t index = prefix_limit; index < body_limit; index += 1U) {
    if (!is_lower_or_digit(body[index]) && body[index] != '-') {
      return false;
    }
  }
  plan->service_user = keep_text(plan, body, body_limit, SERVICE_USER_LIMIT);
  return plan->service_user != NULL;
}

static const char *read_path(LaunchPlan *plan, const uint8_t *body, size_t body_limit) {
  if (body_limit < 2U || body[0] != '/') {
    return NULL;
  }
  return keep_text(plan, body, body_limit, PATH_LIMIT);
}

static bool read_argument(LaunchPlan *plan, const uint8_t *body, size_t body_limit) {
  if (plan->argument_count >= ARGUMENT_COUNT_LIMIT ||
      body_limit + 1U > ARGUMENT_TEXT_LIMIT - plan->argument_used) {
    return false;
  }
  const char *argument = keep_text(plan, body, body_limit, ARGUMENT_LIMIT);
  if (argument == NULL) {
    return false;
  }
  if (plan->argument_count == 0U) {
    plan->arguments = argument;
  }
  plan->argument_used += body_limit + 1U;
  plan->argument_count += 1U;
  return true;
}

static bool read_delivery(LaunchPlan *plan, const uint8_t *body, size_t body_limit) {
  if (plan->delivery_count >= SECRET_COUNT_LIMIT || body_limit == 0U ||
      body[0] < 'A' || body[0] > 'Z' ||
      (body_limit == 4U && memcmp(body, "PATH", 4U) == 0)) {
    return false;
  }
  for (size_t index = 1U; index < body_limit; index += 1U) {
    if (!is_upper_or_digit(body[index]) && body[index] != '_') {
      return false;
    }
  }
  for (uint32_t index = 0U; index < plan->delivery_count; index += 1U) {
    const char *earlier = entry_at(plan->deliveries, index);
    if (strlen(earlier) == body_limit && memcmp(earlier, body, body_limit) == 0) {
      return false;
    }
  }
  const char *delivery = keep_text(plan, body, body_limit, DELIVERY_LIMIT);
  if (delivery == NULL) {
    return false;
  }
  if (plan->delivery_count == 0U) {
    plan->deliveries = delivery;
  }
  plan->delivery_count += 1U;
  return true;
}

static bool read_secret(LaunchPlan *plan, const uint8_t *body, size_t body_limit) {
  if (body_limit == 0U || body_limit > SECRET_LIMIT - plan->secret_used ||
      memchr(body, 0, body_limit) != NULL) {
    return false;
  }
  const char *name = entry_at(plan->deliveries, plan->secret_count);
  size_t name_limit = strlen(name);
  size_t entry_limit = name_limit + 1U + body_limit + 1U;
  if (entry_limit > LAUNCH_PLAN_LIMIT - plan->text_used) {
    return false;
  }
  char *entry = plan->text + plan->text_used;
  memcpy(entry, name, name_limit);
  entry[name_limit] = '=';
  memcpy(entry + name_limit + 1U, body, body_limit);
  entry[name_limit + 1U + body_limit] = '\0';
  if (plan->secret_count == 0U) {
    plan->environment = entry;
  }
  plan->text_used += entry_limit;
  plan->secret_used += body_limit;
  plan->secret_count += 1U;
  return true;
}

static bool read_end(LaunchPlan *plan, const uint8_t *body, size_t body_limit) {
  if (body_limit != 4U) {
    return false;
  }
  uint32_t frame_count = ((uint32_t)body[0] << 24U) | ((uint32_t)body[1] << 16U) |
                         ((uint32_t)body[2] << 8U) | (uint32_t)body[3];
  if (frame_count != plan->frame_count) {
    return false;
  }
  plan->complete = true;
  return true;
}

static bool is_next_field(const LaunchPlan *plan, uint8_t field) {
  switch (plan->stage) {
    case STAGE_OPEN:
      return field == FIELD_OUTCOME;
    case FIELD_OUTCOME:
      return field == (plan->refused ? FIELD_END : FIELD_SERVICE_USER);
    case FIELD_SERVICE_USER:
    case FIELD_LOG:
    case FIELD_PID:
    case FIELD_WORKING_FOLDER:
      return field == plan->stage + 1U;
    case FIELD_EXECUTABLE:
    case FIELD_ARGUMENT:
      return field == FIELD_ARGUMENT || field == FIELD_DELIVERY;
    case FIELD_DELIVERY:
      return field == FIELD_DELIVERY || field == FIELD_SECRET;
    case FIELD_SECRET:
      return plan->secret_count < plan->delivery_count
          ? field == FIELD_SECRET
          : field == FIELD_END;
    default:
      return false;
  }
}

static bool read_field(
    LaunchPlan *plan,
    uint8_t field,
    const uint8_t *body,
    size_t body_limit) {
  switch (field) {
    case FIELD_OUTCOME:
      return read_outcome(plan, body, body_limit);
    case FIELD_SERVICE_USER:
      return read_service_user(plan, body, body_limit);
    case FIELD_LOG:
      plan->log_path = read_path(plan, body, body_limit);
      return plan->log_path != NULL;
    case FIELD_PID:
      plan->pid_path = read_path(plan, body, body_limit);
      return plan->pid_path != NULL;
    case FIELD_WORKING_FOLDER:
      plan->working_folder = read_path(plan, body, body_limit);
      return plan->working_folder != NULL;
    case FIELD_EXECUTABLE:
      plan->executable = read_path(plan, body, body_limit);
      return plan->executable != NULL;
    case FIELD_ARGUMENT:
      return read_argument(plan, body, body_limit);
    case FIELD_DELIVERY:
      return read_delivery(plan, body, body_limit);
    case FIELD_SECRET:
      return read_secret(plan, body, body_limit);
    case FIELD_END:
      return read_end(plan, body, body_limit);
    default:
      return false;
  }
}

bool launch_plan_read(
    LaunchPlan *plan,
    const uint8_t *source,
    size_t source_limit) {
  if (plan == NULL) {
    return false;
  }
  if (source == NULL || source_limit == 0U || plan->complete ||
      !is_next_field(plan, source[0]) ||
      !read_field(plan, source[0], source + 1U, source_limit - 1U)) {
    plan->stage = STAGE_REFUSE;
    plan->complete = false;
    return false;
  }
  plan->stage = source[0];
  if (source[0] != FIELD_END) {
    plan->frame_count += 1U;
  }
  return true;
}
