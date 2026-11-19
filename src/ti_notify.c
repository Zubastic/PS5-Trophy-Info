/*
 * Trophy Info - PS5 system notifications.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define SCE_NOTIFICATION_LOCAL_USER_ID_SYSTEM 0xFE

#include "ti_json_escape.h"
#include "ti_notify.h"

#define TI_NOTIFY_APP_TITLE "Trophy Info"

typedef struct notify_request {
  char reserved[45];
  char message[3075];
} notify_request_t;

int sceNotificationSend(int user_id, bool is_logged, const char *payload);
int sceKernelSendNotificationRequest(int, notify_request_t *, size_t,
                                     int) __attribute__((weak));

static size_t
utf8_len(unsigned char c) {
  if(c < 0x80) return 1;
  if((c & 0xe0) == 0xc0) return 2;
  if((c & 0xf0) == 0xe0) return 3;
  if((c & 0xf8) == 0xf0) return 4;
  return 1;
}

static void
compact_text(char *out, size_t out_size, const char *in, size_t max_chars) {
  const unsigned char *p = (const unsigned char *)(in ? in : "");
  size_t pos = 0;
  size_t chars = 0;
  int pending_space = 0;
  int truncated = 0;

  if(out_size == 0) return;
  out[0] = 0;

  while(*p) {
    if(*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
      if(pos > 0) pending_space = 1;
      p++;
      continue;
    }
    if(*p < 0x20) {
      p++;
      continue;
    }

    if(chars >= max_chars) {
      truncated = 1;
      break;
    }
    if(pending_space) {
      if(pos + 1 >= out_size) {
        truncated = 1;
        break;
      }
      out[pos++] = ' ';
      chars++;
      pending_space = 0;
      if(chars >= max_chars) {
        truncated = 1;
        break;
      }
    }

    size_t len = utf8_len(*p);
    for(size_t i = 1; i < len; i++) {
      if(!p[i] || (p[i] & 0xc0) != 0x80) {
        len = 1;
        break;
      }
    }
    if(pos + len >= out_size) {
      truncated = 1;
      break;
    }
    memcpy(out + pos, p, len);
    pos += len;
    chars++;
    p += len;
  }

  while(pos > 0 && out[pos - 1] == ' ') pos--;
  if(truncated && out_size >= 4) {
    while(pos > 0 && pos + 4 > out_size) pos--;
    if(pos > 0 && pos + 4 <= out_size) {
      memcpy(out + pos, "...", 4);
      return;
    }
  }
  out[pos] = 0;
}

static int
ti_notify_debug(const char *message, const char *submessage) {
  notify_request_t req;

  if(!sceKernelSendNotificationRequest) return -1;
  memset(&req, 0, sizeof(req));
  if(submessage && submessage[0]) {
    snprintf(req.message, sizeof(req.message), "%s\n%s",
             message ? message : TI_NOTIFY_APP_TITLE, submessage);
  } else {
    snprintf(req.message, sizeof(req.message), "%s",
             message ? message : TI_NOTIFY_APP_TITLE);
  }
  if(req.message[0]) {
    return sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
  }
  return 0;
}

static int
ti_notify_toast(const char *message, const char *submessage) {
  char payload[4096];
  char escaped_message[1024];
  char escaped_submessage[1024];
  int n;

  ti_json_escape_small(escaped_message, sizeof(escaped_message),
                       message ? message : TI_NOTIFY_APP_TITLE);
  ti_json_escape_small(escaped_submessage, sizeof(escaped_submessage),
                       submessage ? submessage : "");
  n = snprintf(payload, sizeof(payload),
               "{"
               "\"rawData\":{"
               "\"viewTemplateType\":\"InteractiveToastTemplateB\","
               "\"channelType\":\"Downloads\","
               "\"useCaseId\":\"IDC\","
               "\"toastOverwriteType\":\"No\","
               "\"isImmediate\":true,"
               "\"priority\":100,"
               "\"viewData\":{"
               "\"icon\":{\"type\":\"Predefined\",\"parameters\":{\"icon\":\"download\"}},"
               "\"message\":{\"body\":\"%s\"},"
               "\"subMessage\":{\"body\":\"%s\"}"
               "},"
               "\"platformViews\":{"
               "\"previewDisabled\":{"
               "\"viewData\":{"
               "\"icon\":{\"type\":\"Predefined\",\"parameters\":{\"icon\":\"download\"}},"
               "\"message\":{\"body\":\"%s\"}"
               "}"
               "}"
               "}"
               "},"
               "\"localNotificationId\":\"5911\""
               "}",
               escaped_message, escaped_submessage, escaped_message);
  if(n < 0 || (size_t)n >= sizeof(payload)) return -1;
  return sceNotificationSend(SCE_NOTIFICATION_LOCAL_USER_ID_SYSTEM, true,
                             payload);
}

static int
message_is_failure(const char *message) {
  if(!message || !message[0]) return 0;
  return strcasestr(message, "failed") || strcasestr(message, "error");
}

void
ti_notify_message(const char *title, const char *detail) {
  const char *label = (title && title[0]) ? title : "Notice";
  char message[128];
  char submessage[1024];

  snprintf(message, sizeof(message), "%s%s", TI_NOTIFY_APP_TITLE,
           message_is_failure(label) || message_is_failure(detail)
               ? " - Failed" : "");
  if(detail && detail[0]) {
    snprintf(submessage, sizeof(submessage), "%s: %s", label, detail);
  } else {
    snprintf(submessage, sizeof(submessage), "%s", label);
  }

  char compact_message[96];
  char compact_submessage[192];
  compact_text(compact_message, sizeof(compact_message), message, 36);
  compact_text(compact_submessage, sizeof(compact_submessage), submessage, 72);
  if(ti_notify_toast(compact_message, compact_submessage) == 0) return;
  (void)ti_notify_debug(compact_message, compact_submessage);
}
