#ifndef HARBORWING_CORE_H
#define HARBORWING_CORE_H
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif

/* One owner per packet tunnel. Config is UTF-8 core JSON, copied during start.
 * No native adapter, OS route or local listener is opened. Null means failure.
 * Calls may overlap, except stop (once, after all calls) and concurrent reads.
 * Buffers are borrowed for the duration of each call. */
typedef struct HWCore HWCore;
HWCore *hw_start(const uint8_t *json, size_t len);
void hw_stop(HWCore *core);
void hw_network_changed(const HWCore *core);
/* Raw IPv4/IPv6 datagram. 1 accepted, 0 congested, -1 invalid/closed. */
int32_t hw_send(const HWCore *core, const uint8_t *data, size_t len);
/* Dedicated reader only. Positive length, 0 timeout, -1 invalid/closed.
 * Supply a 65575-byte output buffer to hold any non-jumbo IP packet. */
int32_t hw_receive(const HWCore *core, uint8_t *out, size_t capacity, uint32_t wait_ms);
/* Aggregate metrics JSON, no trailing zero. Returns -1 if the buffer is too small. */
int32_t hw_metrics(const HWCore *core, uint8_t *out, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
