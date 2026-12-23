/**
 * dpi_bypass.h
 *
 * Native dual-stack DPI bypass implementation for kernel-level packet manipulation.
 * Supports: SPLIT, SPLIT_REVERSE, DISORDER, DISORDER_REVERSE, GECIT_FAKE (low TTL), FAKE (badseq)
 */

#ifndef DPI_BYPASS_H
#define DPI_BYPASS_H

#include <stdint.h>
#include <stdbool.h>
#include "nfqueue_handler.h"

#ifdef __cplusplus
extern "C" {
#endif

// Bypass methods
typedef enum {
    BYPASS_NONE = 0,
    BYPASS_SPLIT = 1,
    BYPASS_SPLIT_REVERSE = 2,
    BYPASS_DISORDER = 3,
    BYPASS_DISORDER_REVERSE = 4,
    BYPASS_GECIT_FAKE = 5,
    BYPASS_FAKE = 6
} BypassMethod;

// DPI bypass settings
typedef struct {
    BypassMethod method;           // Bypass method to use
    uint16_t first_packet_size;    // Fallback split position (default: 2)
    uint32_t split_delay_ms;       // Optional micro-delay (capped at 1ms on raw sockets)
    uint8_t split_count;           // Number of fragments for disorder (default: 4)
    bool desync_https;             // Apply to HTTPS (port 443)
    bool desync_http;              // Apply to HTTP (port 80)
    bool mix_host_case;            // Mix case of HTTP Host header name (Host -> hoSt)
    bool block_quic;               // Block QUIC (UDP 443)
    uint8_t fake_ttl;              // Low TTL/HopLimit for gecit-style fake ClientHello (default: 4)
} DpiBypassSettings;

// Statistics
typedef struct {
    uint64_t packets_total;
    uint64_t packets_bypassed;
    uint64_t packets_dropped;
    uint64_t bytes_total;
} DpiBypassStats;

void dpi_bypass_init(DpiBypassSettings* settings);
void dpi_bypass_update_settings(DpiBypassSettings* settings);
DpiBypassSettings* dpi_bypass_get_settings(void);

NfqueueVerdict dpi_bypass_process_packet(NfqueuePacket* packet, void* user_data);

bool dpi_is_tls_client_hello(const uint8_t* data, uint32_t len);
int dpi_extract_sni(const uint8_t* data, uint32_t len,
                    char* sni_buf, uint32_t sni_buf_len);

bool dpi_is_whitelisted(const char* hostname);
void dpi_whitelist_add(const char* hostname);
int dpi_whitelist_replace(const char* const* hostnames, int count);
void dpi_whitelist_clear(void);

DpiBypassStats dpi_bypass_get_stats(void);
void dpi_bypass_reset_stats(void);

int dpi_raw_socket_init(void);
void dpi_raw_socket_cleanup(void);

int dpi_send_raw_packet_v4(const uint8_t* packet, uint32_t len,
                           uint32_t dst_ip, uint32_t mark, uint32_t outdev);
int dpi_send_raw_packet_v6(const uint8_t* packet, uint32_t len,
                           const uint8_t dst_ip6[16], uint32_t mark, uint32_t outdev);
int dpi_send_raw_packet(const uint8_t* packet, uint32_t len, uint32_t dst_ip);

void dpi_set_packet_mark(uint32_t mark);

#ifdef NETRIX_HOST_TEST
typedef int (*dpi_test_send_fn)(uint8_t ip_version, const uint8_t* packet,
                                uint32_t len, uint32_t mark, uint32_t outdev);
void dpi_set_test_send_fn(dpi_test_send_fn fn);
#endif

#ifdef __cplusplus
}
#endif

#endif // DPI_BYPASS_H
