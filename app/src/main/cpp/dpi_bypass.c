/**
 * dpi_bypass.c
 *
 * Native dual-stack (IPv4/IPv6) DPI bypass implementation.
 * Preserves Android netd fwmark and outgoing interface index on raw injection,
 * splits strictly inside SNI/Host, pairs fake ClientHello packets (BadSeq or
 * low TTL/HopLimit) with SNI splitting, and avoids blocking sleeps on NFQUEUE.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "dpi_bypass.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <net/if.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <sys/socket.h>

#ifdef __ANDROID__
#include <android/log.h>
#define LOG_TAG "DpiBypass"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#else
#define LOGI(...) ((void)0)
#define LOGD(...) ((void)0)
#define LOGE(...) ((void)0)
#endif

#define MAX_WHITELIST_ENTRIES 4096
#define MAX_HOSTNAME_LEN 256
#define MAX_DESYNC_FLOWS 512
#define DESYNC_FLOW_TTL_SEC 120
#define MAX_RAW_MICRO_DELAY_US 1000
#define BADSEQ_DELTA 65536U

#define GECIT_FAKE_SNI "www.google.com"

typedef struct {
    uint8_t ip_version;
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t first_seq;
    time_t last_seen;
    bool used;
} DesyncFlowEntry;

static struct {
    DpiBypassSettings settings;
    DpiBypassStats stats;
    pthread_mutex_t lock;
    pthread_mutex_t raw_sock_lock;
    char** whitelist;
    int whitelist_count;
    int whitelist_cap;
    int raw_socket;
    int raw_socket6;
    uint32_t packet_mark;
    bool raw_socket_initialized;
    DesyncFlowEntry desync_flows[MAX_DESYNC_FLOWS];
    uint32_t desync_flow_cursor;
#ifdef NETRIX_HOST_TEST
    dpi_test_send_fn test_send_fn;
#endif
} g_bypass = {
    .settings = {
        .method = BYPASS_SPLIT,
        .first_packet_size = 2,
        .split_delay_ms = 0,
        .split_count = 4,
        .desync_https = true,
        .desync_http = true,
        .mix_host_case = true,
        .block_quic = true,
        .fake_ttl = 4
    },
    .stats = {0},
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .raw_sock_lock = PTHREAD_MUTEX_INITIALIZER,
    .whitelist = NULL,
    .whitelist_count = 0,
    .whitelist_cap = 0,
    .raw_socket = -1,
    .raw_socket6 = -1,
    .packet_mark = 0,
    .raw_socket_initialized = false,
    .desync_flows = {{0}},
    .desync_flow_cursor = 0
#ifdef NETRIX_HOST_TEST
    , .test_send_fn = NULL
#endif
};

static uint64_t g_pkt_id = 0;

static const uint8_t GECIT_FAKE_CLIENT_HELLO[] = {
    0x16, 0x03, 0x01, 0x00, 0x46, 0x01, 0x00, 0x00, 0x42, 0x03, 0x03,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00, 0x13, 0x00, 0x11,
    0x00, 0x00, 0x0E, 0x77, 0x77, 0x77, 0x2E, 0x67, 0x6F, 0x6F, 0x67, 0x6C, 0x65, 0x2E, 0x63, 0x6F, 0x6D
};

// Forward declarations
static bool populate_packet_meta(const NfqueuePacket* in, NfqueuePacket* out);
static bool is_http_request(const uint8_t* data, uint32_t len);
static bool find_http_host(const uint8_t* data, uint32_t len,
                           uint32_t* val_start, uint32_t* val_len,
                           char* host_buf, uint32_t host_buf_len);
static void mix_http_host_header(uint8_t* data, uint32_t len);
static bool compute_desync_region(const uint8_t* tcp_data, uint32_t tcp_data_len,
                                  bool is_tls, uint32_t* region_start, uint32_t* region_len);
static bool should_bypass(const NfqueuePacket* pkt, bool* out_is_tls,
                          char* hostname, uint32_t hostname_len);
static uint8_t* create_tcp_fragment(const NfqueuePacket* orig_pkt,
                                    const uint8_t* tcp_data, uint32_t tcp_data_len,
                                    uint32_t seq_offset, uint16_t frag_index,
                                    bool is_last_frag, uint32_t* out_len);
static int send_packet_for_meta(const NfqueuePacket* pkt, const uint8_t* raw, uint32_t raw_len);
static int apply_split_with_injection(const NfqueuePacket* pkt, bool is_tls,
                                      const DpiBypassSettings* cfg, bool reverse);
static int apply_disorder_with_injection(const NfqueuePacket* pkt, bool is_tls,
                                         const DpiBypassSettings* cfg, bool reverse);
static int apply_fake_client_hello_and_split(const NfqueuePacket* pkt, bool is_tls,
                                             const DpiBypassSettings* cfg, bool use_bad_seq,
                                             uint64_t pkt_id);
static void micro_delay_for_raw(uint32_t configured_ms);
static uint16_t calculate_ip_checksum(const struct iphdr* ip);
static uint16_t calculate_tcp_checksum_v4(const struct iphdr* ip, const struct tcphdr* tcp,
                                          const uint8_t* payload, uint32_t payload_len);
static uint16_t calculate_tcp_checksum_v6(const uint8_t src_ip6[16], const uint8_t dst_ip6[16],
                                          const struct tcphdr* tcp,
                                          const uint8_t* payload, uint32_t payload_len);

#ifdef NETRIX_HOST_TEST
void dpi_set_test_send_fn(dpi_test_send_fn fn) {
    pthread_mutex_lock(&g_bypass.lock);
    g_bypass.test_send_fn = fn;
    pthread_mutex_unlock(&g_bypass.lock);
}
#endif

void dpi_bypass_init(DpiBypassSettings* settings) {
    pthread_mutex_lock(&g_bypass.lock);
    if (settings != NULL) {
        memcpy(&g_bypass.settings, settings, sizeof(DpiBypassSettings));
    }
    memset(&g_bypass.stats, 0, sizeof(DpiBypassStats));
    memset(g_bypass.desync_flows, 0, sizeof(g_bypass.desync_flows));
    g_bypass.desync_flow_cursor = 0;
    LOGI("DPI bypass initialized: method=%d, split_size=%u, delay=%u, fake_ttl=%u",
         g_bypass.settings.method,
         g_bypass.settings.first_packet_size,
         g_bypass.settings.split_delay_ms,
         g_bypass.settings.fake_ttl);
    pthread_mutex_unlock(&g_bypass.lock);
}

void dpi_bypass_update_settings(DpiBypassSettings* settings) {
    if (settings == NULL) return;
    pthread_mutex_lock(&g_bypass.lock);
    memcpy(&g_bypass.settings, settings, sizeof(DpiBypassSettings));
    pthread_mutex_unlock(&g_bypass.lock);
    LOGI("DPI bypass settings updated: method=%d", settings->method);
}

DpiBypassSettings* dpi_bypass_get_settings(void) {
    return &g_bypass.settings;
}

static bool populate_packet_meta(const NfqueuePacket* in, NfqueuePacket* out) {
    if (in == NULL || in->payload == NULL || in->payload_len < 20) return false;
    *out = *in;

    uint8_t ver = (in->payload[0] >> 4) & 0x0F;
    if (ver == 4) {
        uint32_t ihl = (uint32_t)(in->payload[0] & 0x0F) * 4;
        if (ihl < 20 || ihl > in->payload_len) return false;
        out->ip_version = 4;
        out->l4_offset = ihl;
        out->protocol = in->payload[9];
        memcpy(&out->src_ip, in->payload + 12, 4);
        memcpy(&out->dst_ip, in->payload + 16, 4);
    } else if (ver == 6 && in->payload_len >= 40) {
        out->ip_version = 6;
        memcpy(out->src_ip6, in->payload + 8, 16);
        memcpy(out->dst_ip6, in->payload + 24, 16);

        if (out->l4_offset < 40 || out->l4_offset > in->payload_len) {
            uint8_t next_hdr = in->payload[6];
            uint32_t offset = 40;
            for (int ext = 0; ext < 8; ext++) {
                if (next_hdr == 0 || next_hdr == 43 || next_hdr == 60) {
                    if (offset + 2 > in->payload_len) return false;
                    uint32_t hdr_len = (uint32_t)(in->payload[offset + 1] + 1) * 8;
                    if (offset + hdr_len > in->payload_len) return false;
                    next_hdr = in->payload[offset];
                    offset += hdr_len;
                } else if (next_hdr == 44) {
                    if (offset + 8 > in->payload_len) return false;
                    uint16_t frag_off = ((uint16_t)in->payload[offset + 2] << 8) | in->payload[offset + 3];
                    if ((frag_off & 0xFFF8) != 0) return false;
                    next_hdr = in->payload[offset];
                    offset += 8;
                } else {
                    break;
                }
            }
            out->protocol = next_hdr;
            out->l4_offset = offset;
        }
    } else {
        return false;
    }

    if ((out->protocol == IPPROTO_TCP || out->protocol == IPPROTO_UDP) &&
        out->l4_offset + 4 <= out->payload_len) {
        out->src_port = ((uint16_t)out->payload[out->l4_offset] << 8) | out->payload[out->l4_offset + 1];
        out->dst_port = ((uint16_t)out->payload[out->l4_offset + 2] << 8) | out->payload[out->l4_offset + 3];
    }
    return true;
}

static void fill_flow_addrs(const NfqueuePacket* pkt, uint8_t src[16], uint8_t dst[16]) {
    memset(src, 0, 16);
    memset(dst, 0, 16);
    if (pkt->ip_version == 4) {
        memcpy(src, &pkt->src_ip, 4);
        memcpy(dst, &pkt->dst_ip, 4);
    } else if (pkt->ip_version == 6) {
        memcpy(src, pkt->src_ip6, 16);
        memcpy(dst, pkt->dst_ip6, 16);
    }
}

static bool desync_same_flow(const DesyncFlowEntry* entry, const NfqueuePacket* pkt,
                             const uint8_t src[16], const uint8_t dst[16]) {
    return entry->used &&
           entry->ip_version == pkt->ip_version &&
           entry->src_port == pkt->src_port &&
           entry->dst_port == pkt->dst_port &&
           memcmp(entry->src_ip, src, 16) == 0 &&
           memcmp(entry->dst_ip, dst, 16) == 0;
}

static bool desync_flow_should_inject(const NfqueuePacket* pkt, const struct tcphdr* tcp, uint64_t pkt_id) {
    (void)pkt_id;
    uint8_t src[16], dst[16];
    fill_flow_addrs(pkt, src, dst);
    time_t now = time(NULL);
    uint32_t seq = ntohl(tcp->seq);
    int free_slot = -1;
    int oldest_slot = 0;
    time_t oldest_seen = now;

    pthread_mutex_lock(&g_bypass.lock);

    for (int i = 0; i < MAX_DESYNC_FLOWS; i++) {
        DesyncFlowEntry* entry = &g_bypass.desync_flows[i];
        if (!entry->used) {
            if (free_slot < 0) free_slot = i;
            continue;
        }
        if ((now - entry->last_seen) > DESYNC_FLOW_TTL_SEC) {
            entry->used = false;
            if (free_slot < 0) free_slot = i;
            continue;
        }
        if (entry->last_seen < oldest_seen) {
            oldest_seen = entry->last_seen;
            oldest_slot = i;
        }
        if (desync_same_flow(entry, pkt, src, dst)) {
            entry->last_seen = now;
            LOGD("[PKT#%llu] DESYNC-GUARD: already injected flow (v%u %u->%u, seq=%u); accepting",
                 (unsigned long long)pkt_id, pkt->ip_version, pkt->src_port, pkt->dst_port, seq);
            pthread_mutex_unlock(&g_bypass.lock);
            return false;
        }
    }

    int slot = free_slot >= 0 ? free_slot : (int)(g_bypass.desync_flow_cursor++ % MAX_DESYNC_FLOWS);
    if (free_slot < 0 && g_bypass.desync_flows[slot].used && g_bypass.desync_flows[slot].last_seen > oldest_seen) {
        slot = oldest_slot;
    }

    DesyncFlowEntry* entry = &g_bypass.desync_flows[slot];
    entry->ip_version = pkt->ip_version;
    memcpy(entry->src_ip, src, 16);
    memcpy(entry->dst_ip, dst, 16);
    entry->src_port = pkt->src_port;
    entry->dst_port = pkt->dst_port;
    entry->first_seq = seq;
    entry->last_seen = now;
    entry->used = true;

    pthread_mutex_unlock(&g_bypass.lock);
    return true;
}

static void desync_flow_forget(const NfqueuePacket* pkt) {
    uint8_t src[16], dst[16];
    fill_flow_addrs(pkt, src, dst);
    pthread_mutex_lock(&g_bypass.lock);
    for (int i = 0; i < MAX_DESYNC_FLOWS; i++) {
        DesyncFlowEntry* entry = &g_bypass.desync_flows[i];
        if (desync_same_flow(entry, pkt, src, dst)) {
            entry->used = false;
            break;
        }
    }
    pthread_mutex_unlock(&g_bypass.lock);
}

static bool has_raw_sender(void) {
#ifdef NETRIX_HOST_TEST
    if (g_bypass.test_send_fn != NULL) return true;
#endif
    return g_bypass.raw_socket_initialized;
}

NfqueueVerdict dpi_bypass_process_packet(NfqueuePacket* packet, void* user_data) {
    (void)user_data;
    uint64_t pkt_id = __sync_add_and_fetch(&g_pkt_id, 1);

    NfqueuePacket meta;
    if (!populate_packet_meta(packet, &meta)) {
        return NFQUEUE_ACCEPT;
    }

    DpiBypassSettings cfg;
    pthread_mutex_lock(&g_bypass.lock);
    g_bypass.stats.packets_total++;
    g_bypass.stats.bytes_total += meta.payload_len;
    cfg = g_bypass.settings;
    pthread_mutex_unlock(&g_bypass.lock);

    // Block QUIC if enabled (fallback in case UDP/443 lands in NFQUEUE)
    if (cfg.block_quic && meta.protocol == IPPROTO_UDP && meta.dst_port == 443) {
        pthread_mutex_lock(&g_bypass.lock);
        g_bypass.stats.packets_dropped++;
        pthread_mutex_unlock(&g_bypass.lock);
        return NFQUEUE_DROP;
    }

    if (meta.protocol != IPPROTO_TCP) {
        return NFQUEUE_ACCEPT;
    }

    if (meta.l4_offset + sizeof(struct tcphdr) > meta.payload_len) {
        return NFQUEUE_ACCEPT;
    }

    const struct tcphdr* tcp = (const struct tcphdr*)(meta.payload + meta.l4_offset);
    uint32_t tcp_hdr_len = (uint32_t)tcp->doff * 4;
    if (tcp_hdr_len < 20 || meta.l4_offset + tcp_hdr_len > meta.payload_len) {
        return NFQUEUE_ACCEPT;
    }

    // Clear stale flow guard entry on SYN (port reuse), FIN, or RST.
    if (tcp->syn || tcp->fin || tcp->rst) {
        desync_flow_forget(&meta);
    }

    uint32_t tcp_data_len = meta.payload_len - meta.l4_offset - tcp_hdr_len;
    if (tcp_data_len == 0) {
        return NFQUEUE_ACCEPT;
    }

    bool is_tls = false;
    char hostname[MAX_HOSTNAME_LEN] = {0};
    if (!should_bypass(&meta, &is_tls, hostname, sizeof(hostname))) {
        return NFQUEUE_ACCEPT;
    }

    if (!desync_flow_should_inject(&meta, tcp, pkt_id)) {
        return NFQUEUE_ACCEPT;
    }

    if (!has_raw_sender()) {
        if (dpi_raw_socket_init() < 0) {
            LOGE("Failed to initialize raw socket, falling back to ACCEPT");
            desync_flow_forget(&meta);
            return NFQUEUE_ACCEPT;
        }
    }

    LOGI("[PKT#%llu] BYPASS v%u %s:%u -> port %u (method=%d, data=%u, mark=0x%x, outdev=%u)",
         (unsigned long long)pkt_id,
         meta.ip_version,
         hostname[0] ? hostname : "unknown",
         meta.src_port,
         meta.dst_port,
         cfg.method,
         tcp_data_len,
         meta.mark,
         meta.outdev);

    int result = -1;
    switch (cfg.method) {
        case BYPASS_GECIT_FAKE:
            result = apply_fake_client_hello_and_split(&meta, is_tls, &cfg, false, pkt_id);
            break;

        case BYPASS_FAKE:
            result = apply_fake_client_hello_and_split(&meta, is_tls, &cfg, true, pkt_id);
            break;

        case BYPASS_SPLIT:
            result = apply_split_with_injection(&meta, is_tls, &cfg, false);
            break;

        case BYPASS_SPLIT_REVERSE:
            result = apply_split_with_injection(&meta, is_tls, &cfg, true);
            break;

        case BYPASS_DISORDER:
            result = apply_disorder_with_injection(&meta, is_tls, &cfg, false);
            break;

        case BYPASS_DISORDER_REVERSE:
            result = apply_disorder_with_injection(&meta, is_tls, &cfg, true);
            break;

        default:
            desync_flow_forget(&meta);
            return NFQUEUE_ACCEPT;
    }

    if (result == 0) {
        pthread_mutex_lock(&g_bypass.lock);
        g_bypass.stats.packets_bypassed++;
        pthread_mutex_unlock(&g_bypass.lock);
        return NFQUEUE_DROP;
    }

    desync_flow_forget(&meta);
    return NFQUEUE_ACCEPT;
}

static bool is_http_request(const uint8_t* data, uint32_t len) {
    if (data == NULL || len < 4) return false;
    static const char* const methods[] = {
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "CONNECT ", "PATCH "
    };
    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        size_t mlen = strlen(methods[i]);
        if (len >= mlen && memcmp(data, methods[i], mlen) == 0) {
            return true;
        }
    }
    return false;
}

static uint32_t find_http_header_end(const uint8_t* data, uint32_t len) {
    for (uint32_t i = 0; i + 3 < len; i++) {
        if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') {
            return i + 2;
        }
    }
    return len;
}

static bool find_http_host(const uint8_t* data, uint32_t len,
                           uint32_t* val_start, uint32_t* val_len,
                           char* host_buf, uint32_t host_buf_len) {
    if (data == NULL || len < 6) return false;
    uint32_t header_end = find_http_header_end(data, len);
    uint32_t line_start = 0;

    while (line_start < header_end) {
        const uint8_t* nl = (const uint8_t*)memchr(data + line_start, '\n', header_end - line_start);
        uint32_t line_end = (nl != NULL) ? (uint32_t)(nl - data) : header_end;
        uint32_t eff_end = line_end;
        if (eff_end > line_start && data[eff_end - 1] == '\r') {
            eff_end--;
        }

        if (eff_end - line_start >= 5 && strncasecmp((const char*)(data + line_start), "Host:", 5) == 0) {
            uint32_t vs = line_start + 5;
            while (vs < eff_end && (data[vs] == ' ' || data[vs] == '\t')) vs++;
            uint32_t ve = eff_end;
            while (ve > vs && (data[ve - 1] == ' ' || data[ve - 1] == '\t')) ve--;

            if (ve > vs) {
                if (val_start != NULL) *val_start = vs;
                if (val_len != NULL) *val_len = ve - vs;

                if (host_buf != NULL && host_buf_len > 0) {
                    uint32_t copy_len = ve - vs;
                    const uint8_t* val = data + vs;
                    if (val[0] == '[') {
                        const uint8_t* close_b = (const uint8_t*)memchr(val, ']', copy_len);
                        if (close_b != NULL && close_b > val + 1) {
                            val++;
                            copy_len = (uint32_t)(close_b - val);
                        }
                    } else {
                        const uint8_t* colon = (const uint8_t*)memchr(val, ':', copy_len);
                        if (colon != NULL) {
                            copy_len = (uint32_t)(colon - val);
                        }
                    }
                    if (copy_len >= host_buf_len) copy_len = host_buf_len - 1;
                    memcpy(host_buf, val, copy_len);
                    host_buf[copy_len] = '\0';
                }
                return true;
            }
        }

        if (nl == NULL) break;
        line_start = line_end + 1;
    }

    return false;
}

static void mix_http_host_header(uint8_t* data, uint32_t len) {
    if (data == NULL || len < 6) return;
    uint32_t header_end = find_http_header_end(data, len);
    uint32_t line_start = 0;

    while (line_start < header_end) {
        const uint8_t* nl = (const uint8_t*)memchr(data + line_start, '\n', header_end - line_start);
        uint32_t line_end = (nl != NULL) ? (uint32_t)(nl - data) : header_end;
        if (line_end - line_start >= 5 && strncasecmp((const char*)(data + line_start), "Host:", 5) == 0) {
            memcpy(data + line_start, "hoSt:", 5);
            return;
        }
        if (nl == NULL) break;
        line_start = line_end + 1;
    }
}

static bool compute_desync_region(const uint8_t* tcp_data, uint32_t tcp_data_len,
                                  bool is_tls, uint32_t* region_start, uint32_t* region_len) {
    *region_start = 0;
    *region_len = 0;

    if (is_tls) {
        char sni[MAX_HOSTNAME_LEN] = {0};
        int sni_len = dpi_extract_sni(tcp_data, tcp_data_len, sni, sizeof(sni));
        if (sni_len > 1) {
            const uint8_t* pos = (const uint8_t*)memmem(tcp_data, tcp_data_len, sni, (size_t)sni_len);
            if (pos != NULL) {
                *region_start = (uint32_t)(pos - tcp_data);
                *region_len = (uint32_t)sni_len;
                return true;
            }
        }
        return false;
    }

    uint32_t val_start = 0, val_len = 0;
    if (find_http_host(tcp_data, tcp_data_len, &val_start, &val_len, NULL, 0) && val_len > 1) {
        *region_start = val_start;
        *region_len = val_len;
        return true;
    }
    return false;
}

static bool should_bypass(const NfqueuePacket* pkt, bool* out_is_tls,
                          char* hostname, uint32_t hostname_len) {
    const struct tcphdr* tcp = (const struct tcphdr*)(pkt->payload + pkt->l4_offset);
    uint32_t tcp_hdr_len = (uint32_t)tcp->doff * 4;
    const uint8_t* tcp_data = pkt->payload + pkt->l4_offset + tcp_hdr_len;
    uint32_t tcp_data_len = pkt->payload_len - pkt->l4_offset - tcp_hdr_len;

    bool is_tls = dpi_is_tls_client_hello(tcp_data, tcp_data_len);
    bool is_http = !is_tls && is_http_request(tcp_data, tcp_data_len);
    *out_is_tls = is_tls;

    DpiBypassSettings cfg;
    pthread_mutex_lock(&g_bypass.lock);
    cfg = g_bypass.settings;
    pthread_mutex_unlock(&g_bypass.lock);

    if (is_tls) {
        if (!cfg.desync_https) return false;
        (void)dpi_extract_sni(tcp_data, tcp_data_len, hostname, hostname_len);
    } else if (is_http) {
        if (!cfg.desync_http) return false;
        (void)find_http_host(tcp_data, tcp_data_len, NULL, NULL, hostname, hostname_len);
    } else {
        return false;
    }

    if (hostname[0] != '\0' && dpi_is_whitelisted(hostname)) {
        LOGI("SKIP: whitelisted host '%s'", hostname);
        return false;
    }

    return true;
}

static void micro_delay_for_raw(uint32_t configured_ms) {
    if (configured_ms == 0) return;
    // Raw injected fragments are independent IP datagrams (no Nagle coalescing).
    // Never stall the single-threaded NFQUEUE loop for tens of milliseconds.
    usleep(MAX_RAW_MICRO_DELAY_US);
}

static uint8_t* create_tcp_fragment(const NfqueuePacket* orig_pkt,
                                    const uint8_t* tcp_data, uint32_t tcp_data_len,
                                    uint32_t seq_offset, uint16_t frag_index,
                                    bool is_last_frag, uint32_t* out_len) {
    if (orig_pkt == NULL || orig_pkt->payload == NULL) return NULL;
    if (orig_pkt->ip_version != 4 && orig_pkt->ip_version != 6) return NULL;

    uint32_t l4_offset = orig_pkt->l4_offset;
    if (l4_offset + sizeof(struct tcphdr) > orig_pkt->payload_len) return NULL;

    const struct tcphdr* orig_tcp = (const struct tcphdr*)(orig_pkt->payload + l4_offset);
    uint32_t tcp_hdr_len = (uint32_t)orig_tcp->doff * 4;
    if (tcp_hdr_len < 20 || l4_offset + tcp_hdr_len > orig_pkt->payload_len) return NULL;

    uint32_t orig_seq = ntohl(orig_tcp->seq);
    uint32_t new_len = l4_offset + tcp_hdr_len + tcp_data_len;
    if (new_len > 65535) return NULL;

    uint8_t* new_packet = (uint8_t*)malloc(new_len);
    if (new_packet == NULL) return NULL;

    memcpy(new_packet, orig_pkt->payload, l4_offset + tcp_hdr_len);
    if (tcp_data_len > 0 && tcp_data != NULL) {
        memcpy(new_packet + l4_offset + tcp_hdr_len, tcp_data, tcp_data_len);
    }

    struct tcphdr* new_tcp = (struct tcphdr*)(new_packet + l4_offset);
    new_tcp->seq = htonl(orig_seq + seq_offset);
    if (!is_last_frag) {
        new_tcp->fin = 0;
    }
    new_tcp->check = 0;

    if (orig_pkt->ip_version == 4) {
        struct iphdr* new_ip = (struct iphdr*)new_packet;
        new_ip->tot_len = htons((uint16_t)new_len);
        new_ip->id = htons((uint16_t)(ntohs(new_ip->id) + frag_index));
        new_ip->check = 0;
        new_ip->check = calculate_ip_checksum(new_ip);
        new_tcp->check = calculate_tcp_checksum_v4(
            new_ip, new_tcp, new_packet + l4_offset + tcp_hdr_len, tcp_data_len
        );
    } else {
        uint16_t ip6_payload_len = (uint16_t)((l4_offset - 40) + tcp_hdr_len + tcp_data_len);
        uint16_t pl_be = htons(ip6_payload_len);
        memcpy(new_packet + 4, &pl_be, 2);
        new_tcp->check = calculate_tcp_checksum_v6(
            orig_pkt->src_ip6, orig_pkt->dst_ip6,
            new_tcp, new_packet + l4_offset + tcp_hdr_len, tcp_data_len
        );
    }

    *out_len = new_len;
    return new_packet;
}

static int send_packet_for_meta(const NfqueuePacket* pkt, const uint8_t* raw, uint32_t raw_len) {
    if (pkt->ip_version == 4) {
        return dpi_send_raw_packet_v4(raw, raw_len, pkt->dst_ip, pkt->mark, pkt->outdev);
    }
    if (pkt->ip_version == 6) {
        return dpi_send_raw_packet_v6(raw, raw_len, pkt->dst_ip6, pkt->mark, pkt->outdev);
    }
    return -1;
}

static int apply_split_with_injection(const NfqueuePacket* pkt, bool is_tls,
                                      const DpiBypassSettings* cfg, bool reverse) {
    const struct tcphdr* tcp = (const struct tcphdr*)(pkt->payload + pkt->l4_offset);
    uint32_t tcp_hdr_len = (uint32_t)tcp->doff * 4;
    const uint8_t* orig_data = pkt->payload + pkt->l4_offset + tcp_hdr_len;
    uint32_t tcp_data_len = pkt->payload_len - pkt->l4_offset - tcp_hdr_len;
    if (tcp_data_len < 2) return -1;

    uint8_t* working_data = (uint8_t*)malloc(tcp_data_len);
    if (working_data == NULL) return -1;
    memcpy(working_data, orig_data, tcp_data_len);

    if (!is_tls && cfg->mix_host_case) {
        mix_http_host_header(working_data, tcp_data_len);
    }

    uint32_t region_start = 0, region_len = 0;
    uint32_t split_pos = cfg->first_packet_size;
    if (compute_desync_region(working_data, tcp_data_len, is_tls, &region_start, &region_len)) {
        split_pos = region_start + (region_len / 2);
    }
    if (split_pos >= tcp_data_len) split_pos = tcp_data_len / 2;
    if (split_pos < 1) split_pos = 1;

    uint32_t frag1_len = 0, frag2_len = 0;
    uint8_t* frag1 = create_tcp_fragment(pkt, working_data, split_pos, 0, 0, false, &frag1_len);
    uint8_t* frag2 = create_tcp_fragment(pkt, working_data + split_pos, tcp_data_len - split_pos,
                                         split_pos, 1, true, &frag2_len);
    free(working_data);

    if (frag1 == NULL || frag2 == NULL) {
        free(frag1);
        free(frag2);
        return -1;
    }

    int result = 0;
    if (reverse) {
        if (send_packet_for_meta(pkt, frag2, frag2_len) < 0) {
            result = -1;
        } else {
            micro_delay_for_raw(cfg->split_delay_ms);
            if (send_packet_for_meta(pkt, frag1, frag1_len) < 0) {
                result = -1;
            }
        }
    } else {
        if (send_packet_for_meta(pkt, frag1, frag1_len) < 0) {
            result = -1;
        } else {
            micro_delay_for_raw(cfg->split_delay_ms);
            if (send_packet_for_meta(pkt, frag2, frag2_len) < 0) {
                result = -1;
            }
        }
    }

    free(frag1);
    free(frag2);
    return result;
}

static int apply_disorder_with_injection(const NfqueuePacket* pkt, bool is_tls,
                                         const DpiBypassSettings* cfg, bool reverse) {
    const struct tcphdr* tcp = (const struct tcphdr*)(pkt->payload + pkt->l4_offset);
    uint32_t tcp_hdr_len = (uint32_t)tcp->doff * 4;
    const uint8_t* orig_data = pkt->payload + pkt->l4_offset + tcp_hdr_len;
    uint32_t tcp_data_len = pkt->payload_len - pkt->l4_offset - tcp_hdr_len;
    if (tcp_data_len < 2) return -1;

    uint8_t* working_data = (uint8_t*)malloc(tcp_data_len);
    if (working_data == NULL) return -1;
    memcpy(working_data, orig_data, tcp_data_len);

    if (!is_tls && cfg->mix_host_case) {
        mix_http_host_header(working_data, tcp_data_len);
    }

    uint32_t count = cfg->split_count;
    if (count < 2) count = 2;
    if (count > 10) count = 10;

    uint32_t bounds[12];
    int bound_count = 0;
    bounds[bound_count++] = 0;

    uint32_t region_start = 0, region_len = 0;
    if (compute_desync_region(working_data, tcp_data_len, is_tls, &region_start, &region_len) && region_len >= 2) {
        uint32_t pieces = count < region_len ? count : region_len;
        for (uint32_t i = 1; i < pieces; i++) {
            uint32_t cut = region_start + ((region_len * i) / pieces);
            if (cut > bounds[bound_count - 1] && cut < tcp_data_len) {
                bounds[bound_count++] = cut;
            }
        }
    } else {
        uint32_t pieces = count < tcp_data_len ? count : tcp_data_len;
        for (uint32_t i = 1; i < pieces; i++) {
            uint32_t cut = (tcp_data_len * i) / pieces;
            if (cut > bounds[bound_count - 1] && cut < tcp_data_len) {
                bounds[bound_count++] = cut;
            }
        }
    }
    bounds[bound_count++] = tcp_data_len;

    int actual_count = bound_count - 1;
    uint8_t* fragments[10] = {0};
    uint32_t frag_lens[10] = {0};

    for (int i = 0; i < actual_count; i++) {
        uint32_t start = bounds[i];
        uint32_t end = bounds[i + 1];
        fragments[i] = create_tcp_fragment(
            pkt,
            working_data + start,
            end - start,
            start,
            (uint16_t)i,
            i == actual_count - 1,
            &frag_lens[i]
        );
        if (fragments[i] == NULL) {
            for (int j = 0; j < i; j++) free(fragments[j]);
            free(working_data);
            return -1;
        }
    }
    free(working_data);

    int result = 0;
    if (reverse) {
        for (int i = actual_count - 1; i >= 0 && result == 0; i--) {
            if (send_packet_for_meta(pkt, fragments[i], frag_lens[i]) < 0) {
                result = -1;
            } else if (i > 0) {
                micro_delay_for_raw(cfg->split_delay_ms);
            }
        }
    } else {
        for (int i = 0; i < actual_count && result == 0; i++) {
            if (send_packet_for_meta(pkt, fragments[i], frag_lens[i]) < 0) {
                result = -1;
            } else if (i < actual_count - 1) {
                micro_delay_for_raw(cfg->split_delay_ms);
            }
        }
    }

    for (int i = 0; i < actual_count; i++) {
        free(fragments[i]);
    }
    return result;
}

static void fill_fake_random(uint8_t out[32], uint32_t seed) {
    uint32_t state = seed ? seed : 0x9E3779B9U;
    for (int i = 0; i < 32; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out[i] = (uint8_t)(state & 0xFF);
    }
}

/**
 * Injects a fake TLS ClientHello (either BADSEQ out-of-window or low TTL/HopLimit)
 * with randomized TLS Random, then immediately splits the real ClientHello inside SNI.
 */
static int apply_fake_client_hello_and_split(const NfqueuePacket* pkt, bool is_tls,
                                             const DpiBypassSettings* cfg, bool use_bad_seq,
                                             uint64_t pkt_id) {
    if (!is_tls) {
        return apply_split_with_injection(pkt, false, cfg, false);
    }

    const struct tcphdr* orig_tcp = (const struct tcphdr*)(pkt->payload + pkt->l4_offset);
    uint32_t orig_seq = ntohl(orig_tcp->seq);

    uint8_t fake_hello[sizeof(GECIT_FAKE_CLIENT_HELLO)];
    memcpy(fake_hello, GECIT_FAKE_CLIENT_HELLO, sizeof(fake_hello));
    uint32_t seed = orig_seq ^ ((uint32_t)pkt->src_port << 16) ^ (uint32_t)pkt->dst_port ^
                    (uint32_t)time(NULL) ^ (uint32_t)pkt_id;
    fill_fake_random(fake_hello + 11, seed);

    uint32_t seq_offset = use_bad_seq ? (uint32_t)(0U - BADSEQ_DELTA) : 0U;
    uint32_t fake_len = 0;
    uint8_t* fake_pkt = create_tcp_fragment(
        pkt, fake_hello, sizeof(fake_hello), seq_offset, 0, true, &fake_len
    );
    if (fake_pkt == NULL) {
        return -1;
    }

    struct tcphdr* fake_tcp = (struct tcphdr*)(fake_pkt + pkt->l4_offset);
    uint32_t fake_tcp_hdr_len = (uint32_t)fake_tcp->doff * 4;
    fake_tcp->syn = 0;
    fake_tcp->fin = 0;
    fake_tcp->rst = 0;
    fake_tcp->psh = 1;

    uint8_t ttl = cfg->fake_ttl;
    if (ttl < 1 || ttl > 32) ttl = 4;

    if (pkt->ip_version == 4) {
        struct iphdr* fake_ip = (struct iphdr*)fake_pkt;
        if (!use_bad_seq) {
            fake_ip->ttl = ttl;
        }
        fake_ip->check = 0;
        fake_ip->check = calculate_ip_checksum(fake_ip);
        fake_tcp->check = 0;
        fake_tcp->check = calculate_tcp_checksum_v4(
            fake_ip, fake_tcp, fake_pkt + pkt->l4_offset + fake_tcp_hdr_len, sizeof(fake_hello)
        );
    } else {
        if (!use_bad_seq) {
            fake_pkt[7] = ttl; // IPv6 Hop Limit
        }
        fake_tcp->check = 0;
        fake_tcp->check = calculate_tcp_checksum_v6(
            pkt->src_ip6, pkt->dst_ip6, fake_tcp,
            fake_pkt + pkt->l4_offset + fake_tcp_hdr_len, sizeof(fake_hello)
        );
    }

    LOGI("[%s] Sending fake ClientHello v%u: sni=%s ttl=%u seq=%u len=%u",
         use_bad_seq ? "FAKE-BADSEQ" : "GECIT-FAKE",
         pkt->ip_version, GECIT_FAKE_SNI, use_bad_seq ? 64 : ttl,
         ntohl(fake_tcp->seq), fake_len);

    int fake_res = send_packet_for_meta(pkt, fake_pkt, fake_len);
    free(fake_pkt);
    if (fake_res < 0) {
        LOGE("Fake ClientHello send failed; aborting fake+split");
        return -1;
    }

    return apply_split_with_injection(pkt, true, cfg, false);
}

bool dpi_is_tls_client_hello(const uint8_t* data, uint32_t len) {
    if (data == NULL || len < 6) return false;
    return data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01;
}

int dpi_extract_sni(const uint8_t* data, uint32_t len, char* sni_buf, uint32_t sni_buf_len) {
    if (data == NULL || len < 44 || sni_buf == NULL || sni_buf_len == 0) return 0;
    if (!dpi_is_tls_client_hello(data, len)) return 0;

    uint32_t offset = 43;

    // Session ID
    if (offset >= len) return 0;
    uint8_t session_id_len = data[offset];
    if (1U + session_id_len > len - offset) return 0;
    offset += 1U + session_id_len;

    // Cipher suites
    if (len - offset < 2) return 0;
    uint16_t cipher_len = (uint16_t)((data[offset] << 8) | data[offset + 1]);
    if (2U + cipher_len > len - offset) return 0;
    offset += 2U + cipher_len;

    // Compression methods
    if (offset >= len) return 0;
    uint8_t comp_len = data[offset];
    if (1U + comp_len > len - offset) return 0;
    offset += 1U + comp_len;

    // Extensions length
    if (len - offset < 2) return 0;
    uint16_t ext_len = (uint16_t)((data[offset] << 8) | data[offset + 1]);
    offset += 2;
    uint32_t limit = (ext_len <= len - offset) ? (offset + ext_len) : len;

    while (offset + 4 <= limit) {
        uint16_t ext_type = (uint16_t)((data[offset] << 8) | data[offset + 1]);
        uint16_t ext_data_len = (uint16_t)((data[offset + 2] << 8) | data[offset + 3]);
        uint32_t ext_data_start = offset + 4;
        if (ext_data_len > limit - ext_data_start) break;

        if (ext_type == 0x0000 && ext_data_len >= 5) {
            uint16_t list_len = (uint16_t)((data[ext_data_start] << 8) | data[ext_data_start + 1]);
            uint32_t entry_pos = ext_data_start + 2;
            uint32_t ext_end = ext_data_start + ext_data_len;
            uint32_t list_end = (list_len <= ext_end - entry_pos) ? (entry_pos + list_len) : ext_end;

            while (entry_pos + 3 <= list_end) {
                uint8_t name_type = data[entry_pos];
                uint16_t name_len = (uint16_t)((data[entry_pos + 1] << 8) | data[entry_pos + 2]);
                uint32_t host_start = entry_pos + 3;
                if (name_len > list_end - host_start) break;

                if (name_type == 0 && name_len > 0) {
                    if (host_start + name_len <= len && name_len < sni_buf_len) {
                        memcpy(sni_buf, data + host_start, name_len);
                        sni_buf[name_len] = '\0';
                        return (int)name_len;
                    }
                    return 0;
                }
                entry_pos = host_start + name_len;
            }
        }

        offset = ext_data_start + ext_data_len;
    }

    return 0;
}

static size_t normalize_domain_bounds(const char* input, const char** out_start) {
    while (*input && isspace((unsigned char)*input)) input++;
    size_t len = strlen(input);
    while (len > 0 && (isspace((unsigned char)input[len - 1]) || input[len - 1] == '.')) {
        len--;
    }
    *out_start = input;
    return len;
}

bool dpi_is_whitelisted(const char* hostname) {
    if (hostname == NULL || hostname[0] == '\0') return false;

    const char* norm_host = NULL;
    size_t host_len = normalize_domain_bounds(hostname, &norm_host);
    if (host_len == 0) return false;

    pthread_mutex_lock(&g_bypass.lock);
    for (int i = 0; i < g_bypass.whitelist_count; i++) {
        const char* norm_dom = NULL;
        size_t dom_len = normalize_domain_bounds(g_bypass.whitelist[i], &norm_dom);
        if (dom_len == 0 || host_len < dom_len) continue;

        if (host_len == dom_len && strncasecmp(norm_host, norm_dom, dom_len) == 0) {
            pthread_mutex_unlock(&g_bypass.lock);
            return true;
        }
        if (host_len > dom_len &&
            norm_host[host_len - dom_len - 1] == '.' &&
            strncasecmp(norm_host + host_len - dom_len, norm_dom, dom_len) == 0) {
            pthread_mutex_unlock(&g_bypass.lock);
            return true;
        }
    }
    pthread_mutex_unlock(&g_bypass.lock);
    return false;
}

static void free_whitelist_array(char** list, int count) {
    if (list == NULL) return;
    for (int i = 0; i < count; i++) {
        free(list[i]);
    }
    free(list);
}

void dpi_whitelist_add(const char* hostname) {
    if (hostname == NULL || hostname[0] == '\0') return;
    const char* norm = NULL;
    size_t len = normalize_domain_bounds(hostname, &norm);
    if (len == 0 || len >= MAX_HOSTNAME_LEN) return;

    char* copy = (char*)malloc(len + 1);
    if (copy == NULL) return;
    memcpy(copy, norm, len);
    copy[len] = '\0';

    pthread_mutex_lock(&g_bypass.lock);
    if (g_bypass.whitelist_count >= MAX_WHITELIST_ENTRIES) {
        pthread_mutex_unlock(&g_bypass.lock);
        free(copy);
        return;
    }
    if (g_bypass.whitelist_count == g_bypass.whitelist_cap) {
        int new_cap = g_bypass.whitelist_cap > 0 ? g_bypass.whitelist_cap * 2 : 64;
        if (new_cap > MAX_WHITELIST_ENTRIES) new_cap = MAX_WHITELIST_ENTRIES;
        char** resized = (char**)realloc(g_bypass.whitelist, (size_t)new_cap * sizeof(char*));
        if (resized == NULL) {
            pthread_mutex_unlock(&g_bypass.lock);
            free(copy);
            return;
        }
        g_bypass.whitelist = resized;
        g_bypass.whitelist_cap = new_cap;
    }
    g_bypass.whitelist[g_bypass.whitelist_count++] = copy;
    pthread_mutex_unlock(&g_bypass.lock);
}

int dpi_whitelist_replace(const char* const* hostnames, int count) {
    if (count < 0 || count > MAX_WHITELIST_ENTRIES) {
        return -1;
    }
    if (count > 0 && hostnames == NULL) {
        return -1;
    }

    char** new_list = NULL;
    int new_count = 0;

    if (count > 0) {
        new_list = (char**)calloc((size_t)count, sizeof(char*));
        if (new_list == NULL) {
            return -1;
        }
        for (int i = 0; i < count; i++) {
            if (hostnames[i] == NULL) {
                free_whitelist_array(new_list, new_count);
                return -1;
            }
            const char* norm = NULL;
            size_t len = normalize_domain_bounds(hostnames[i], &norm);
            if (len == 0) continue;
            if (len >= MAX_HOSTNAME_LEN) {
                free_whitelist_array(new_list, new_count);
                return -1;
            }
            char* copy = (char*)malloc(len + 1);
            if (copy == NULL) {
                free_whitelist_array(new_list, new_count);
                return -1;
            }
            memcpy(copy, norm, len);
            copy[len] = '\0';
            new_list[new_count++] = copy;
        }
    }

    pthread_mutex_lock(&g_bypass.lock);
    char** old_list = g_bypass.whitelist;
    int old_count = g_bypass.whitelist_count;
    g_bypass.whitelist = new_list;
    g_bypass.whitelist_count = new_count;
    g_bypass.whitelist_cap = count;
    pthread_mutex_unlock(&g_bypass.lock);

    free_whitelist_array(old_list, old_count);
    return 0;
}

void dpi_whitelist_clear(void) {
    pthread_mutex_lock(&g_bypass.lock);
    char** old_list = g_bypass.whitelist;
    int old_count = g_bypass.whitelist_count;
    g_bypass.whitelist = NULL;
    g_bypass.whitelist_count = 0;
    g_bypass.whitelist_cap = 0;
    pthread_mutex_unlock(&g_bypass.lock);

    free_whitelist_array(old_list, old_count);
}

DpiBypassStats dpi_bypass_get_stats(void) {
    pthread_mutex_lock(&g_bypass.lock);
    DpiBypassStats stats = g_bypass.stats;
    pthread_mutex_unlock(&g_bypass.lock);
    return stats;
}

void dpi_bypass_reset_stats(void) {
    pthread_mutex_lock(&g_bypass.lock);
    memset(&g_bypass.stats, 0, sizeof(DpiBypassStats));
    pthread_mutex_unlock(&g_bypass.lock);
}

// ============================================================================
// Endian-safe and alignment-safe checksum calculations
// ============================================================================

static uint32_t sum_bytes_native16(uint32_t sum, const uint8_t* data, uint32_t len) {
    uint32_t i = 0;
    while (i + 1 < len) {
        uint16_t word = 0;
        memcpy(&word, data + i, 2);
        sum += word;
        i += 2;
    }
    if (i < len) {
        sum += (uint32_t)data[i];
    }
    return sum;
}

static uint16_t fold_checksum(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static uint16_t calculate_ip_checksum(const struct iphdr* ip) {
    uint32_t sum = sum_bytes_native16(0, (const uint8_t*)ip, (uint32_t)(ip->ihl * 4));
    return fold_checksum(sum);
}

static uint16_t calculate_tcp_checksum_v4(const struct iphdr* ip, const struct tcphdr* tcp,
                                          const uint8_t* payload, uint32_t payload_len) {
    uint32_t tcp_len = (uint32_t)(tcp->doff * 4) + payload_len;
    uint32_t sum = 0;

    sum = sum_bytes_native16(sum, (const uint8_t*)&ip->saddr, 4);
    sum = sum_bytes_native16(sum, (const uint8_t*)&ip->daddr, 4);
    sum += htons(IPPROTO_TCP);
    sum += htons((uint16_t)tcp_len);

    sum = sum_bytes_native16(sum, (const uint8_t*)tcp, (uint32_t)(tcp->doff * 4));
    if (payload != NULL && payload_len > 0) {
        sum = sum_bytes_native16(sum, payload, payload_len);
    }
    return fold_checksum(sum);
}

static uint16_t calculate_tcp_checksum_v6(const uint8_t src_ip6[16], const uint8_t dst_ip6[16],
                                          const struct tcphdr* tcp,
                                          const uint8_t* payload, uint32_t payload_len) {
    uint32_t tcp_len = (uint32_t)(tcp->doff * 4) + payload_len;
    uint32_t tcp_len_be = htonl(tcp_len);
    uint32_t proto_be = htonl(IPPROTO_TCP);
    uint32_t sum = 0;

    sum = sum_bytes_native16(sum, src_ip6, 16);
    sum = sum_bytes_native16(sum, dst_ip6, 16);
    sum = sum_bytes_native16(sum, (const uint8_t*)&tcp_len_be, 4);
    sum = sum_bytes_native16(sum, (const uint8_t*)&proto_be, 4);

    sum = sum_bytes_native16(sum, (const uint8_t*)tcp, (uint32_t)(tcp->doff * 4));
    if (payload != NULL && payload_len > 0) {
        sum = sum_bytes_native16(sum, payload, payload_len);
    }
    return fold_checksum(sum);
}

// ============================================================================
// Dual-stack raw sockets with Android fwmark & outgoing device preservation
// ============================================================================

int dpi_raw_socket_init(void) {
    pthread_mutex_lock(&g_bypass.lock);

    if (g_bypass.raw_socket_initialized) {
        pthread_mutex_unlock(&g_bypass.lock);
        return 0;
    }

    g_bypass.raw_socket = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (g_bypass.raw_socket < 0) {
        LOGE("Failed to create IPv4 raw socket: %s (errno=%d)", strerror(errno), errno);
        pthread_mutex_unlock(&g_bypass.lock);
        return -1;
    }

    int one = 1;
    if (setsockopt(g_bypass.raw_socket, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        LOGE("Failed to set IP_HDRINCL: %s", strerror(errno));
        close(g_bypass.raw_socket);
        g_bypass.raw_socket = -1;
        pthread_mutex_unlock(&g_bypass.lock);
        return -1;
    }

    // Best-effort IPv6 raw socket
    g_bypass.raw_socket6 = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
    if (g_bypass.raw_socket6 >= 0) {
#ifdef IPV6_HDRINCL
        if (setsockopt(g_bypass.raw_socket6, IPPROTO_IPV6, IPV6_HDRINCL, &one, sizeof(one)) < 0) {
            LOGD("IPV6_HDRINCL failed: %s", strerror(errno));
        }
#endif
    } else {
        LOGD("IPv6 raw socket unavailable: %s", strerror(errno));
    }

    g_bypass.raw_socket_initialized = true;
    LOGI("Raw sockets ready: fd4=%d fd6=%d", g_bypass.raw_socket, g_bypass.raw_socket6);

    pthread_mutex_unlock(&g_bypass.lock);
    return 0;
}

void dpi_raw_socket_cleanup(void) {
    pthread_mutex_lock(&g_bypass.lock);
    if (g_bypass.raw_socket >= 0) {
        close(g_bypass.raw_socket);
        g_bypass.raw_socket = -1;
    }
    if (g_bypass.raw_socket6 >= 0) {
        close(g_bypass.raw_socket6);
        g_bypass.raw_socket6 = -1;
    }
    g_bypass.raw_socket_initialized = false;
    pthread_mutex_unlock(&g_bypass.lock);
}

static void apply_socket_routing_opts(int fd, uint32_t mark, uint32_t outdev) {
    (void)setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    if (outdev != 0) {
        char ifname[IF_NAMESIZE];
        if (if_indextoname(outdev, ifname) != NULL) {
            (void)setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, strlen(ifname) + 1);
        }
    } else {
        (void)setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "", 1);
    }
}

int dpi_send_raw_packet_v4(const uint8_t* packet, uint32_t len,
                           uint32_t dst_ip, uint32_t mark, uint32_t outdev) {
#ifdef NETRIX_HOST_TEST
    if (g_bypass.test_send_fn != NULL) {
        return g_bypass.test_send_fn(4, packet, len, mark, outdev);
    }
#endif
    if (!g_bypass.raw_socket_initialized || g_bypass.raw_socket < 0) return -1;
    if (packet == NULL || len < 20) return -1;

    struct sockaddr_in dst_addr;
    memset(&dst_addr, 0, sizeof(dst_addr));
    dst_addr.sin_family = AF_INET;
    dst_addr.sin_addr.s_addr = dst_ip;

    pthread_mutex_lock(&g_bypass.raw_sock_lock);
    apply_socket_routing_opts(g_bypass.raw_socket, mark, outdev);
    ssize_t sent = sendto(g_bypass.raw_socket, packet, len, 0,
                          (struct sockaddr*)&dst_addr, sizeof(dst_addr));
    pthread_mutex_unlock(&g_bypass.raw_sock_lock);

    if (sent < 0) {
        LOGE("IPv4 sendto failed (mark=0x%x outdev=%u): %s (errno=%d)",
             mark, outdev, strerror(errno), errno);
        return -1;
    }
    return 0;
}

int dpi_send_raw_packet_v6(const uint8_t* packet, uint32_t len,
                           const uint8_t dst_ip6[16], uint32_t mark, uint32_t outdev) {
#ifdef NETRIX_HOST_TEST
    if (g_bypass.test_send_fn != NULL) {
        return g_bypass.test_send_fn(6, packet, len, mark, outdev);
    }
#endif
    if (!g_bypass.raw_socket_initialized || g_bypass.raw_socket6 < 0) return -1;
    if (packet == NULL || len < 40 || dst_ip6 == NULL) return -1;

    struct sockaddr_in6 dst_addr6;
    memset(&dst_addr6, 0, sizeof(dst_addr6));
    dst_addr6.sin6_family = AF_INET6;
    dst_addr6.sin6_port = 0; // Must be 0 for IPPROTO_RAW on Linux.
    memcpy(&dst_addr6.sin6_addr, dst_ip6, 16);

    pthread_mutex_lock(&g_bypass.raw_sock_lock);
    apply_socket_routing_opts(g_bypass.raw_socket6, mark, outdev);
    ssize_t sent = sendto(g_bypass.raw_socket6, packet, len, 0,
                          (struct sockaddr*)&dst_addr6, sizeof(dst_addr6));
    pthread_mutex_unlock(&g_bypass.raw_sock_lock);

    if (sent < 0) {
        LOGE("IPv6 sendto failed (mark=0x%x outdev=%u): %s (errno=%d)",
             mark, outdev, strerror(errno), errno);
        return -1;
    }
    return 0;
}

int dpi_send_raw_packet(const uint8_t* packet, uint32_t len, uint32_t dst_ip) {
    return dpi_send_raw_packet_v4(packet, len, dst_ip, 0, 0);
}

void dpi_set_packet_mark(uint32_t mark) {
    pthread_mutex_lock(&g_bypass.lock);
    g_bypass.packet_mark = mark;
    pthread_mutex_unlock(&g_bypass.lock);
}
