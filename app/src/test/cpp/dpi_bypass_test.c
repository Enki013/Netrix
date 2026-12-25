#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>

#include "dpi_bypass.h"

#define MAX_CAPTURED 16
#define MAX_PKT_BYTES 4096

typedef struct {
    uint8_t ip_version;
    uint32_t mark;
    uint32_t outdev;
    uint32_t len;
    uint8_t data[MAX_PKT_BYTES];
} CapturedPacket;

static CapturedPacket g_captured[MAX_CAPTURED];
static int g_captured_count = 0;
static int g_fail_send_count = 0;

static void reset_capture(void) {
    memset(g_captured, 0, sizeof(g_captured));
    g_captured_count = 0;
}

static int mock_send(uint8_t ip_version, const uint8_t* packet,
                     uint32_t len, uint32_t mark, uint32_t outdev) {
    if (g_fail_send_count > 0) {
        g_fail_send_count--;
        return -1;
    }
    assert(g_captured_count < MAX_CAPTURED);
    assert(len <= MAX_PKT_BYTES);
    CapturedPacket* c = &g_captured[g_captured_count++];
    c->ip_version = ip_version;
    c->mark = mark;
    c->outdev = outdev;
    c->len = len;
    memcpy(c->data, packet, len);
    return 0;
}

static uint32_t sum_bytes16(uint32_t sum, const uint8_t* data, uint32_t len) {
    uint32_t i = 0;
    while (i + 1 < len) {
        uint16_t w = 0;
        memcpy(&w, data + i, 2);
        sum += w;
        i += 2;
    }
    if (i < len) sum += data[i];
    return sum;
}

static uint16_t verify_checksum_zero(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)(~sum);
}

static void assert_valid_v4_packet(const CapturedPacket* c) {
    assert(c->ip_version == 4);
    assert(c->len >= 40);
    const struct iphdr* ip = (const struct iphdr*)c->data;
    assert(ntohs(ip->tot_len) == c->len);
    uint32_t ip_hdr_len = (uint32_t)ip->ihl * 4;
    assert(verify_checksum_zero(sum_bytes16(0, c->data, ip_hdr_len)) == 0);

    const struct tcphdr* tcp = (const struct tcphdr*)(c->data + ip_hdr_len);
    uint32_t tcp_len = c->len - ip_hdr_len;
    uint32_t sum = 0;
    sum = sum_bytes16(sum, (const uint8_t*)&ip->saddr, 4);
    sum = sum_bytes16(sum, (const uint8_t*)&ip->daddr, 4);
    sum += htons(IPPROTO_TCP);
    sum += htons((uint16_t)tcp_len);
    sum = sum_bytes16(sum, (const uint8_t*)tcp, tcp_len);
    assert(verify_checksum_zero(sum) == 0);
}

static void assert_valid_v6_packet(const CapturedPacket* c) {
    assert(c->ip_version == 6);
    assert(c->len >= 60);
    uint16_t pl_be = 0;
    memcpy(&pl_be, c->data + 4, 2);
    uint32_t tcp_len = ntohs(pl_be);
    assert(40U + tcp_len == c->len);

    uint32_t tcp_len_be = htonl(tcp_len);
    uint32_t proto_be = htonl(IPPROTO_TCP);
    uint32_t sum = 0;
    sum = sum_bytes16(sum, c->data + 8, 16);
    sum = sum_bytes16(sum, c->data + 24, 16);
    sum = sum_bytes16(sum, (const uint8_t*)&tcp_len_be, 4);
    sum = sum_bytes16(sum, (const uint8_t*)&proto_be, 4);
    sum = sum_bytes16(sum, c->data + 40, tcp_len);
    assert(verify_checksum_zero(sum) == 0);
}

static bool contains_bytes(const uint8_t* hay, uint32_t hay_len, const char* needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hay_len) return false;
    for (uint32_t i = 0; i + nlen <= hay_len; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) return true;
    }
    return false;
}

static uint32_t build_client_hello(uint8_t* out, const char* hostname, uint32_t key_share_len) {
    uint8_t ext[2048];
    uint32_t ep = 0;
    if (key_share_len > 0) {
        ext[ep++] = 0x00; ext[ep++] = 0x33;
        ext[ep++] = (uint8_t)((key_share_len >> 8) & 0xFF);
        ext[ep++] = (uint8_t)(key_share_len & 0xFF);
        memset(ext + ep, 0xAA, key_share_len);
        ep += key_share_len;
    }
    uint16_t hlen = (uint16_t)strlen(hostname);
    uint16_t list_len = (uint16_t)(3 + hlen);
    uint16_t sni_ext_len = (uint16_t)(2 + list_len);
    ext[ep++] = 0x00; ext[ep++] = 0x00;
    ext[ep++] = (uint8_t)(sni_ext_len >> 8); ext[ep++] = (uint8_t)(sni_ext_len & 0xFF);
    ext[ep++] = (uint8_t)(list_len >> 8); ext[ep++] = (uint8_t)(list_len & 0xFF);
    ext[ep++] = 0x00;
    ext[ep++] = (uint8_t)(hlen >> 8); ext[ep++] = (uint8_t)(hlen & 0xFF);
    memcpy(ext + ep, hostname, hlen);
    ep += hlen;

    uint8_t body[2200];
    uint32_t bp = 0;
    body[bp++] = 0x03; body[bp++] = 0x03;
    memset(body + bp, 0x11, 32); bp += 32;
    body[bp++] = 0x00; // session id
    body[bp++] = 0x00; body[bp++] = 0x02; body[bp++] = 0x13; body[bp++] = 0x01; // cipher
    body[bp++] = 0x01; body[bp++] = 0x00; // compression
    body[bp++] = (uint8_t)(ep >> 8); body[bp++] = (uint8_t)(ep & 0xFF);
    memcpy(body + bp, ext, ep); bp += ep;

    uint32_t hs_len = 4 + bp;
    uint32_t p = 0;
    out[p++] = 0x16; out[p++] = 0x03; out[p++] = 0x01;
    out[p++] = (uint8_t)(hs_len >> 8); out[p++] = (uint8_t)(hs_len & 0xFF);
    out[p++] = 0x01;
    out[p++] = (uint8_t)((bp >> 16) & 0xFF);
    out[p++] = (uint8_t)((bp >> 8) & 0xFF);
    out[p++] = (uint8_t)(bp & 0xFF);
    memcpy(out + p, body, bp);
    p += bp;
    return p;
}

static uint32_t build_ipv4_tcp(uint8_t* out, uint16_t src_port, uint16_t dst_port,
                               uint32_t seq, uint16_t ip_id, uint8_t flags,
                               const uint8_t* payload, uint32_t payload_len) {
    memset(out, 0, 40 + payload_len);
    struct iphdr* ip = (struct iphdr*)out;
    ip->version = 4;
    ip->ihl = 5;
    ip->tot_len = htons((uint16_t)(40 + payload_len));
    ip->id = htons(ip_id);
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    inet_pton(AF_INET, "10.0.0.2", &ip->saddr);
    inet_pton(AF_INET, "1.1.1.1", &ip->daddr);

    struct tcphdr* tcp = (struct tcphdr*)(out + 20);
    tcp->source = htons(src_port);
    tcp->dest = htons(dst_port);
    tcp->seq = htonl(seq);
    tcp->doff = 5;
    if (flags & 0x02) tcp->syn = 1;
    if (flags & 0x10) tcp->ack = 1;
    if (flags & 0x08) tcp->psh = 1;
    if (flags & 0x01) tcp->fin = 1;
    if (flags & 0x04) tcp->rst = 1;
    tcp->window = htons(65535);

    if (payload_len > 0) memcpy(out + 40, payload, payload_len);
    return 40 + payload_len;
}

static uint32_t build_ipv6_tcp(uint8_t* out, uint16_t src_port, uint16_t dst_port,
                               uint32_t seq, uint8_t flags,
                               const uint8_t* payload, uint32_t payload_len) {
    memset(out, 0, 60 + payload_len);
    out[0] = 0x60;
    uint16_t pl = htons((uint16_t)(20 + payload_len));
    memcpy(out + 4, &pl, 2);
    out[6] = IPPROTO_TCP;
    out[7] = 64;
    inet_pton(AF_INET6, "2001:db8::2", out + 8);
    inet_pton(AF_INET6, "2606:4700:4700::1111", out + 24);

    struct tcphdr* tcp = (struct tcphdr*)(out + 40);
    tcp->source = htons(src_port);
    tcp->dest = htons(dst_port);
    tcp->seq = htonl(seq);
    tcp->doff = 5;
    if (flags & 0x02) tcp->syn = 1;
    if (flags & 0x10) tcp->ack = 1;
    if (flags & 0x08) tcp->psh = 1;
    if (flags & 0x01) tcp->fin = 1;
    if (flags & 0x04) tcp->rst = 1;
    tcp->window = htons(65535);

    if (payload_len > 0) memcpy(out + 60, payload, payload_len);
    return 60 + payload_len;
}

static void test_sni_and_whitelist(void) {
    uint8_t hello[2500];
    char sni[256];

    uint32_t len = build_client_hello(hello, "blocked.example.com", 0);
    assert(dpi_is_tls_client_hello(hello, len));
    assert(dpi_extract_sni(hello, len, sni, sizeof(sni)) == (int)strlen("blocked.example.com"));
    assert(strcmp(sni, "blocked.example.com") == 0);

    len = build_client_hello(hello, "discord.com", 1216);
    assert(len > 1280);
    assert(dpi_extract_sni(hello, len, sni, sizeof(sni)) == (int)strlen("discord.com"));
    assert(strcmp(sni, "discord.com") == 0);

    dpi_whitelist_clear();
    dpi_whitelist_add("google.com.");
    assert(dpi_is_whitelisted("google.com"));
    assert(dpi_is_whitelisted("SUB.GOOGLE.COM."));
    assert(!dpi_is_whitelisted("evilgoogle.com"));
    assert(!dpi_is_whitelisted("google.com.evil.org"));
    dpi_whitelist_clear();
}

static void test_split_and_disorder_ipv4_ipv6(void) {
    uint8_t hello[2048];
    uint32_t hello_len = build_client_hello(hello, "blocked-site.example.org", 0);

    DpiBypassSettings cfg = {
        .method = BYPASS_SPLIT,
        .first_packet_size = 2,
        .split_delay_ms = 0,
        .split_count = 4,
        .desync_https = true,
        .desync_http = true,
        .mix_host_case = true,
        .block_quic = true,
        .fake_ttl = 4
    };
    dpi_bypass_init(&cfg);

    // IPv4 SPLIT
    uint8_t raw4[2500];
    uint32_t raw4_len = build_ipv4_tcp(raw4, 41000, 443, 10000, 500, 0x18, hello, hello_len);
    NfqueuePacket pkt4 = { .packet_id = 1, .mark = 0x30064, .outdev = 7, .payload = raw4, .payload_len = raw4_len };
    reset_capture();
    assert(dpi_bypass_process_packet(&pkt4, NULL) == NFQUEUE_DROP);
    assert(g_captured_count == 2);
    assert_valid_v4_packet(&g_captured[0]);
    assert_valid_v4_packet(&g_captured[1]);
    assert(g_captured[0].mark == 0x30064 && g_captured[0].outdev == 7);
    assert(g_captured[1].mark == 0x30064 && g_captured[1].outdev == 7);
    assert(ntohs(((struct iphdr*)g_captured[0].data)->id) == 500);
    assert(ntohs(((struct iphdr*)g_captured[1].data)->id) == 501);
    assert(!contains_bytes(g_captured[0].data + 40, g_captured[0].len - 40, "blocked-site.example.org"));
    assert(!contains_bytes(g_captured[1].data + 40, g_captured[1].len - 40, "blocked-site.example.org"));

    // Flow guard blocks retransmit on same tuple until SYN resets it
    reset_capture();
    assert(dpi_bypass_process_packet(&pkt4, NULL) == NFQUEUE_ACCEPT);
    assert(g_captured_count == 0);

    uint8_t syn4[64];
    uint32_t syn4_len = build_ipv4_tcp(syn4, 41000, 443, 9999, 1, 0x02, NULL, 0);
    NfqueuePacket syn_pkt4 = { .packet_id = 2, .payload = syn4, .payload_len = syn4_len };
    assert(dpi_bypass_process_packet(&syn_pkt4, NULL) == NFQUEUE_ACCEPT);

    // IPv4 SPLIT_REVERSE after SYN reset
    cfg.method = BYPASS_SPLIT_REVERSE;
    dpi_bypass_update_settings(&cfg);
    reset_capture();
    assert(dpi_bypass_process_packet(&pkt4, NULL) == NFQUEUE_DROP);
    assert(g_captured_count == 2);
    assert(ntohl(((struct tcphdr*)(g_captured[0].data + 20))->seq) > 10000);
    assert(ntohl(((struct tcphdr*)(g_captured[1].data + 20))->seq) == 10000);

    // IPv6 DISORDER (reverse-order seq offsets, valid TCPv6 checksums)
    cfg.method = BYPASS_DISORDER;
    dpi_bypass_update_settings(&cfg);
    uint8_t raw6[2500];
    uint32_t raw6_len = build_ipv6_tcp(raw6, 42000, 443, 20000, 0x18, hello, hello_len);
    NfqueuePacket pkt6 = { .packet_id = 3, .mark = 0x50065, .outdev = 9, .payload = raw6, .payload_len = raw6_len };
    reset_capture();
    assert(dpi_bypass_process_packet(&pkt6, NULL) == NFQUEUE_DROP);
    assert(g_captured_count == 4);
    for (int i = 0; i < 4; i++) {
        assert_valid_v6_packet(&g_captured[i]);
        assert(g_captured[i].mark == 0x50065 && g_captured[i].outdev == 9);
        assert(!contains_bytes(g_captured[i].data + 60, g_captured[i].len - 60, "blocked-site.example.org"));
    }
    assert(ntohl(((struct tcphdr*)(g_captured[0].data + 40))->seq) > ntohl(((struct tcphdr*)(g_captured[1].data + 40))->seq));
    assert(ntohl(((struct tcphdr*)(g_captured[1].data + 40))->seq) > ntohl(((struct tcphdr*)(g_captured[2].data + 40))->seq));
    assert(ntohl(((struct tcphdr*)(g_captured[2].data + 40))->seq) > ntohl(((struct tcphdr*)(g_captured[3].data + 40))->seq));
    assert(ntohl(((struct tcphdr*)(g_captured[3].data + 40))->seq) == 20000U);

    // IPv4 DISORDER_REVERSE unique IP IDs
    cfg.method = BYPASS_DISORDER_REVERSE;
    dpi_bypass_update_settings(&cfg);
    uint8_t raw4b[2500];
    uint32_t raw4b_len = build_ipv4_tcp(raw4b, 43000, 443, 30000, 700, 0x18, hello, hello_len);
    NfqueuePacket pkt4b = { .packet_id = 4, .payload = raw4b, .payload_len = raw4b_len };
    reset_capture();
    assert(dpi_bypass_process_packet(&pkt4b, NULL) == NFQUEUE_DROP);
    assert(g_captured_count == 4);
    assert(ntohs(((struct iphdr*)g_captured[0].data)->id) == 703);
    assert(ntohs(((struct iphdr*)g_captured[1].data)->id) == 702);
    assert(ntohs(((struct iphdr*)g_captured[2].data)->id) == 701);
    assert(ntohs(((struct iphdr*)g_captured[3].data)->id) == 700);
}

static void test_fake_methods_and_http_safe_parse(void) {
    uint8_t hello[2048];
    uint32_t hello_len = build_client_hello(hello, "secret.example.net", 0);

    DpiBypassSettings cfg = {
        .method = BYPASS_FAKE,
        .first_packet_size = 2,
        .split_delay_ms = 0,
        .split_count = 4,
        .desync_https = true,
        .desync_http = true,
        .mix_host_case = true,
        .block_quic = true,
        .fake_ttl = 5
    };
    dpi_bypass_init(&cfg);

    // BYPASS_FAKE on IPv4 (low TTL + SNI split)
    uint8_t raw4[2500];
    uint32_t raw4_len = build_ipv4_tcp(raw4, 51000, 443, 100000, 10, 0x18, hello, hello_len);
    NfqueuePacket pkt4 = { .packet_id = 10, .payload = raw4, .payload_len = raw4_len };
    reset_capture();
    assert(dpi_bypass_process_packet(&pkt4, NULL) == NFQUEUE_DROP);
    assert(g_captured_count == 3); // 1 fake + 2 split fragments
    assert_valid_v4_packet(&g_captured[0]);
    assert_valid_v4_packet(&g_captured[1]);
    assert_valid_v4_packet(&g_captured[2]);
    assert(ntohl(((struct tcphdr*)(g_captured[0].data + 20))->seq) == 100000U);
    assert(((struct iphdr*)g_captured[0].data)->ttl == 5);
    // Ensure TLS ClientHello Random is non-zero
    bool any_nonzero = false;
    for (int i = 11; i < 43; i++) {
        if (g_captured[0].data[40 + i] != 0) any_nonzero = true;
    }
    assert(any_nonzero);

    // BYPASS_FAKE on IPv6 (low HopLimit + SNI split)
    uint8_t raw6[2500];
    uint32_t raw6_len = build_ipv6_tcp(raw6, 52000, 443, 50000, 0x18, hello, hello_len);
    NfqueuePacket pkt6 = { .packet_id = 11, .payload = raw6, .payload_len = raw6_len };
    reset_capture();
    assert(dpi_bypass_process_packet(&pkt6, NULL) == NFQUEUE_DROP);
    assert(g_captured_count == 3);
    assert_valid_v6_packet(&g_captured[0]);
    assert_valid_v6_packet(&g_captured[1]);
    assert_valid_v6_packet(&g_captured[2]);
    assert(g_captured[0].data[7] == 5); // IPv6 HopLimit == fake_ttl
    assert(ntohl(((struct tcphdr*)(g_captured[0].data + 40))->seq) == 50000U);

    // HTTP Host mixing + non-null-terminated payload + whitelist port stripping
    const char* http_req = "GET / HTTP/1.1\r\nHost: allowed.example.com:8080\r\n\r\n";
    uint32_t http_len = (uint32_t)strlen(http_req);
    uint8_t raw_http[512];
    memset(raw_http, 'X', sizeof(raw_http)); // no null terminator after payload
    uint32_t raw_http_len = build_ipv4_tcp(raw_http, 53000, 80, 1, 20, 0x18, (const uint8_t*)http_req, http_len);
    dpi_whitelist_clear();
    dpi_whitelist_add("allowed.example.com");
    NfqueuePacket http_pkt = { .packet_id = 12, .payload = raw_http, .payload_len = raw_http_len };
    reset_capture();
    assert(dpi_bypass_process_packet(&http_pkt, NULL) == NFQUEUE_ACCEPT);
    assert(g_captured_count == 0);

    // Non-whitelisted HTTP request gets Host -> hoSt and split inside hostname
    dpi_whitelist_clear();
    cfg.method = BYPASS_SPLIT;
    dpi_bypass_update_settings(&cfg);
    reset_capture();
    assert(dpi_bypass_process_packet(&http_pkt, NULL) == NFQUEUE_DROP);
    assert(g_captured_count == 2);
    assert_valid_v4_packet(&g_captured[0]);
    assert_valid_v4_packet(&g_captured[1]);
    assert(contains_bytes(g_captured[0].data + 40, g_captured[0].len - 40, "hoSt: "));
    assert(!contains_bytes(g_captured[0].data + 40, g_captured[0].len - 40, "allowed.example.com"));
    assert(!contains_bytes(g_captured[1].data + 40, g_captured[1].len - 40, "allowed.example.com"));
}

static void test_atomic_whitelist_replace(void) {
    dpi_whitelist_clear();
    dpi_whitelist_add("initial.example.com");
    assert(dpi_is_whitelisted("initial.example.com"));

    const char* valid_list[] = { "new-a.example.com", "new-b.example.org." };
    assert(dpi_whitelist_replace(valid_list, 2) == 0);
    assert(!dpi_is_whitelisted("initial.example.com"));
    assert(dpi_is_whitelisted("sub.new-a.example.com"));
    assert(dpi_is_whitelisted("new-b.example.org"));

    // Oversized list (> 4096) must fail and preserve existing whitelist.
    const int oversized_count = 4097;
    const char** oversized = (const char**)malloc(sizeof(const char*) * (size_t)oversized_count);
    assert(oversized != NULL);
    for (int i = 0; i < oversized_count; i++) {
        oversized[i] = "oversize.example.com";
    }
    assert(dpi_whitelist_replace(oversized, oversized_count) < 0);
    free(oversized);
    assert(dpi_is_whitelisted("new-a.example.com"));
    assert(dpi_is_whitelisted("new-b.example.org"));

    // Overlength hostname (>= 256) must fail and preserve existing whitelist.
    char too_long[262];
    memset(too_long, 'a', 260);
    too_long[260] = '\0';
    const char* bad_list[] = { "ok.example.com", too_long };
    assert(dpi_whitelist_replace(bad_list, 2) < 0);
    assert(dpi_is_whitelisted("new-a.example.com"));
    assert(!dpi_is_whitelisted("ok.example.com"));

    dpi_whitelist_clear();
}

static void test_fake_send_failure_clears_flow_guard(void) {
    uint8_t hello[2048];
    uint32_t hello_len = build_client_hello(hello, "retry.example.com", 0);

    DpiBypassSettings cfg = {
        .method = BYPASS_FAKE,
        .first_packet_size = 2,
        .split_delay_ms = 0,
        .split_count = 4,
        .desync_https = true,
        .desync_http = true,
        .mix_host_case = true,
        .block_quic = true,
        .fake_ttl = 5
    };
    dpi_bypass_init(&cfg);
    dpi_whitelist_clear();

    uint8_t raw4[2500];
    uint32_t raw4_len = build_ipv4_tcp(raw4, 54000, 443, 200000, 30, 0x18, hello, hello_len);
    NfqueuePacket pkt4 = { .packet_id = 20, .payload = raw4, .payload_len = raw4_len };

    // Simulate failure when injecting the fake ClientHello packet.
    reset_capture();
    g_fail_send_count = 1;
    assert(dpi_bypass_process_packet(&pkt4, NULL) == NFQUEUE_ACCEPT);
    assert(g_captured_count == 0);
    assert(g_fail_send_count == 0);

    // Flow guard must have been cleared so the retry injects fake + 2 split fragments.
    reset_capture();
    assert(dpi_bypass_process_packet(&pkt4, NULL) == NFQUEUE_DROP);
    assert(g_captured_count == 3);
    assert_valid_v4_packet(&g_captured[0]);
    assert_valid_v4_packet(&g_captured[1]);
    assert_valid_v4_packet(&g_captured[2]);
}

int main(void) {
    dpi_set_test_send_fn(mock_send);
    test_sni_and_whitelist();
    test_split_and_disorder_ipv4_ipv6();
    test_fake_methods_and_http_safe_parse();
    test_atomic_whitelist_replace();
    test_fake_send_failure_clears_flow_guard();
    printf("All native dpi_bypass_test assertions passed!\n");
    return 0;
}
