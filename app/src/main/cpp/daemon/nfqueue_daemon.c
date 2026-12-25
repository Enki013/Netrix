/**
 * nfqueue_daemon.c
 *
 * Standalone dual-stack NFQUEUE daemon for Android.
 * Runs as root to bypass SELinux restrictions and includes a built-in Unix socket
 * client (--cmd / --cmd-stdin) so the app does not depend on toybox/busybox nc flags.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>

#include "../nfqueue_handler.h"
#include "../dpi_bypass.h"

#define SOCKET_PATH "/data/local/tmp/netrix.sock"
#define PID_FILE "/data/local/tmp/netrix.pid"
#define LOG_FILE "/data/local/tmp/netrix.log"
#define CMD_BUFFER_SIZE 65536
#define RESP_BUFFER_SIZE 4096
#define MAX_CLIENTS 5

static FILE* log_file = NULL;

#define LOG(fmt, ...) do { \
    if (log_file) { \
        fprintf(log_file, "[DAEMON] " fmt "\n", ##__VA_ARGS__); \
        fflush(log_file); \
    } \
    fprintf(stderr, "[DAEMON] " fmt "\n", ##__VA_ARGS__); \
} while(0)

static volatile int running = 1;
static volatile int nfqueue_active = 0;
static bool g_ipv4_rules_incomplete = false;
static bool g_ipv6_rules_incomplete = false;
static int server_socket = -1;
static pthread_t nfqueue_thread;
static pthread_mutex_t state_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_packet_count = 0;

static void signal_handler(int sig);
static int run_client_mode(const char* payload, size_t payload_len);
static int setup_server_socket(void);
static void handle_client(int client_fd);
static void* nfqueue_thread_func(void* arg);
static int parse_and_execute_command(const char* cmd, char* response, size_t resp_size);
static void parse_settings_from_command(const char* cmd, DpiBypassSettings* settings);
static int parse_whitelist_entries(const char* cmd, bool* out_present,
                                   char*** out_entries, int* out_count);
static void free_whitelist_entries(char** entries, int count);
static void cleanup(void);
static void write_pid_file(void);
static int setup_iptables(const DpiBypassSettings* cfg);
static void retry_ipv6_iptables(const DpiBypassSettings* cfg);
static int clear_iptables(void);

static int send_all(int fd, const char* data, size_t len) {
    size_t sent_total = 0;
    while (sent_total < len) {
        ssize_t n = send(fd, data + sent_total, len - sent_total, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent_total += (size_t)n;
    }
    return 0;
}

static int run_client_mode(const char* payload, size_t payload_len) {
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock < 0) {
        fprintf(stderr, "socket error: %s\n", strerror(errno));
        return 1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "connect error: %s\n", strerror(errno));
        close(sock);
        return 1;
    }

    if (payload_len > 0 && send_all(sock, payload, payload_len) < 0) {
        fprintf(stderr, "send error: %s\n", strerror(errno));
        close(sock);
        return 1;
    }
    (void)shutdown(sock, SHUT_WR);

    char buf[1024];
    ssize_t n;
    size_t total_out = 0;
    while ((n = recv(sock, buf, sizeof(buf), 0)) > 0) {
        if (fwrite(buf, 1, (size_t)n, stdout) != (size_t)n) break;
        total_out += (size_t)n;
    }
    fflush(stdout);
    close(sock);
    return total_out > 0 ? 0 : 1;
}

int main(int argc, char* argv[]) {
    // Built-in Unix socket client mode (replaces unreliable toybox nc -U -q 1)
    if (argc >= 3 && strcmp(argv[1], "--cmd") == 0) {
        return run_client_mode(argv[2], strlen(argv[2]));
    }
    if (argc >= 2 && strcmp(argv[1], "--cmd-stdin") == 0) {
        char* input = (char*)malloc(CMD_BUFFER_SIZE);
        if (!input) return 1;
        size_t total = 0;
        while (total < CMD_BUFFER_SIZE - 1) {
            size_t n = fread(input + total, 1, CMD_BUFFER_SIZE - 1 - total, stdin);
            if (n == 0) break;
            total += n;
        }
        input[total] = '\0';
        int rc = run_client_mode(input, total);
        free(input);
        return rc;
    }

    if (argc > 1 && strcmp(argv[1], "-d") == 0) {
        if (fork() != 0) {
            exit(0);
        }
        setsid();
    }

    log_file = fopen(LOG_FILE, "a");
    if (!log_file) {
        log_file = stderr;
    }

    LOG("Starting dual-stack NFQUEUE daemon...");
    write_pid_file();

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    signal(SIGPIPE, SIG_IGN);

    DpiBypassSettings settings = {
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
    dpi_bypass_init(&settings);

    server_socket = setup_server_socket();
    if (server_socket < 0) {
        LOG("Failed to setup server socket");
        cleanup();
        return 1;
    }

    LOG("Daemon started, listening on %s", SOCKET_PATH);

    while (running) {
        struct sockaddr_un client_addr;
        socklen_t client_len = sizeof(client_addr);

        int client_fd = accept(server_socket, (struct sockaddr*)&client_addr, &client_len);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            if (!running) break;
            LOG("Accept error: %s", strerror(errno));
            continue;
        }

        handle_client(client_fd);
        close(client_fd);
    }

    cleanup();
    LOG("Daemon stopped");

    if (log_file && log_file != stderr) {
        fclose(log_file);
    }
    return 0;
}

static void signal_handler(int sig) {
    LOG("Received signal %d", sig);
    running = 0;
    if (server_socket >= 0) {
        shutdown(server_socket, SHUT_RDWR);
        close(server_socket);
        server_socket = -1;
    }
}

static int setup_server_socket(void) {
    unlink(SOCKET_PATH);

    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock < 0) {
        LOG("Failed to create socket: %s", strerror(errno));
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCKET_PATH, sizeof(addr.sun_path) - 1);

    if (bind(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        LOG("Failed to bind socket: %s", strerror(errno));
        close(sock);
        return -1;
    }

    // Restrict socket to root; app talks via `su` running `$DAEMON_PATH --cmd-stdin`.
    chmod(SOCKET_PATH, 0600);

    if (listen(sock, MAX_CLIENTS) < 0) {
        LOG("Failed to listen: %s", strerror(errno));
        close(sock);
        return -1;
    }
    return sock;
}

static bool has_complete_json_object(const char* buf, size_t len) {
    int depth = 0;
    bool in_string = false;
    bool escaped = false;
    bool started = false;

    for (size_t i = 0; i < len; i++) {
        char c = buf[i];
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_string = false;
            }
            continue;
        }
        if (c == '"') {
            in_string = true;
        } else if (c == '{') {
            depth++;
            started = true;
        } else if (c == '}') {
            if (depth > 0) depth--;
            if (started && depth == 0) return true;
        }
    }
    return false;
}

static void handle_client(int client_fd) {
    char* buffer = (char*)malloc(CMD_BUFFER_SIZE);
    char response[RESP_BUFFER_SIZE];
    if (!buffer) return;

    size_t total = 0;
    while (running && total < CMD_BUFFER_SIZE - 1) {
        ssize_t len = recv(client_fd, buffer + total, CMD_BUFFER_SIZE - 1 - total, 0);
        if (len < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (len == 0) break;
        total += (size_t)len;
        buffer[total] = '\0';
        if (has_complete_json_object(buffer, total)) {
            break;
        }
    }

    if (total > 0) {
        buffer[total] = '\0';
        LOG("Received command (%zu bytes)", total);
        memset(response, 0, sizeof(response));
        parse_and_execute_command(buffer, response, sizeof(response));
        if (response[0]) {
            (void)send_all(client_fd, response, strlen(response));
        }
    }

    free(buffer);
}

static NfqueueVerdict debug_packet_callback(NfqueuePacket* packet, void* user_data) {
    g_packet_count++;
    if (g_packet_count <= 5 || g_packet_count % 200 == 0) {
        LOG("[PACKET #%llu] v%u proto=%u dst_port=%u mark=0x%x outdev=%u len=%u",
            (unsigned long long)g_packet_count,
            packet->ip_version,
            packet->protocol,
            packet->dst_port,
            packet->mark,
            packet->outdev,
            packet->payload_len);
    }
    return dpi_bypass_process_packet(packet, user_data);
}

static void* nfqueue_thread_func(void* arg) {
    (void)arg;
    LOG("=== NFQUEUE THREAD STARTED ===");

    if (dpi_raw_socket_init() < 0) {
        LOG("CRITICAL: Failed to initialize raw socket; bypass will fallback to ACCEPT");
    } else {
        LOG("Raw sockets initialized OK");
    }

    nfqueue_set_callback(debug_packet_callback, NULL);
    int result = nfqueue_start();
    LOG("=== NFQUEUE THREAD STOPPED: result=%d, packets=%llu ===",
        result, (unsigned long long)g_packet_count);

    dpi_raw_socket_cleanup();

    pthread_mutex_lock(&state_lock);
    nfqueue_active = 0;
    pthread_mutex_unlock(&state_lock);
    return NULL;
}

static const char* find_json_value(const char* json, const char* key) {
    const char* p = strstr(json, key);
    if (!p) return NULL;
    p += strlen(key);
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p != ':') return NULL;
    p++;
    while (*p && isspace((unsigned char)*p)) p++;
    return p;
}

#define MAX_WHITELIST_ENTRIES 4096
#define MAX_WHITELIST_LEN 256

static void free_whitelist_entries(char** entries, int count) {
    if (!entries) return;
    for (int i = 0; i < count; i++) {
        free(entries[i]);
    }
    free(entries);
}

static int parse_whitelist_entries(const char* cmd, bool* out_present,
                                   char*** out_entries, int* out_count) {
    *out_present = false;
    *out_entries = NULL;
    *out_count = 0;

    const char* val = find_json_value(cmd, "\"whitelist\"");
    if (!val) return 0;

    *out_present = true;
    if (*val != '[') return -1;

    char** entries = NULL;
    int count = 0;
    int cap = 0;
    const char* p = val + 1;
    bool closed = false;

    while (*p) {
        while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
        if (*p == ']') {
            closed = true;
            break;
        }
        if (*p != '"') {
            free_whitelist_entries(entries, count);
            return -1;
        }
        p++;

        char domain[MAX_WHITELIST_LEN];
        size_t len = 0;
        bool str_closed = false;
        while (*p) {
            if (*p == '"') {
                str_closed = true;
                p++;
                break;
            }
            if (*p == '\\') {
                p++;
                if (*p == '\0') {
                    free_whitelist_entries(entries, count);
                    return -1;
                }
            }
            if (len >= sizeof(domain) - 1) {
                free_whitelist_entries(entries, count);
                return -1;
            }
            domain[len++] = *p++;
        }
        if (!str_closed) {
            free_whitelist_entries(entries, count);
            return -1;
        }
        domain[len] = '\0';

        if (len > 0) {
            if (count >= MAX_WHITELIST_ENTRIES) {
                free_whitelist_entries(entries, count);
                return -1;
            }
            if (count == cap) {
                int new_cap = cap > 0 ? cap * 2 : 64;
                if (new_cap > MAX_WHITELIST_ENTRIES) new_cap = MAX_WHITELIST_ENTRIES;
                char** resized = (char**)realloc(entries, (size_t)new_cap * sizeof(char*));
                if (!resized) {
                    free_whitelist_entries(entries, count);
                    return -1;
                }
                entries = resized;
                cap = new_cap;
            }
            entries[count] = (char*)malloc(len + 1);
            if (!entries[count]) {
                free_whitelist_entries(entries, count);
                return -1;
            }
            memcpy(entries[count], domain, len + 1);
            count++;
        }
    }

    if (!closed) {
        free_whitelist_entries(entries, count);
        return -1;
    }

    *out_entries = entries;
    *out_count = count;
    return 0;
}

static void parse_settings_from_command(const char* cmd, DpiBypassSettings* settings) {
    const char* val;

    if (strstr(cmd, "\"method\":\"SPLIT_REVERSE\"") || strstr(cmd, "\"method\": \"SPLIT_REVERSE\"")) {
        settings->method = BYPASS_SPLIT_REVERSE;
    } else if (strstr(cmd, "\"method\":\"DISORDER_REVERSE\"") || strstr(cmd, "\"method\": \"DISORDER_REVERSE\"")) {
        settings->method = BYPASS_DISORDER_REVERSE;
    } else if (strstr(cmd, "\"method\":\"DISORDER\"") || strstr(cmd, "\"method\": \"DISORDER\"")) {
        settings->method = BYPASS_DISORDER;
    } else if (strstr(cmd, "\"method\":\"GECIT_FAKE\"") || strstr(cmd, "\"method\": \"GECIT_FAKE\"")) {
        settings->method = BYPASS_GECIT_FAKE;
    } else if (strstr(cmd, "\"method\":\"FAKE\"") || strstr(cmd, "\"method\": \"FAKE\"")) {
        settings->method = BYPASS_FAKE;
    } else if (strstr(cmd, "\"method\":\"SPLIT\"") || strstr(cmd, "\"method\": \"SPLIT\"")) {
        settings->method = BYPASS_SPLIT;
    }

    if ((val = find_json_value(cmd, "\"first_packet_size\"")) != NULL) {
        int v = atoi(val);
        if (v > 0 && v <= 64) settings->first_packet_size = (uint16_t)v;
    }
    if ((val = find_json_value(cmd, "\"split_delay\"")) != NULL) {
        int v = atoi(val);
        if (v >= 0 && v <= 10000) settings->split_delay_ms = (uint32_t)v;
    }
    if ((val = find_json_value(cmd, "\"split_count\"")) != NULL) {
        int v = atoi(val);
        if (v > 0 && v <= 32) settings->split_count = (uint8_t)v;
    }
    if ((val = find_json_value(cmd, "\"fake_ttl\"")) != NULL) {
        int v = atoi(val);
        if (v > 0 && v <= 64) settings->fake_ttl = (uint8_t)v;
    }

    if ((val = find_json_value(cmd, "\"desync_https\"")) != NULL) {
        if (strncmp(val, "true", 4) == 0) settings->desync_https = true;
        else if (strncmp(val, "false", 5) == 0) settings->desync_https = false;
    }
    if ((val = find_json_value(cmd, "\"desync_http\"")) != NULL) {
        if (strncmp(val, "true", 4) == 0) settings->desync_http = true;
        else if (strncmp(val, "false", 5) == 0) settings->desync_http = false;
    }
    if ((val = find_json_value(cmd, "\"mix_host_case\"")) != NULL) {
        if (strncmp(val, "true", 4) == 0) settings->mix_host_case = true;
        else if (strncmp(val, "false", 5) == 0) settings->mix_host_case = false;
    }
    if ((val = find_json_value(cmd, "\"block_quic\"")) != NULL) {
        if (strncmp(val, "true", 4) == 0) settings->block_quic = true;
        else if (strncmp(val, "false", 5) == 0) settings->block_quic = false;
    }
}

static int parse_and_execute_command(const char* cmd, char* response, size_t resp_size) {
    if (strstr(cmd, "\"cmd\":\"start\"") || strstr(cmd, "\"cmd\": \"start\"")) {
        pthread_mutex_lock(&state_lock);

        if (nfqueue_active) {
            snprintf(response, resp_size, "{\"status\":\"ok\",\"message\":\"already running\"}");
            pthread_mutex_unlock(&state_lock);
            return 0;
        }

        DpiBypassSettings settings;
        memcpy(&settings, dpi_bypass_get_settings(), sizeof(settings));
        parse_settings_from_command(cmd, &settings);

        bool has_wl = false;
        char** wl_entries = NULL;
        int wl_count = 0;
        if (parse_whitelist_entries(cmd, &has_wl, &wl_entries, &wl_count) < 0) {
            snprintf(response, resp_size, "{\"status\":\"error\",\"message\":\"invalid or oversized whitelist\"}");
            pthread_mutex_unlock(&state_lock);
            return -1;
        }

        if (has_wl && dpi_whitelist_replace((const char* const*)wl_entries, wl_count) < 0) {
            free_whitelist_entries(wl_entries, wl_count);
            snprintf(response, resp_size, "{\"status\":\"error\",\"message\":\"whitelist update failed\"}");
            pthread_mutex_unlock(&state_lock);
            return -1;
        }
        if (has_wl) {
            LOG("Whitelist synchronized: %d entries", wl_count);
        }
        free_whitelist_entries(wl_entries, wl_count);

        dpi_bypass_update_settings(&settings);

        if (setup_iptables(&settings) < 0) {
            snprintf(response, resp_size, "{\"status\":\"error\",\"message\":\"iptables setup failed\"}");
            pthread_mutex_unlock(&state_lock);
            return -1;
        }

        LOG("Initializing NFQUEUE (queue=0)...");
        if (nfqueue_init(0) < 0) {
            LOG("NFQUEUE INIT FAILED: %s", nfqueue_get_error());
            snprintf(response, resp_size, "{\"status\":\"error\",\"message\":\"%s\"}", nfqueue_get_error());
            clear_iptables();
            pthread_mutex_unlock(&state_lock);
            return -1;
        }

        nfqueue_active = 1;
        pthread_mutex_unlock(&state_lock);

        if (pthread_create(&nfqueue_thread, NULL, nfqueue_thread_func, NULL) != 0) {
            nfqueue_cleanup();
            clear_iptables();
            pthread_mutex_lock(&state_lock);
            nfqueue_active = 0;
            pthread_mutex_unlock(&state_lock);
            snprintf(response, resp_size, "{\"status\":\"error\",\"message\":\"thread creation failed\"}");
            return -1;
        }

        LOG("NFQUEUE started");
        snprintf(response, resp_size, "{\"status\":\"ok\",\"running\":true}");

    } else if (strstr(cmd, "\"cmd\":\"stop\"") || strstr(cmd, "\"cmd\": \"stop\"")) {
        pthread_mutex_lock(&state_lock);
        if (!nfqueue_active) {
            clear_iptables();
            snprintf(response, resp_size, "{\"status\":\"ok\",\"message\":\"not running\"}");
            pthread_mutex_unlock(&state_lock);
            return 0;
        }
        pthread_mutex_unlock(&state_lock);

        nfqueue_stop();
        pthread_join(nfqueue_thread, NULL);
        nfqueue_cleanup();
        clear_iptables();

        pthread_mutex_lock(&state_lock);
        nfqueue_active = 0;
        pthread_mutex_unlock(&state_lock);

        LOG("NFQUEUE stopped");
        snprintf(response, resp_size, "{\"status\":\"ok\",\"running\":false}");

    } else if (strstr(cmd, "\"cmd\":\"status\"") || strstr(cmd, "\"cmd\": \"status\"")) {
        pthread_mutex_lock(&state_lock);
        int is_running = nfqueue_active;
        pthread_mutex_unlock(&state_lock);

        DpiBypassStats stats = dpi_bypass_get_stats();
        snprintf(response, resp_size,
                 "{\"status\":\"ok\",\"running\":%s,\"packets\":%llu,\"bypassed\":%llu,\"dropped\":%llu}",
                 is_running ? "true" : "false",
                 (unsigned long long)stats.packets_total,
                 (unsigned long long)stats.packets_bypassed,
                 (unsigned long long)stats.packets_dropped);

    } else if (strstr(cmd, "\"cmd\":\"settings\"") || strstr(cmd, "\"cmd\": \"settings\"")) {
        pthread_mutex_lock(&state_lock);
        DpiBypassSettings prev_settings;
        DpiBypassSettings new_settings;
        memcpy(&prev_settings, dpi_bypass_get_settings(), sizeof(prev_settings));
        memcpy(&new_settings, &prev_settings, sizeof(new_settings));
        parse_settings_from_command(cmd, &new_settings);

        bool has_wl = false;
        char** wl_entries = NULL;
        int wl_count = 0;
        if (parse_whitelist_entries(cmd, &has_wl, &wl_entries, &wl_count) < 0) {
            snprintf(response, resp_size, "{\"status\":\"error\",\"message\":\"invalid or oversized whitelist\"}");
            pthread_mutex_unlock(&state_lock);
            return -1;
        }

        bool fw_changed =
            new_settings.desync_https != prev_settings.desync_https ||
            new_settings.desync_http != prev_settings.desync_http ||
            new_settings.block_quic != prev_settings.block_quic;
        bool need_full_fw_rebuild = fw_changed || g_ipv4_rules_incomplete;

        if (nfqueue_active) {
            if (need_full_fw_rebuild) {
                if (setup_iptables(&new_settings) < 0) {
                    LOG("ERROR: iptables rebuild failed; restoring previous rules");
                    (void)setup_iptables(&prev_settings);
                    free_whitelist_entries(wl_entries, wl_count);
                    snprintf(response, resp_size, "{\"status\":\"error\",\"message\":\"iptables rebuild failed\"}");
                    pthread_mutex_unlock(&state_lock);
                    return -1;
                }
            } else if (g_ipv6_rules_incomplete) {
                retry_ipv6_iptables(&new_settings);
            }
        }

        if (has_wl) {
            if (dpi_whitelist_replace((const char* const*)wl_entries, wl_count) < 0) {
                if (nfqueue_active && need_full_fw_rebuild) {
                    (void)setup_iptables(&prev_settings);
                }
                free_whitelist_entries(wl_entries, wl_count);
                snprintf(response, resp_size, "{\"status\":\"error\",\"message\":\"whitelist update failed\"}");
                pthread_mutex_unlock(&state_lock);
                return -1;
            }
            LOG("Whitelist synchronized: %d entries", wl_count);
        }
        free_whitelist_entries(wl_entries, wl_count);

        dpi_bypass_update_settings(&new_settings);
        pthread_mutex_unlock(&state_lock);

        LOG("Settings updated (method=%d, https=%d, http=%d, quic=%d)",
            new_settings.method, new_settings.desync_https, new_settings.desync_http, new_settings.block_quic);
        snprintf(response, resp_size, "{\"status\":\"ok\"}");

    } else if (strstr(cmd, "\"cmd\":\"whitelist\"") || strstr(cmd, "\"cmd\": \"whitelist\"")) {
        bool has_wl = false;
        char** wl_entries = NULL;
        int wl_count = 0;
        if (parse_whitelist_entries(cmd, &has_wl, &wl_entries, &wl_count) < 0 || !has_wl) {
            free_whitelist_entries(wl_entries, wl_count);
            snprintf(response, resp_size, "{\"status\":\"error\",\"message\":\"invalid or oversized whitelist\"}");
            return -1;
        }
        int rc = dpi_whitelist_replace((const char* const*)wl_entries, wl_count);
        free_whitelist_entries(wl_entries, wl_count);
        if (rc < 0) {
            snprintf(response, resp_size, "{\"status\":\"error\",\"message\":\"whitelist update failed\"}");
            return -1;
        }
        LOG("Whitelist synchronized: %d entries", wl_count);
        snprintf(response, resp_size, "{\"status\":\"ok\"}");

    } else if (strstr(cmd, "\"cmd\":\"ping\"") || strstr(cmd, "\"cmd\": \"ping\"")) {
        snprintf(response, resp_size, "{\"status\":\"ok\",\"pong\":true}");

    } else if (strstr(cmd, "\"cmd\":\"exit\"") || strstr(cmd, "\"cmd\": \"exit\"")) {
        LOG("Exit command received");
        running = 0;
        snprintf(response, resp_size, "{\"status\":\"ok\",\"exiting\":true}");

    } else {
        snprintf(response, resp_size, "{\"status\":\"error\",\"message\":\"unknown command\"}");
        return -1;
    }

    return 0;
}

static bool has_iptables_tool(const char* ipt) {
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "command -v %s >/dev/null 2>&1", ipt);
    return system(cmd) == 0;
}

static void clear_chain(const char* ipt, const char* table, const char* chain) {
    char cmd[256];
    for (int i = 0; i < 5; i++) {
        snprintf(cmd, sizeof(cmd), "%s -t %s -D OUTPUT -j %s 2>/dev/null", ipt, table, chain);
        if (system(cmd) != 0) break;
    }
    snprintf(cmd, sizeof(cmd), "%s -t %s -F %s 2>/dev/null", ipt, table, chain);
    (void)system(cmd);
    snprintf(cmd, sizeof(cmd), "%s -t %s -X %s 2>/dev/null", ipt, table, chain);
    (void)system(cmd);
}

static void clear_family_chains(const char* ipt) {
    clear_chain(ipt, "mangle", "NETRIX_OUT_NEW");
    clear_chain(ipt, "mangle", "NETRIX_OUT");
    clear_chain(ipt, "filter", "NETRIX_QUIC_NEW");
    clear_chain(ipt, "filter", "NETRIX_QUIC");
}

static int add_nfqueue_port_rule(const char* ipt, const char* chain, int port) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd),
             "%s -t mangle -A %s -p tcp --dport %d "
             "-m connbytes --connbytes-dir=original --connbytes-mode=packets --connbytes 1:8 "
             "-j NFQUEUE --queue-num 0 --queue-bypass 2>&1",
             ipt, chain, port);
    if (system(cmd) == 0) {
        return 0;
    }

    LOG("connbytes unavailable for %s port %d; falling back to plain NFQUEUE", ipt, port);
    snprintf(cmd, sizeof(cmd),
             "%s -t mangle -A %s -p tcp --dport %d "
             "-j NFQUEUE --queue-num 0 --queue-bypass 2>&1",
             ipt, chain, port);
    if (system(cmd) == 0) {
        return 0;
    }

    snprintf(cmd, sizeof(cmd),
             "%s -t mangle -A %s -p tcp --dport %d "
             "-j NFQUEUE --queue-num 0 2>&1",
             ipt, chain, port);
    return system(cmd) == 0 ? 0 : -1;
}

static int setup_family_iptables(const char* ipt, bool is_ipv6, const DpiBypassSettings* cfg) {
    if (!has_iptables_tool(ipt)) {
        LOG("%s not found in PATH", ipt);
        return -1;
    }

    char cmd[512];
    int rc = 0;

    // Build replacement mangle/NETRIX_OUT in a staging chain so live rules survive failures.
    clear_chain(ipt, "mangle", "NETRIX_OUT_NEW");
    snprintf(cmd, sizeof(cmd), "%s -t mangle -N NETRIX_OUT_NEW 2>&1", ipt);
    if (system(cmd) != 0) {
        LOG("Failed to create %s mangle/NETRIX_OUT_NEW", ipt);
        return -1;
    }

    // Bypass root-owned daemon raw sockets to prevent feedback loops
    snprintf(cmd, sizeof(cmd),
             "%s -t mangle -A NETRIX_OUT_NEW -m owner --uid-owner 0 -j RETURN 2>&1", ipt);
    (void)system(cmd);

    bool mangle_ok = true;
    if (cfg->desync_https && add_nfqueue_port_rule(ipt, "NETRIX_OUT_NEW", 443) != 0) {
        LOG("Failed to add %s HTTPS NFQUEUE rule", ipt);
        mangle_ok = false;
    }
    if (cfg->desync_http && add_nfqueue_port_rule(ipt, "NETRIX_OUT_NEW", 80) != 0) {
        LOG("Failed to add %s HTTP NFQUEUE rule", ipt);
        mangle_ok = false;
    }

    if (mangle_ok) {
        snprintf(cmd, sizeof(cmd), "%s -t mangle -I OUTPUT 1 -j NETRIX_OUT_NEW 2>&1", ipt);
        if (system(cmd) != 0) {
            LOG("Failed to attach %s mangle/NETRIX_OUT_NEW to OUTPUT", ipt);
            mangle_ok = false;
        }
    }

    if (!mangle_ok) {
        clear_chain(ipt, "mangle", "NETRIX_OUT_NEW");
        return -1;
    }

    // Swap live hook to the populated chain, remove old chain, and rename staging chain.
    clear_chain(ipt, "mangle", "NETRIX_OUT");
    snprintf(cmd, sizeof(cmd), "%s -t mangle -E NETRIX_OUT_NEW NETRIX_OUT 2>&1", ipt);
    if (system(cmd) != 0) {
        LOG("Warning: failed to rename %s mangle/NETRIX_OUT_NEW to NETRIX_OUT", ipt);
        rc = -1;
    }

    // Setup filter/NETRIX_QUIC via staging chain for UDP/443 rejection when block_quic is enabled.
    if (cfg->block_quic) {
        clear_chain(ipt, "filter", "NETRIX_QUIC_NEW");
        snprintf(cmd, sizeof(cmd), "%s -t filter -N NETRIX_QUIC_NEW 2>&1", ipt);
        bool quic_ok = (system(cmd) == 0);
        if (quic_ok) {
            snprintf(cmd, sizeof(cmd),
                     "%s -t filter -A NETRIX_QUIC_NEW -m owner --uid-owner 0 -j RETURN 2>&1", ipt);
            (void)system(cmd);

            snprintf(cmd, sizeof(cmd),
                     "%s -t filter -A NETRIX_QUIC_NEW -p udp --dport 443 -j REJECT --reject-with %s 2>&1",
                     ipt, is_ipv6 ? "icmp6-port-unreachable" : "icmp-port-unreachable");
            if (system(cmd) != 0) {
                snprintf(cmd, sizeof(cmd),
                         "%s -t filter -A NETRIX_QUIC_NEW -p udp --dport 443 -j DROP 2>&1", ipt);
                if (system(cmd) != 0) {
                    quic_ok = false;
                }
            }
        }
        if (quic_ok) {
            snprintf(cmd, sizeof(cmd), "%s -t filter -I OUTPUT 1 -j NETRIX_QUIC_NEW 2>&1", ipt);
            if (system(cmd) != 0) {
                quic_ok = false;
            }
        }
        if (!quic_ok) {
            clear_chain(ipt, "filter", "NETRIX_QUIC_NEW");
            LOG("Warning: failed to stage %s filter/NETRIX_QUIC; keeping previous QUIC rules", ipt);
            rc = -1;
        } else {
            clear_chain(ipt, "filter", "NETRIX_QUIC");
            snprintf(cmd, sizeof(cmd), "%s -t filter -E NETRIX_QUIC_NEW NETRIX_QUIC 2>&1", ipt);
            if (system(cmd) != 0) {
                LOG("Warning: failed to rename %s filter/NETRIX_QUIC_NEW to NETRIX_QUIC", ipt);
                rc = -1;
            }
        }
    } else {
        clear_chain(ipt, "filter", "NETRIX_QUIC_NEW");
        clear_chain(ipt, "filter", "NETRIX_QUIC");
    }

    return rc;
}

static void clear_legacy_iptables_rules(void) {
    // Remove legacy OUTPUT rules written by older Netrix releases
    for (int i = 0; i < 5; i++) {
        (void)system("iptables -D OUTPUT -m owner --uid-owner 0 -j ACCEPT 2>/dev/null");
        (void)system("iptables -D OUTPUT -m mark --mark 0x10DEAD -j ACCEPT 2>/dev/null");
        (void)system("iptables -D OUTPUT -p tcp --dport 443 -j NFQUEUE --queue-num 0 2>/dev/null");
        (void)system("iptables -D OUTPUT -p tcp --dport 443 -j NFQUEUE --queue-num 0 --queue-bypass 2>/dev/null");
        (void)system("iptables -D OUTPUT -p tcp --dport 80 -j NFQUEUE --queue-num 0 2>/dev/null");
        (void)system("iptables -D OUTPUT -p tcp --dport 80 -j NFQUEUE --queue-num 0 --queue-bypass 2>/dev/null");
    }
}

static int setup_iptables(const DpiBypassSettings* cfg) {
    LOG("=== SETTING UP IPTABLES/IP6TABLES (mangle/connbytes + QUIC) ===");
    clear_legacy_iptables_rules();

    if (setup_family_iptables("iptables", false, cfg) < 0) {
        g_ipv4_rules_incomplete = true;
        return -1;
    }
    g_ipv4_rules_incomplete = false;

    if (setup_family_iptables("ip6tables", true, cfg) < 0) {
        g_ipv6_rules_incomplete = true;
        LOG("Warning: ip6tables setup skipped/incomplete; IPv4 rules remain active");
    } else {
        g_ipv6_rules_incomplete = false;
    }

    LOG("=== IPTABLES SETUP COMPLETE ===");
    return 0;
}

static void retry_ipv6_iptables(const DpiBypassSettings* cfg) {
    if (setup_family_iptables("ip6tables", true, cfg) < 0) {
        g_ipv6_rules_incomplete = true;
        LOG("Warning: ip6tables retry still incomplete; keeping existing rules");
    } else {
        g_ipv6_rules_incomplete = false;
        LOG("ip6tables rules repaired on reload");
    }
}

static int clear_iptables(void) {
    LOG("Clearing iptables/ip6tables...");
    g_ipv4_rules_incomplete = false;
    g_ipv6_rules_incomplete = false;
    clear_family_chains("iptables");
    clear_family_chains("ip6tables");
    clear_legacy_iptables_rules();
    return 0;
}

static void write_pid_file(void) {
    FILE* f = fopen(PID_FILE, "w");
    if (f) {
        fprintf(f, "%d", getpid());
        fclose(f);
    }
}

static void cleanup(void) {
    LOG("Cleaning up...");
    pthread_mutex_lock(&state_lock);
    if (nfqueue_active) {
        pthread_mutex_unlock(&state_lock);
        nfqueue_stop();
        pthread_join(nfqueue_thread, NULL);
        nfqueue_cleanup();
    } else {
        pthread_mutex_unlock(&state_lock);
    }

    clear_iptables();

    if (server_socket >= 0) {
        close(server_socket);
        server_socket = -1;
    }
    unlink(SOCKET_PATH);
    unlink(PID_FILE);
}
