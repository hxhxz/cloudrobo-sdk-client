/*
 * Single-source DeviceID implementation (zero external library dependencies).
 * Shared by libdeviceid.a, collect_deviceid, and deviceid-helper.
 */
#include "deviceid.h"

#include <ctype.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- Minimal FIPS 180-4 SHA-256 ---------------- */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} sha256_ctx_t;

static const uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

static void sha256_transform(sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; ++i) {
        m[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) | ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K256[i] + m[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t out[32]) {
    size_t i = ctx->datalen;
    ctx->data[i++] = 0x80;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0x00;
    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    for (int j = 7; j >= 0; --j) {
        ctx->data[63 - j] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xffu);
    }
    sha256_transform(ctx, ctx->data);
    for (int j = 0; j < 8; ++j) {
        out[j * 4]     = (uint8_t)((ctx->state[j] >> 24) & 0xffu);
        out[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xffu);
        out[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8) & 0xffu);
        out[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xffu);
    }
}

/* ---------------- Factor Collection Helpers ---------------- */

static int read_trimmed_file(const char *path, char *buf, size_t buf_len) {
    FILE *fp = fopen(path, "r");
    if (!fp) return 0;
    size_t n = fread(buf, 1, buf_len - 1, fp);
    fclose(fp);
    buf[n] = '\0';

    /* Trim leading/trailing whitespace and normalize to lowercase */
    char *start = buf;
    while (*start && isspace((unsigned char)*start)) start++;
    size_t len = strlen(start);
    while (len > 0 && isspace((unsigned char)start[len - 1])) {
        start[--len] = '\0';
    }
    if (len == 0) return 0;
    if (start != buf) memmove(buf, start, len + 1);
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (char)tolower((unsigned char)buf[i]);
    }
    /* Filter common placeholder DMI strings */
    if (strcmp(buf, "none") == 0 || strcmp(buf, "unknown") == 0 ||
        strcmp(buf, "to be filled by o.e.m.") == 0 ||
        strcmp(buf, "default string") == 0) {
        return 0;
    }
    return 1;
}

static int read_first_disk_serial(char *buf, size_t buf_len) {
    DIR *dir = opendir("/sys/block");
    if (!dir) return 0;
    struct dirent *ent;
    char best_name[128] = {0};
    char candidate[256] = {0};
    char path[384];

    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (strncmp(ent->d_name, "loop", 4) == 0 || strncmp(ent->d_name, "ram", 3) == 0) continue;
        snprintf(path, sizeof(path), "/sys/block/%s/device/serial", ent->d_name);
        char val[256];
        if (read_trimmed_file(path, val, sizeof(val))) {
            if (best_name[0] == '\0' || strcmp(ent->d_name, best_name) < 0) {
                snprintf(best_name, sizeof(best_name), "%s", ent->d_name);
                snprintf(candidate, sizeof(candidate), "%s", val);
            }
        }
    }
    closedir(dir);
    if (candidate[0] == '\0') return 0;
    snprintf(buf, buf_len, "%s", candidate);
    return 1;
}

static int read_first_mac(char *buf, size_t buf_len) {
    DIR *dir = opendir("/sys/class/net");
    if (!dir) return 0;
    struct dirent *ent;
    char best_if[128] = {0};
    char candidate[64] = {0};
    char path[384];

    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] == '.' || strcmp(ent->d_name, "lo") == 0) continue;
        snprintf(path, sizeof(path), "/sys/class/net/%s/address", ent->d_name);
        char val[64];
        if (read_trimmed_file(path, val, sizeof(val))) {
            if (strcmp(val, "00:00:00:00:00:00") == 0) continue;
            if (best_if[0] == '\0' || strcmp(ent->d_name, best_if) < 0) {
                snprintf(best_if, sizeof(best_if), "%s", ent->d_name);
                snprintf(candidate, sizeof(candidate), "%s", val);
            }
        }
    }
    closedir(dir);
    if (candidate[0] == '\0') return 0;
    snprintf(buf, buf_len, "%s", candidate);
    return 1;
}

static int read_cpu_model(char *buf, size_t buf_len) {
    FILE *fp = fopen("/proc/cpuinfo", "r");
    if (!fp) return 0;
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "model name", 10) == 0 || strncmp(line, "Hardware", 8) == 0) {
            char *colon = strchr(line, ':');
            if (!colon) continue;
            colon++;
            while (*colon && isspace((unsigned char)*colon)) colon++;
            size_t len = strlen(colon);
            while (len > 0 && isspace((unsigned char)colon[len - 1])) colon[--len] = '\0';
            if (len > 0) {
                snprintf(buf, buf_len, "%s", colon);
                for (size_t i = 0; buf[i]; ++i) buf[i] = (char)tolower((unsigned char)buf[i]);
                found = 1;
                break;
            }
        }
    }
    fclose(fp);
    return found;
}

static void feed_factor(sha256_ctx_t *ctx, const char *key, const char *val) {
    sha256_update(ctx, (const uint8_t *)key, strlen(key));
    sha256_update(ctx, (const uint8_t *)"=", 1);
    sha256_update(ctx, (const uint8_t *)val, strlen(val));
    sha256_update(ctx, (const uint8_t *)"\n", 1);
}

int deviceid_collect(deviceid_report_t *out_report) {
    if (!out_report) return DEVICEID_ERR_INVALID_ARG;
    memset(out_report, 0, sizeof(*out_report));

    char product_uuid[256] = {0};
    char board_serial[256] = {0};
    char product_serial[256] = {0};
    char disk_serial[256] = {0};
    char mac_addr[128] = {0};
    char cpu_model[256] = {0};

    out_report->has_product_uuid = read_trimmed_file("/sys/class/dmi/id/product_uuid", product_uuid, sizeof(product_uuid));
    out_report->has_board_serial = read_trimmed_file("/sys/class/dmi/id/board_serial", board_serial, sizeof(board_serial));
    out_report->has_product_serial = read_trimmed_file("/sys/class/dmi/id/product_serial", product_serial, sizeof(product_serial));
    out_report->has_disk_serial = read_first_disk_serial(disk_serial, sizeof(disk_serial));
    out_report->has_mac = read_first_mac(mac_addr, sizeof(mac_addr));
    out_report->has_cpu_info = read_cpu_model(cpu_model, sizeof(cpu_model));

    /*
     * Hard-fail rule (§6.4): if NONE of the hardware-unique factors are readable,
     * refuse to emit a degraded DeviceID (exit code 2). CPU info is weak entropy on x86
     * and does NOT count toward hardware uniqueness.
     */
    int unique_count = out_report->has_product_uuid +
                       out_report->has_board_serial +
                       out_report->has_product_serial +
                       out_report->has_disk_serial;
    if (unique_count == 0) {
        return DEVICEID_ERR_NO_UNIQUE_HW;
    }

    sha256_ctx_t ctx;
    sha256_init(&ctx);
    feed_factor(&ctx, "v", "1");
    feed_factor(&ctx, "product_uuid", out_report->has_product_uuid ? product_uuid : "");
    feed_factor(&ctx, "board_serial", out_report->has_board_serial ? board_serial : "");
    feed_factor(&ctx, "product_serial", out_report->has_product_serial ? product_serial : "");
    feed_factor(&ctx, "disk_serial", out_report->has_disk_serial ? disk_serial : "");
    feed_factor(&ctx, "mac", out_report->has_mac ? mac_addr : "");
    feed_factor(&ctx, "cpu", out_report->has_cpu_info ? cpu_model : "");

    uint8_t digest[32];
    sha256_final(&ctx, digest);

    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out_report->device_id_hex[i * 2]     = hex[(digest[i] >> 4) & 0x0fu];
        out_report->device_id_hex[i * 2 + 1] = hex[digest[i] & 0x0fu];
    }
    out_report->device_id_hex[64] = '\0';
    return DEVICEID_OK;
}
