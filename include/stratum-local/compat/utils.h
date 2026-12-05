#ifndef STRATUM_LOCAL_COMPAT_UTILS_H
#define STRATUM_LOCAL_COMPAT_UTILS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <ctype.h>
#ifdef __cplusplus
extern "C" {
#endif

void sha256_bin(const uint8_t *data, size_t data_len, uint8_t dest[32]);

static inline int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline int hex_decode_byte(const char *hex) {
    if (!hex[0] || !hex[1]) return -1;
    int v0 = hex_nibble(hex[0]);
    int v1 = hex_nibble(hex[1]);
    if (v0 < 0 || v1 < 0) return -1;
    return (v0 << 4) | v1;
}

static inline size_t hex2bin(const char *hex, uint8_t *bin, size_t bin_len) {
    if (hex == NULL || bin == NULL) return 0;
    size_t len = 0;
    while (len < bin_len && *hex != '\0') {
        int byte = hex_decode_byte(hex);
        if (byte < 0) return 0;
        bin[len++] = (uint8_t)byte;
        hex += 2;
    }
    return len;
}

static inline size_t bin2hex(const uint8_t *buf, size_t buflen, char *hex, size_t hexlen) {
    static const char hex_table[] = "0123456789abcdef";
    if (hexlen <= buflen * 2) return 0;
    for (size_t i = 0; i < buflen; i++) {
        hex[2 * i] = hex_table[buf[i] >> 4];
        hex[2 * i + 1] = hex_table[buf[i] & 0x0F];
    }
    hex[2 * buflen] = '\0';
    return 2 * buflen;
}

#ifdef __cplusplus
}
#endif

#endif // STRATUM_LOCAL_COMPAT_UTILS_H
