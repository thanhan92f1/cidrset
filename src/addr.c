/*
 * Address and prefix parsing, formatting and helpers.
 *
 * SPDX-License-Identifier: MIT
 */
#include "internal.h"

#include <string.h>

static const uint8_t v4mapped_prefix[12] = {0, 0, 0, 0, 0, 0,
                                            0, 0, 0, 0, 0xFF, 0xFF};

unsigned cidr_priv_maxbits(int family)
{
    if (family == CIDR_AF_INET) {
        return 32u;
    }
    if (family == CIDR_AF_INET6) {
        return 128u;
    }
    return 0u;
}

void cidr_priv_mask(uint8_t key[16], unsigned len, unsigned maxbits)
{
    unsigned keep = len < maxbits ? len : maxbits;
    unsigned i = keep / 8u;
    unsigned rem = keep % 8u;

    if (rem != 0u) {
        key[i] = (uint8_t)(key[i] & (0xFFu << (8u - rem)));
        i++;
    }
    for (; i < 16u; i++) {
        key[i] = 0;
    }
}

int cidr_priv_hostbits_clear(const uint8_t key[16], unsigned len,
                             unsigned maxbits)
{
    uint8_t tmp[16];

    memcpy(tmp, key, sizeof tmp);
    cidr_priv_mask(tmp, len, maxbits);
    return memcmp(tmp, key, maxbits / 8u) == 0;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int is_v4mapped(const uint8_t bytes[16])
{
    return memcmp(bytes, v4mapped_prefix, sizeof v4mapped_prefix) == 0;
}

/* Four decimal octets, 1-3 digits each, no leading zeros, nothing else. */
static int parse_v4(const char *s, size_t n, uint8_t out[4])
{
    size_t i = 0;
    int part;

    for (part = 0; part < 4; part++) {
        size_t start;
        unsigned v = 0;

        if (part > 0) {
            if (i >= n || s[i] != '.') {
                return -1;
            }
            i++;
        }
        start = i;
        while (i < n && s[i] >= '0' && s[i] <= '9') {
            if (i - start >= 3u) {
                return -1;
            }
            v = v * 10u + (unsigned)(s[i] - '0');
            i++;
        }
        if (i == start) {
            return -1;
        }
        if (i - start > 1u && s[start] == '0') {
            return -1; /* leading zero: ambiguous (octal in inet_aton) */
        }
        if (v > 255u) {
            return -1;
        }
        out[part] = (uint8_t)v;
    }
    return (i == n) ? 0 : -1;
}

/* RFC 4291 section 2.2 text forms. */
static int parse_v6(const char *s, size_t n, uint8_t out[16])
{
    unsigned groups[8] = {0};
    unsigned full[8] = {0};
    int ng = 0;
    int dc = -1; /* index in groups[] where "::" was seen */
    int head;
    int tail;
    int k;
    size_t i = 0;

    if (n < 2u) {
        return -1;
    }
    if (s[0] == ':') {
        if (s[1] != ':') {
            return -1;
        }
        dc = 0;
        i = 2;
    }
    while (i < n) {
        size_t j = i;
        int has_dot = 0;

        while (j < n && s[j] != ':') {
            if (s[j] == '.') {
                has_dot = 1;
            }
            j++;
        }
        if (has_dot) {
            uint8_t v4[4];

            /* Embedded IPv4 is only allowed as the final 32 bits. */
            if (j != n || ng > 6 || parse_v4(s + i, j - i, v4) != 0) {
                return -1;
            }
            groups[ng++] = ((unsigned)v4[0] << 8) | v4[1];
            groups[ng++] = ((unsigned)v4[2] << 8) | v4[3];
            break;
        }
        if (j == i || j - i > 4u || ng >= 8) {
            return -1;
        }
        {
            unsigned v = 0;
            size_t m;

            for (m = i; m < j; m++) {
                int h = hexval(s[m]);
                if (h < 0) {
                    return -1;
                }
                v = (v << 4) | (unsigned)h;
            }
            groups[ng++] = v;
        }
        i = j;
        if (i == n) {
            break;
        }
        i++; /* skip ':' */
        if (i == n) {
            return -1; /* trailing single colon */
        }
        if (s[i] == ':') {
            if (dc >= 0) {
                return -1; /* second "::" */
            }
            dc = ng;
            i++;
        }
    }

    if (dc >= 0) {
        if (ng > 7) {
            return -1; /* "::" must stand for at least one group */
        }
        head = dc;
        tail = ng - dc;
    } else {
        if (ng != 8) {
            return -1;
        }
        head = ng;
        tail = 0;
    }
    for (k = 0; k < head; k++) {
        full[k] = groups[k];
    }
    for (k = 0; k < tail; k++) {
        full[8 - tail + k] = groups[head + k];
    }
    for (k = 0; k < 8; k++) {
        out[2 * k] = (uint8_t)(full[k] >> 8);
        out[2 * k + 1] = (uint8_t)(full[k] & 0xFFu);
    }
    return 0;
}

int cidr_addr_unmap(cidr_addr *addr)
{
    if (addr == NULL || addr->family != CIDR_AF_INET6 ||
        !is_v4mapped(addr->bytes)) {
        return 0;
    }
    memmove(addr->bytes, addr->bytes + 12, 4);
    memset(addr->bytes + 4, 0, 12);
    addr->family = CIDR_AF_INET;
    return 1;
}

int cidr_addr_parse(const char *s, size_t n, cidr_addr *out, unsigned flags)
{
    cidr_addr a;
    size_t i;
    int has_colon = 0;

    if (s == NULL || out == NULL) {
        return CIDR_ERR_INVALID;
    }
    memset(&a, 0, sizeof a);
    for (i = 0; i < n; i++) {
        if (s[i] == ':') {
            has_colon = 1;
            break;
        }
    }
    if (has_colon) {
        if (parse_v6(s, n, a.bytes) != 0) {
            return CIDR_ERR_SYNTAX;
        }
        a.family = CIDR_AF_INET6;
        if ((flags & CIDR_PARSE_V4MAPPED) != 0u) {
            (void)cidr_addr_unmap(&a);
        }
    } else {
        if (parse_v4(s, n, a.bytes) != 0) {
            return CIDR_ERR_SYNTAX;
        }
        a.family = CIDR_AF_INET;
    }
    *out = a;
    return CIDR_OK;
}

int cidr_prefix_parse(const char *s, size_t n, cidr_prefix *out,
                      unsigned flags)
{
    cidr_prefix p;
    size_t slash = n;
    size_t i;
    unsigned len;
    unsigned maxbits;
    int rc;

    if (s == NULL || out == NULL) {
        return CIDR_ERR_INVALID;
    }
    for (i = 0; i < n; i++) {
        if (s[i] == '/') {
            slash = i;
            break;
        }
    }
    memset(&p, 0, sizeof p);
    rc = cidr_addr_parse(s, slash, &p.addr, flags & ~CIDR_PARSE_V4MAPPED);
    if (rc != CIDR_OK) {
        return rc;
    }
    maxbits = cidr_priv_maxbits(p.addr.family);
    if (slash == n) {
        if ((flags & CIDR_PARSE_NO_BARE) != 0u) {
            return CIDR_ERR_SYNTAX;
        }
        len = maxbits;
    } else {
        size_t start = slash + 1;

        if (start == n) {
            return CIDR_ERR_SYNTAX;
        }
        len = 0;
        for (i = start; i < n; i++) {
            if (s[i] < '0' || s[i] > '9' || i - start >= 3u) {
                return CIDR_ERR_SYNTAX;
            }
            len = len * 10u + (unsigned)(s[i] - '0');
        }
        if (n - start > 1u && s[start] == '0') {
            return CIDR_ERR_SYNTAX;
        }
        if (len > maxbits) {
            return CIDR_ERR_SYNTAX;
        }
    }
    if ((flags & CIDR_PARSE_V4MAPPED) != 0u &&
        p.addr.family == CIDR_AF_INET6 && len >= 96u &&
        is_v4mapped(p.addr.bytes)) {
        (void)cidr_addr_unmap(&p.addr);
        len -= 96u;
        maxbits = 32u;
    }
    if (!cidr_priv_hostbits_clear(p.addr.bytes, len, maxbits) &&
        (flags & CIDR_PARSE_LENIENT) == 0u) {
        return CIDR_ERR_HOSTBITS;
    }
    cidr_priv_mask(p.addr.bytes, len, maxbits);
    p.len = (uint8_t)len;
    *out = p;
    return CIDR_OK;
}

static size_t put_str(char *p, const char *s)
{
    size_t n = 0;

    while (s[n] != '\0') {
        p[n] = s[n];
        n++;
    }
    return n;
}

static size_t put_dec(char *p, unsigned v)
{
    char tmp[10];
    size_t n = 0;
    size_t k = 0;

    do {
        tmp[n++] = (char)('0' + (int)(v % 10u));
        v /= 10u;
    } while (v != 0u);
    while (n > 0u) {
        p[k++] = tmp[--n];
    }
    return k;
}

static size_t put_hex16(char *p, unsigned v)
{
    static const char digits[] = "0123456789abcdef";
    size_t n = 0;
    int started = 0;
    int shift;

    for (shift = 12; shift >= 0; shift -= 4) {
        unsigned d = (v >> (unsigned)shift) & 0xFu;
        if (d != 0u || started || shift == 0) {
            p[n++] = digits[d];
            started = 1;
        }
    }
    return n;
}

static size_t format_v4(const uint8_t *b, char *p)
{
    size_t n = 0;
    int i;

    for (i = 0; i < 4; i++) {
        if (i > 0) {
            p[n++] = '.';
        }
        n += put_dec(p + n, b[i]);
    }
    return n;
}

/* RFC 5952: lowercase, no leading zeros, the longest run (first on a tie) of
 * two or more zero groups replaced by "::", IPv4-mapped in dotted form. */
static size_t format_v6(const uint8_t *b, char *p)
{
    unsigned g[8];
    int best_start = -1;
    int best_len = 0;
    int i;
    size_t n = 0;

    if (is_v4mapped(b)) {
        n = put_str(p, "::ffff:");
        return n + format_v4(b + 12, p + n);
    }
    for (i = 0; i < 8; i++) {
        g[i] = ((unsigned)b[2 * i] << 8) | b[2 * i + 1];
    }
    i = 0;
    while (i < 8) {
        if (g[i] == 0u) {
            int j = i;
            while (j < 8 && g[j] == 0u) {
                j++;
            }
            if (j - i > best_len) {
                best_start = i;
                best_len = j - i;
            }
            i = j;
        } else {
            i++;
        }
    }
    if (best_len < 2) {
        best_start = -1;
        best_len = 0;
    }
    i = 0;
    while (i < 8) {
        if (i == best_start) {
            p[n++] = ':';
            p[n++] = ':';
            i += best_len;
            continue;
        }
        if (i > 0 && i != best_start + best_len) {
            p[n++] = ':';
        }
        n += put_hex16(p + n, g[i]);
        i++;
    }
    return n;
}

static size_t copy_out(const char *tmp, size_t n, char *buf, size_t size)
{
    if (n + 1u > size) {
        if (size > 0u) {
            buf[0] = '\0';
        }
        return 0;
    }
    memcpy(buf, tmp, n);
    buf[n] = '\0';
    return n;
}

size_t cidr_addr_format(const cidr_addr *addr, char *buf, size_t size)
{
    char tmp[CIDR_ADDR_STRLEN];
    size_t n;

    if (buf == NULL) {
        return 0;
    }
    if (addr == NULL) {
        n = 0;
    } else if (addr->family == CIDR_AF_INET) {
        n = format_v4(addr->bytes, tmp);
    } else if (addr->family == CIDR_AF_INET6) {
        n = format_v6(addr->bytes, tmp);
    } else {
        n = 0;
    }
    if (n == 0u) {
        if (size > 0u) {
            buf[0] = '\0';
        }
        return 0;
    }
    return copy_out(tmp, n, buf, size);
}

size_t cidr_prefix_format(const cidr_prefix *prefix, char *buf, size_t size)
{
    char tmp[CIDR_PREFIX_STRLEN];
    size_t n;
    unsigned maxbits;

    if (buf == NULL) {
        return 0;
    }
    maxbits = prefix != NULL ? cidr_priv_maxbits(prefix->addr.family) : 0u;
    if (maxbits == 0u || prefix->len > maxbits) {
        if (size > 0u) {
            buf[0] = '\0';
        }
        return 0;
    }
    n = cidr_addr_format(&prefix->addr, tmp, sizeof tmp);
    tmp[n++] = '/';
    n += put_dec(tmp + n, prefix->len);
    return copy_out(tmp, n, buf, size);
}

int cidr_prefix_init(cidr_prefix *out, const cidr_addr *addr, unsigned len)
{
    cidr_prefix p;
    unsigned maxbits;

    if (out == NULL || addr == NULL) {
        return CIDR_ERR_INVALID;
    }
    maxbits = cidr_priv_maxbits(addr->family);
    if (maxbits == 0u || len > maxbits) {
        return CIDR_ERR_INVALID;
    }
    memset(&p, 0, sizeof p);
    p.addr = *addr;
    cidr_priv_mask(p.addr.bytes, len, maxbits);
    p.len = (uint8_t)len;
    *out = p;
    return CIDR_OK;
}

int cidr_prefix_contains(const cidr_prefix *prefix, const cidr_addr *addr)
{
    unsigned maxbits;
    unsigned full;
    unsigned rem;

    if (prefix == NULL || addr == NULL ||
        prefix->addr.family != addr->family) {
        return 0;
    }
    maxbits = cidr_priv_maxbits(addr->family);
    if (maxbits == 0u || prefix->len > maxbits) {
        return 0;
    }
    full = prefix->len / 8u;
    rem = prefix->len % 8u;
    if (memcmp(prefix->addr.bytes, addr->bytes, full) != 0) {
        return 0;
    }
    if (rem != 0u) {
        unsigned mask = (0xFFu << (8u - rem)) & 0xFFu;
        if (((unsigned)prefix->addr.bytes[full] & mask) !=
            ((unsigned)addr->bytes[full] & mask)) {
            return 0;
        }
    }
    return 1;
}

const char *cidr_strerror(int code)
{
    switch (code) {
    case CIDR_OK:
        return "success";
    case CIDR_REPLACED:
        return "existing prefix replaced";
    case CIDR_ERR_SYNTAX:
        return "invalid address or prefix syntax";
    case CIDR_ERR_HOSTBITS:
        return "host bits set after prefix length";
    case CIDR_ERR_NOMEM:
        return "out of memory";
    case CIDR_ERR_NOTFOUND:
        return "prefix not found";
    case CIDR_ERR_INVALID:
        return "invalid argument";
    default:
        return "unknown error";
    }
}

const char *cidr_version(void)
{
    return CIDRSET_VERSION_STRING;
}
