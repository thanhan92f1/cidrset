/*
 * libFuzzer target: parsers must never crash, and anything they accept must
 * format to text that parses back to the same value. Accepted prefixes are
 * also pushed through a set.
 *
 * SPDX-License-Identifier: MIT
 */
#include <cidrset/cidrset.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void check_addr(const char *s, size_t n, unsigned flags)
{
    cidr_addr a;
    cidr_addr b;
    char buf[CIDR_ADDR_STRLEN];
    size_t len;

    if (cidr_addr_parse(s, n, &a, flags) != CIDR_OK) {
        return;
    }
    len = cidr_addr_format(&a, buf, sizeof buf);
    if (len == 0u || len != strlen(buf)) {
        abort();
    }
    if (cidr_addr_parse(buf, len, &b, 0) != CIDR_OK ||
        memcmp(&a, &b, sizeof a) != 0) {
        abort();
    }
}

static void check_prefix(const char *s, size_t n, unsigned flags)
{
    cidr_prefix p;
    cidr_prefix q;
    cidr_prefix m;
    char buf[CIDR_PREFIX_STRLEN];
    size_t len;
    cidr_set *set;
    uintptr_t v = 0;

    if (cidr_prefix_parse(s, n, &p, flags) != CIDR_OK) {
        return;
    }
    len = cidr_prefix_format(&p, buf, sizeof buf);
    if (len == 0u || len != strlen(buf)) {
        abort();
    }
    if (cidr_prefix_parse(buf, len, &q, CIDR_PARSE_NO_BARE) != CIDR_OK ||
        memcmp(&p, &q, sizeof p) != 0) {
        abort();
    }
    if (!cidr_prefix_contains(&p, &p.addr)) {
        abort();
    }

    set = cidr_set_new();
    if (set == NULL) {
        return;
    }
    if (cidr_set_insert(set, &p, 7) != CIDR_OK ||
        cidr_set_lookup(set, &p.addr, &m, &v) != 1 ||
        memcmp(&m, &p, sizeof m) != 0 || v != 7u ||
        cidr_set_remove(set, &p, NULL) != CIDR_OK ||
        cidr_set_count(set) != 0u) {
        abort();
    }
    cidr_set_free(set);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const char *s = (const char *)data;
    unsigned flags;

    for (flags = 0; flags < 8u; flags++) {
        check_addr(s, size, flags);
        check_prefix(s, size, flags);
    }
    return 0;
}
