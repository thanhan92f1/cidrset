/*
 * Trie operation tests.
 *
 * SPDX-License-Identifier: MIT
 */
#include "check.h"

#include <cidrset/cidrset.h>

#include <stdlib.h>
#include <string.h>

static cidr_prefix P(const char *s)
{
    cidr_prefix p;

    if (cidr_prefix_parse(s, strlen(s), &p, 0) != CIDR_OK) {
        fprintf(stderr, "bad prefix in test: %s\n", s);
        exit(2);
    }
    return p;
}

static cidr_addr A(const char *s)
{
    cidr_addr a;

    if (cidr_addr_parse(s, strlen(s), &a, 0) != CIDR_OK) {
        fprintf(stderr, "bad address in test: %s\n", s);
        exit(2);
    }
    return a;
}

static int insert(cidr_set *set, const char *prefix, uintptr_t value)
{
    cidr_prefix p = P(prefix);
    return cidr_set_insert(set, &p, value);
}

static int remove_prefix(cidr_set *set, const char *prefix, uintptr_t *value)
{
    cidr_prefix p = P(prefix);
    return cidr_set_remove(set, &p, value);
}

/* want == NULL means "no match expected". */
static void expect_lookup(const cidr_set *set, const char *addr,
                          const char *want, uintptr_t want_value, int line)
{
    cidr_addr a = A(addr);
    cidr_prefix m;
    uintptr_t v = 0;
    char buf[CIDR_PREFIX_STRLEN];
    int rc = cidr_set_lookup(set, &a, &m, &v);

    if (want == NULL) {
        if (rc != 0) {
            fprintf(stderr, "lookup %s: unexpected match\n", addr);
        }
        check_at(rc == 0, "lookup: no match", __FILE__, line);
        check_at(cidr_set_contains(set, &a) == 0, "contains == 0", __FILE__,
                 line);
        return;
    }
    check_at(rc == 1, "lookup: match", __FILE__, line);
    if (rc != 1) {
        fprintf(stderr, "lookup %s: no match, want %s\n", addr, want);
        return;
    }
    (void)cidr_prefix_format(&m, buf, sizeof buf);
    if (strcmp(buf, want) != 0 || v != want_value) {
        fprintf(stderr, "lookup %s: got %s=%lu, want %s=%lu\n", addr, buf,
                (unsigned long)v, want, (unsigned long)want_value);
    }
    check_at(strcmp(buf, want) == 0, "lookup: matched prefix", __FILE__,
             line);
    check_at(v == want_value, "lookup: value", __FILE__, line);
    check_at(cidr_set_contains(set, &a) == 1, "contains == 1", __FILE__,
             line);
}

#define EXPECT(set, addr, want, value)                                        \
    expect_lookup((set), (addr), (want), (uintptr_t)(value), __LINE__)

static void test_empty(void)
{
    cidr_set *set = cidr_set_new();
    cidr_addr a = A("192.0.2.1");
    uintptr_t v = 0;
    cidr_prefix p = P("192.0.2.0/24");

    CHECK(set != NULL);
    CHECK(cidr_set_count(set) == 0u);
    CHECK(cidr_set_lookup(set, &a, NULL, NULL) == 0);
    CHECK(cidr_set_get(set, &p, &v) == CIDR_ERR_NOTFOUND);
    CHECK(cidr_set_remove(set, &p, &v) == CIDR_ERR_NOTFOUND);
    EXPECT(set, "2001:db8::1", NULL, 0);
    cidr_set_free(set);
    cidr_set_free(NULL);
}

static void test_nested_ipv4(void)
{
    cidr_set *set = cidr_set_new();
    uintptr_t v = 0;

    CHECK(insert(set, "192.0.0.0/8", 1) == CIDR_OK);
    CHECK(insert(set, "192.0.2.0/24", 2) == CIDR_OK);
    CHECK(insert(set, "192.0.2.128/25", 3) == CIDR_OK);
    CHECK(insert(set, "192.0.2.129/32", 4) == CIDR_OK);
    CHECK(insert(set, "198.51.100.0/24", 5) == CIDR_OK);
    CHECK(cidr_set_count(set) == 5u);

    EXPECT(set, "192.0.2.129", "192.0.2.129/32", 4);
    EXPECT(set, "192.0.2.130", "192.0.2.128/25", 3);
    EXPECT(set, "192.0.2.255", "192.0.2.128/25", 3);
    EXPECT(set, "192.0.2.127", "192.0.2.0/24", 2);
    EXPECT(set, "192.0.2.0", "192.0.2.0/24", 2);
    EXPECT(set, "192.0.3.0", "192.0.0.0/8", 1);
    EXPECT(set, "192.255.255.255", "192.0.0.0/8", 1);
    EXPECT(set, "198.51.100.7", "198.51.100.0/24", 5);
    EXPECT(set, "198.51.101.7", NULL, 0);
    EXPECT(set, "193.0.0.0", NULL, 0);
    EXPECT(set, "191.255.255.255", NULL, 0);
    EXPECT(set, "::ffff:192.0.2.129", NULL, 0); /* no implicit unmapping */

    /* Replacing keeps the count. */
    CHECK(insert(set, "192.0.2.0/24", 20) == CIDR_REPLACED);
    CHECK(cidr_set_count(set) == 5u);
    EXPECT(set, "192.0.2.1", "192.0.2.0/24", 20);

    /* Exact get does not do prefix matching. */
    {
        cidr_prefix p = P("192.0.2.0/25");
        CHECK(cidr_set_get(set, &p, &v) == CIDR_ERR_NOTFOUND);
        p = P("192.0.2.128/25");
        CHECK(cidr_set_get(set, &p, &v) == CIDR_OK);
        CHECK(v == 3u);
    }

    /* Removing the middle of a chain re-exposes the covering prefix. */
    CHECK(remove_prefix(set, "192.0.2.128/25", &v) == CIDR_OK);
    CHECK(v == 3u);
    CHECK(remove_prefix(set, "192.0.2.128/25", &v) == CIDR_ERR_NOTFOUND);
    EXPECT(set, "192.0.2.130", "192.0.2.0/24", 20);
    EXPECT(set, "192.0.2.129", "192.0.2.129/32", 4);
    CHECK(remove_prefix(set, "192.0.0.0/8", NULL) == CIDR_OK);
    EXPECT(set, "192.0.3.0", NULL, 0);
    CHECK(cidr_set_count(set) == 3u);
    cidr_set_free(set);
}

static void test_insert_orders(void)
{
    /* Ancestor inserted after its descendants (new node above a subtree). */
    cidr_set *set = cidr_set_new();

    CHECK(insert(set, "192.0.2.128/25", 1) == CIDR_OK);
    CHECK(insert(set, "192.0.2.64/26", 2) == CIDR_OK);
    CHECK(insert(set, "192.0.2.0/24", 3) == CIDR_OK);
    CHECK(insert(set, "0.0.0.0/0", 4) == CIDR_OK);
    EXPECT(set, "192.0.2.200", "192.0.2.128/25", 1);
    EXPECT(set, "192.0.2.65", "192.0.2.64/26", 2);
    EXPECT(set, "192.0.2.1", "192.0.2.0/24", 3);
    EXPECT(set, "203.0.113.9", "0.0.0.0/0", 4);
    EXPECT(set, "2001:db8::1", NULL, 0); /* families are separate */
    cidr_set_free(set);
}

static void test_glue_nodes(void)
{
    cidr_set *set = cidr_set_new();
    size_t base = cidr_set_memory(set);
    size_t two;

    /* Two siblings create a branching node at /24 that holds no value. */
    CHECK(insert(set, "192.0.2.0/25", 1) == CIDR_OK);
    CHECK(insert(set, "192.0.2.128/25", 2) == CIDR_OK);
    two = cidr_set_memory(set);
    CHECK(two > base);
    CHECK(remove_prefix(set, "192.0.2.0/24", NULL) == CIDR_ERR_NOTFOUND);
    EXPECT(set, "192.0.3.1", NULL, 0);

    /* Inserting the branching prefix reuses the node. */
    CHECK(insert(set, "192.0.2.0/24", 3) == CIDR_OK);
    CHECK(cidr_set_memory(set) == two);
    CHECK(cidr_set_count(set) == 3u);
    EXPECT(set, "192.0.2.1", "192.0.2.0/25", 1);

    /* Removing it turns it back into a branching node. */
    CHECK(remove_prefix(set, "192.0.2.0/24", NULL) == CIDR_OK);
    CHECK(cidr_set_memory(set) == two);
    EXPECT(set, "192.0.2.129", "192.0.2.128/25", 2);

    /* Removing a sibling splices out the now useless branching node. */
    CHECK(remove_prefix(set, "192.0.2.0/25", NULL) == CIDR_OK);
    CHECK(cidr_set_memory(set) < two);
    EXPECT(set, "192.0.2.129", "192.0.2.128/25", 2);
    CHECK(remove_prefix(set, "192.0.2.128/25", NULL) == CIDR_OK);
    CHECK(cidr_set_memory(set) == base);
    CHECK(cidr_set_count(set) == 0u);
    cidr_set_free(set);
}

static void test_ipv6(void)
{
    cidr_set *set = cidr_set_new();

    CHECK(insert(set, "2001:db8::/32", 1) == CIDR_OK);
    CHECK(insert(set, "2001:db8:1::/48", 2) == CIDR_OK);
    CHECK(insert(set, "2001:db8:1:2::/64", 3) == CIDR_OK);
    CHECK(insert(set, "2001:db8:1:2::1/128", 4) == CIDR_OK);
    CHECK(insert(set, "::/0", 5) == CIDR_OK);
    CHECK(insert(set, "::ffff:192.0.2.0/120", 6) == CIDR_OK);
    EXPECT(set, "2001:db8:1:2::1", "2001:db8:1:2::1/128", 4);
    EXPECT(set, "2001:db8:1:2::2", "2001:db8:1:2::/64", 3);
    EXPECT(set, "2001:db8:1:3::", "2001:db8:1::/48", 2);
    EXPECT(set, "2001:db8:ffff::", "2001:db8::/32", 1);
    EXPECT(set, "2001:db9::", "::/0", 5);
    EXPECT(set, "::ffff:192.0.2.7", "::ffff:192.0.2.0/120", 6);
    EXPECT(set, "192.0.2.7", NULL, 0);
    CHECK(remove_prefix(set, "::/0", NULL) == CIDR_OK);
    EXPECT(set, "2001:db9::", NULL, 0);
    cidr_set_free(set);
}

static void test_host_routes_and_defaults(void)
{
    cidr_set *set = cidr_set_new();

    CHECK(insert(set, "0.0.0.0/0", 1) == CIDR_OK);
    CHECK(insert(set, "255.255.255.255/32", 2) == CIDR_OK);
    CHECK(insert(set, "0.0.0.0/32", 3) == CIDR_OK);
    CHECK(insert(set, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", 4) ==
          CIDR_OK);
    EXPECT(set, "255.255.255.255", "255.255.255.255/32", 2);
    EXPECT(set, "255.255.255.254", "0.0.0.0/0", 1);
    EXPECT(set, "0.0.0.0", "0.0.0.0/32", 3);
    EXPECT(set, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
           "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", 4);
    EXPECT(set, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", NULL, 0);
    cidr_set_free(set);
}

static void test_invalid_arguments(void)
{
    cidr_set *set = cidr_set_new();
    cidr_prefix p;
    cidr_addr a;

    memset(&p, 0, sizeof p);
    p.addr.family = CIDR_AF_INET;
    p.addr.bytes[3] = 1;
    p.len = 24;
    CHECK(cidr_set_insert(set, &p, 1) == CIDR_ERR_HOSTBITS);
    CHECK(cidr_set_get(set, &p, NULL) == CIDR_ERR_HOSTBITS);
    p.len = 33;
    CHECK(cidr_set_insert(set, &p, 1) == CIDR_ERR_INVALID);
    p.len = 32;
    p.addr.family = 5;
    CHECK(cidr_set_insert(set, &p, 1) == CIDR_ERR_INVALID);
    CHECK(cidr_set_insert(NULL, &p, 1) == CIDR_ERR_INVALID);
    CHECK(cidr_set_insert(set, NULL, 1) == CIDR_ERR_INVALID);
    CHECK(cidr_set_remove(set, NULL, NULL) == CIDR_ERR_INVALID);

    /* Garbage after the first four bytes of an IPv4 key is ignored. */
    p.addr.family = CIDR_AF_INET;
    memset(p.addr.bytes, 0xEE, sizeof p.addr.bytes);
    p.addr.bytes[0] = 192;
    p.addr.bytes[1] = 0;
    p.addr.bytes[2] = 2;
    p.addr.bytes[3] = 0;
    p.len = 24;
    CHECK(cidr_set_insert(set, &p, 7) == CIDR_OK);
    EXPECT(set, "192.0.2.9", "192.0.2.0/24", 7);

    memset(&a, 0, sizeof a);
    a.family = 0;
    CHECK(cidr_set_lookup(set, &a, NULL, NULL) == CIDR_ERR_INVALID);
    CHECK(cidr_set_lookup(NULL, &a, NULL, NULL) == CIDR_ERR_INVALID);
    CHECK(cidr_set_contains(set, NULL) == 0);
    CHECK(cidr_set_count(NULL) == 0u);
    CHECK(cidr_set_memory(NULL) == 0u);
    cidr_set_free(set);
}

struct collected {
    char text[16][CIDR_PREFIX_STRLEN];
    uintptr_t values[16];
    int n;
    int stop_after;
};

static int collect(const cidr_prefix *p, uintptr_t value, void *ctx)
{
    struct collected *c = (struct collected *)ctx;

    if (c->n < 16) {
        (void)cidr_prefix_format(p, c->text[c->n], sizeof c->text[0]);
        c->values[c->n] = value;
    }
    c->n++;
    return (c->stop_after > 0 && c->n >= c->stop_after) ? 42 : 0;
}

static void test_walk(void)
{
    static const char *const sorted[] = {
        "0.0.0.0/0",      "192.0.2.0/24",    "192.0.2.0/25",
        "192.0.2.64/26",  "192.0.2.128/25",  "198.51.100.0/24",
        "203.0.113.7/32", "::/0",            "2001:db8::/32",
        "2001:db8::/48",  "2001:db8:8000::/33",
    };
    /* Insert in a scrambled order. */
    static const int order[] = {8, 3, 10, 0, 5, 1, 9, 6, 2, 7, 4};
    cidr_set *set = cidr_set_new();
    struct collected c;
    int i;

    for (i = 0; i < 11; i++) {
        CHECK(insert(set, sorted[order[i]], (uintptr_t)(order[i] + 100)) ==
              CIDR_OK);
    }
    memset(&c, 0, sizeof c);
    CHECK(cidr_set_walk(set, collect, &c) == 0);
    CHECK(c.n == 11);
    for (i = 0; i < 11 && i < c.n; i++) {
        if (strcmp(c.text[i], sorted[i]) != 0) {
            fprintf(stderr, "walk[%d] = %s, want %s\n", i, c.text[i],
                    sorted[i]);
        }
        CHECK(strcmp(c.text[i], sorted[i]) == 0);
        CHECK(c.values[i] == (uintptr_t)(i + 100));
    }

    memset(&c, 0, sizeof c);
    c.stop_after = 3;
    CHECK(cidr_set_walk(set, collect, &c) == 42);
    CHECK(c.n == 3);
    CHECK(cidr_set_walk(set, NULL, NULL) == CIDR_ERR_INVALID);
    cidr_set_free(set);
}

static void test_memory_and_clear(void)
{
    cidr_set *set = cidr_set_new();
    size_t base = cidr_set_memory(set);
    char text[32];
    int i;

    CHECK(base > 0u);
    for (i = 0; i < 256; i++) {
        size_t n = (size_t)i;
        cidr_prefix p;
        /* 192.0.2.i/32 */
        memcpy(text, "192.0.2.", 8);
        if (n >= 100u) {
            text[8] = (char)('0' + (int)(n / 100u));
            text[9] = (char)('0' + (int)(n / 10u % 10u));
            text[10] = (char)('0' + (int)(n % 10u));
            text[11] = '\0';
        } else if (n >= 10u) {
            text[8] = (char)('0' + (int)(n / 10u));
            text[9] = (char)('0' + (int)(n % 10u));
            text[10] = '\0';
        } else {
            text[8] = (char)('0' + (int)n);
            text[9] = '\0';
        }
        p = P(text);
        CHECK(cidr_set_insert(set, &p, n) == CIDR_OK);
    }
    CHECK(cidr_set_count(set) == 256u);
    CHECK(cidr_set_memory(set) > base);
    EXPECT(set, "192.0.2.200", "192.0.2.200/32", 200);
    cidr_set_clear(set);
    CHECK(cidr_set_count(set) == 0u);
    CHECK(cidr_set_memory(set) == base);
    EXPECT(set, "192.0.2.200", NULL, 0);
    CHECK(insert(set, "192.0.2.0/24", 1) == CIDR_OK);
    EXPECT(set, "192.0.2.200", "192.0.2.0/24", 1);
    cidr_set_free(set);
}

/* Walks the set into "prefix=value prefix=value ..." for compact checks. */
struct dump_ctx {
    char text[512];
    size_t used;
};

static int dump_one(const cidr_prefix *p, uintptr_t value, void *ctx)
{
    struct dump_ctx *d = (struct dump_ctx *)ctx;
    char buf[CIDR_PREFIX_STRLEN + 24];
    size_t n = cidr_prefix_format(p, buf, CIDR_PREFIX_STRLEN);
    unsigned long v = (unsigned long)value;
    char digits[24];
    size_t k = 0;

    do {
        digits[k++] = (char)('0' + (int)(v % 10u));
        v /= 10u;
    } while (v != 0u && k < sizeof digits);
    buf[n++] = '=';
    while (k > 0u) {
        buf[n++] = digits[--k];
    }
    if (d->used + n + 2u > sizeof d->text) {
        return 1;
    }
    if (d->used > 0u) {
        d->text[d->used++] = ' ';
    }
    memcpy(d->text + d->used, buf, n);
    d->used += n;
    d->text[d->used] = '\0';
    return 0;
}

static void expect_dump(const cidr_set *set, const char *want, int line)
{
    struct dump_ctx d;

    memset(&d, 0, sizeof d);
    (void)cidr_set_walk(set, dump_one, &d);
    if (strcmp(d.text, want) != 0) {
        fprintf(stderr, "set is \"%s\"\n   want \"%s\"\n", d.text, want);
    }
    check_at(strcmp(d.text, want) == 0, "set contents", __FILE__, line);
}

#define EXPECT_SET(set, want) expect_dump((set), (want), __LINE__)

static cidr_set *set_of(const char *const *prefixes, const uintptr_t *values,
                        int n)
{
    cidr_set *set = cidr_set_new();
    int i;

    for (i = 0; i < n; i++) {
        CHECK(insert(set, prefixes[i], values[i]) == CIDR_OK);
    }
    return set;
}

static void test_aggregate(void)
{
    cidr_set *set;

    {
        static const char *const p[] = {"192.0.2.0/25", "192.0.2.128/25"};
        static const uintptr_t v[] = {1, 1};
        set = set_of(p, v, 2);
        CHECK(cidr_set_aggregate(set) == CIDR_OK);
        EXPECT_SET(set, "192.0.2.0/24=1");
        cidr_set_free(set);
    }
    {
        /* Different values must not merge. */
        static const char *const p[] = {"192.0.2.0/25", "192.0.2.128/25"};
        static const uintptr_t v[] = {1, 2};
        set = set_of(p, v, 2);
        CHECK(cidr_set_aggregate(set) == CIDR_OK);
        EXPECT_SET(set, "192.0.2.0/25=1 192.0.2.128/25=2");
        cidr_set_free(set);
    }
    {
        /* Non-adjacent halves of different parents do not merge. */
        static const char *const p[] = {"192.0.2.128/25", "192.0.3.0/25"};
        static const uintptr_t v[] = {1, 1};
        set = set_of(p, v, 2);
        CHECK(cidr_set_aggregate(set) == CIDR_OK);
        EXPECT_SET(set, "192.0.2.128/25=1 192.0.3.0/25=1");
        cidr_set_free(set);
    }
    {
        /* Cascading merge: four /26 and a /25 sibling chain into one /24. */
        static const char *const p[] = {"192.0.2.0/26", "192.0.2.64/26",
                                        "192.0.2.128/26", "192.0.2.192/26"};
        static const uintptr_t v[] = {7, 7, 7, 7};
        set = set_of(p, v, 4);
        CHECK(cidr_set_aggregate(set) == CIDR_OK);
        EXPECT_SET(set, "192.0.2.0/24=7");
        cidr_set_free(set);
    }
    {
        /* Redundant prefixes inside a same-valued cover disappear; a
         * different value is an exception that must stay. */
        static const char *const p[] = {"198.51.0.0/16", "198.51.100.0/24",
                                        "198.51.100.0/28", "198.51.101.0/24"};
        static const uintptr_t v[] = {1, 1, 2, 1};
        set = set_of(p, v, 4);
        CHECK(cidr_set_aggregate(set) == CIDR_OK);
        EXPECT_SET(set, "198.51.0.0/16=1 198.51.100.0/28=2");
        cidr_set_free(set);
    }
    {
        /* A parent fully shadowed by its two children takes their value. */
        static const char *const p[] = {"192.0.2.0/24", "192.0.2.0/25",
                                        "192.0.2.128/25"};
        static const uintptr_t v[] = {9, 1, 1};
        set = set_of(p, v, 3);
        CHECK(cidr_set_aggregate(set) == CIDR_OK);
        EXPECT_SET(set, "192.0.2.0/24=1");
        cidr_set_free(set);
    }
    {
        /* Merge result becomes redundant under an outer cover. */
        static const char *const p[] = {"192.0.0.0/16", "192.0.2.0/25",
                                        "192.0.2.128/25", "192.0.2.0/27"};
        static const uintptr_t v[] = {3, 3, 3, 4};
        set = set_of(p, v, 4);
        CHECK(cidr_set_aggregate(set) == CIDR_OK);
        EXPECT_SET(set, "192.0.0.0/16=3 192.0.2.0/27=4");
        cidr_set_free(set);
    }
    {
        /* IPv6 and the two /1 halves of the address space. */
        static const char *const p[] = {"2001:db8::/33", "2001:db8:8000::/33",
                                        "::/1", "8000::/1"};
        static const uintptr_t v[] = {5, 5, 6, 6};
        set = set_of(p, v, 4);
        CHECK(cidr_set_aggregate(set) == CIDR_OK);
        EXPECT_SET(set, "::/0=6 2001:db8::/32=5");
        cidr_set_free(set);
    }
    {
        set = cidr_set_new();
        CHECK(cidr_set_aggregate(set) == CIDR_OK);
        EXPECT_SET(set, "");
        CHECK(cidr_set_aggregate(NULL) == CIDR_ERR_INVALID);
        cidr_set_free(set);
    }
}

int main(void)
{
    test_empty();
    test_nested_ipv4();
    test_insert_orders();
    test_glue_nodes();
    test_ipv6();
    test_host_routes_and_defaults();
    test_invalid_arguments();
    test_walk();
    test_memory_and_clear();
    test_aggregate();
    return check_summary("test_set");
}
