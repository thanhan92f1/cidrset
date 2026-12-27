/*
 * Parser and formatter tests.
 *
 * SPDX-License-Identifier: MIT
 */
#include "check.h"

#include <cidrset/cidrset.h>

#include <string.h>

struct addr_case {
    const char *input;
    unsigned flags;
    int rc;
    int family;
    const char *canonical; /* expected cidr_addr_format output */
};

static const struct addr_case addr_cases[] = {
    /* IPv4 */
    {"0.0.0.0", 0, CIDR_OK, CIDR_AF_INET, "0.0.0.0"},
    {"255.255.255.255", 0, CIDR_OK, CIDR_AF_INET, "255.255.255.255"},
    {"192.0.2.1", 0, CIDR_OK, CIDR_AF_INET, "192.0.2.1"},
    {"198.51.100.200", 0, CIDR_OK, CIDR_AF_INET, "198.51.100.200"},
    {"", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192.0.2", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192.0.2.1.5", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"256.0.2.1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192.0.2.256", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192.0.2.01", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192.00.2.1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"0192.0.2.1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1000.0.2.1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192..2.1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {".192.0.2", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192.0.2.1.", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {" 192.0.2.1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192.0.2.1 ", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192.0.2.-1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192.0.2.+1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192.0.2.1a", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"0x7f.0.0.1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"192.0.2.1/32", 0, CIDR_ERR_SYNTAX, 0, NULL},

    /* IPv6 */
    {"::", 0, CIDR_OK, CIDR_AF_INET6, "::"},
    {"::1", 0, CIDR_OK, CIDR_AF_INET6, "::1"},
    {"1::", 0, CIDR_OK, CIDR_AF_INET6, "1::"},
    {"0:0:0:0:0:0:0:0", 0, CIDR_OK, CIDR_AF_INET6, "::"},
    {"2001:db8::1", 0, CIDR_OK, CIDR_AF_INET6, "2001:db8::1"},
    {"2001:DB8:0:0:0:0:0:1", 0, CIDR_OK, CIDR_AF_INET6, "2001:db8::1"},
    {"2001:0db8:0000:0000:0000:ff00:0042:8329", 0, CIDR_OK, CIDR_AF_INET6,
     "2001:db8::ff00:42:8329"},
    {"2001:db8:0:0:1:0:0:1", 0, CIDR_OK, CIDR_AF_INET6, "2001:db8::1:0:0:1"},
    {"2001:db8:0:1:1:1:1:1", 0, CIDR_OK, CIDR_AF_INET6,
     "2001:db8:0:1:1:1:1:1"},
    {"2001:0:0:1:0:0:0:1", 0, CIDR_OK, CIDR_AF_INET6, "2001:0:0:1::1"},
    {"1:2:3:4:5:6:7:8", 0, CIDR_OK, CIDR_AF_INET6, "1:2:3:4:5:6:7:8"},
    {"fe80::1:2", 0, CIDR_OK, CIDR_AF_INET6, "fe80::1:2"},
    {"2001:db8::", 0, CIDR_OK, CIDR_AF_INET6, "2001:db8::"},
    {"1:0:0:0:0:0:0:0", 0, CIDR_OK, CIDR_AF_INET6, "1::"},
    {"0:0:0:0:0:0:0:1", 0, CIDR_OK, CIDR_AF_INET6, "::1"},
    {"::ffff:192.0.2.1", 0, CIDR_OK, CIDR_AF_INET6, "::ffff:192.0.2.1"},
    {"::FFFF:c000:0201", 0, CIDR_OK, CIDR_AF_INET6, "::ffff:192.0.2.1"},
    {"::192.0.2.1", 0, CIDR_OK, CIDR_AF_INET6, "::c000:201"},
    {"1:2:3:4:5:6:192.0.2.1", 0, CIDR_OK, CIDR_AF_INET6,
     "1:2:3:4:5:6:c000:201"},
    {"2001:db8::192.0.2.1", 0, CIDR_OK, CIDR_AF_INET6, "2001:db8::c000:201"},
    {":", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {":::", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1:2", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1::2::3", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {":1::2", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1::2:", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1:::2", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"12345::", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"g::1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1:2:3:4:5:6:7", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1:2:3:4:5:6:7:8:9", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1:2:3:4:5:6:7::8", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"::1:2:3:4:5:6:7:8", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1:2:3:4:5:6:7:8::", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"fe80::1%eth0", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"[2001:db8::1]", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"::ffff:192.0.2", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"::ffff:192.0.2.01", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"::192.0.2.1:5", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1:2:3:4:5:6:7:192.0.2.1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"1:2:3:4:5:6:7:8:192.0.2.1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {" ::1", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"::1 ", 0, CIDR_ERR_SYNTAX, 0, NULL},
    {"2001:db8::-1", 0, CIDR_ERR_SYNTAX, 0, NULL},

    /* IPv4-mapped conversion */
    {"::ffff:192.0.2.1", CIDR_PARSE_V4MAPPED, CIDR_OK, CIDR_AF_INET,
     "192.0.2.1"},
    {"::ffff:c633:64c8", CIDR_PARSE_V4MAPPED, CIDR_OK, CIDR_AF_INET,
     "198.51.100.200"},
    {"::192.0.2.1", CIDR_PARSE_V4MAPPED, CIDR_OK, CIDR_AF_INET6,
     "::c000:201"},
    {"2001:db8::1", CIDR_PARSE_V4MAPPED, CIDR_OK, CIDR_AF_INET6,
     "2001:db8::1"},
};

struct prefix_case {
    const char *input;
    unsigned flags;
    int rc;
    const char *canonical;
};

static const struct prefix_case prefix_cases[] = {
    {"192.0.2.0/24", 0, CIDR_OK, "192.0.2.0/24"},
    {"0.0.0.0/0", 0, CIDR_OK, "0.0.0.0/0"},
    {"192.0.2.1/32", 0, CIDR_OK, "192.0.2.1/32"},
    {"192.0.2.1", 0, CIDR_OK, "192.0.2.1/32"},
    {"192.0.2.128/25", 0, CIDR_OK, "192.0.2.128/25"},
    {"192.0.2.1/24", 0, CIDR_ERR_HOSTBITS, NULL},
    {"192.0.2.1/24", CIDR_PARSE_LENIENT, CIDR_OK, "192.0.2.0/24"},
    {"192.0.2.129/25", 0, CIDR_ERR_HOSTBITS, NULL},
    {"192.0.2.129/25", CIDR_PARSE_LENIENT, CIDR_OK, "192.0.2.128/25"},
    {"198.51.100.7/0", 0, CIDR_ERR_HOSTBITS, NULL},
    {"198.51.100.7/0", CIDR_PARSE_LENIENT, CIDR_OK, "0.0.0.0/0"},
    {"192.0.2.1", CIDR_PARSE_NO_BARE, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2.0/33", 0, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2.0/024", 0, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2.0/00", 0, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2.0/", 0, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2.0/-1", 0, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2.0/+24", 0, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2.0/2 4", 0, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2.0/24 ", 0, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2.0//24", 0, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2.0/1000", 0, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2.0/24/24", 0, CIDR_ERR_SYNTAX, NULL},
    {"/24", 0, CIDR_ERR_SYNTAX, NULL},
    {"192.0.2/24", 0, CIDR_ERR_SYNTAX, NULL},
    {"2001:db8::/32", 0, CIDR_OK, "2001:db8::/32"},
    {"2001:DB8:0::/48", 0, CIDR_OK, "2001:db8::/48"},
    {"::/0", 0, CIDR_OK, "::/0"},
    {"2001:db8::1", 0, CIDR_OK, "2001:db8::1/128"},
    {"2001:db8::1/128", 0, CIDR_OK, "2001:db8::1/128"},
    {"2001:db8::1/64", 0, CIDR_ERR_HOSTBITS, NULL},
    {"2001:db8::1/64", CIDR_PARSE_LENIENT, CIDR_OK, "2001:db8::/64"},
    {"2001:db8:8000::/33", 0, CIDR_OK, "2001:db8:8000::/33"},
    {"2001:db8:c000::/33", 0, CIDR_ERR_HOSTBITS, NULL},
    {"2001:db8::/129", 0, CIDR_ERR_SYNTAX, NULL},
    {"2001:db8::/032", 0, CIDR_ERR_SYNTAX, NULL},
    {"::ffff:192.0.2.0/120", 0, CIDR_OK, "::ffff:192.0.2.0/120"},
    {"::ffff:192.0.2.0/120", CIDR_PARSE_V4MAPPED, CIDR_OK, "192.0.2.0/24"},
    {"::ffff:0:0/96", CIDR_PARSE_V4MAPPED, CIDR_OK, "0.0.0.0/0"},
    {"::ffff:192.0.2.1", CIDR_PARSE_V4MAPPED, CIDR_OK, "192.0.2.1/32"},
    {"::ffff:192.0.2.1/120", CIDR_PARSE_V4MAPPED, CIDR_ERR_HOSTBITS, NULL},
    {"::ffff:192.0.2.1/120", CIDR_PARSE_V4MAPPED | CIDR_PARSE_LENIENT,
     CIDR_OK, "192.0.2.0/24"},
    {"::/80", CIDR_PARSE_V4MAPPED, CIDR_OK, "::/80"},
};

static void test_addr_cases(void)
{
    size_t i;

    for (i = 0; i < sizeof addr_cases / sizeof addr_cases[0]; i++) {
        const struct addr_case *c = &addr_cases[i];
        cidr_addr a;
        char buf[CIDR_ADDR_STRLEN];
        int rc;

        memset(&a, 0xAA, sizeof a);
        rc = cidr_addr_parse(c->input, strlen(c->input), &a, c->flags);
        if (rc != c->rc) {
            fprintf(stderr, "addr \"%s\": rc %d, want %d\n", c->input, rc,
                    c->rc);
        }
        CHECK(rc == c->rc);
        if (rc != CIDR_OK || c->rc != CIDR_OK) {
            continue;
        }
        CHECK(a.family == c->family);
        CHECK(cidr_addr_format(&a, buf, sizeof buf) == strlen(c->canonical));
        if (strcmp(buf, c->canonical) != 0) {
            fprintf(stderr, "addr \"%s\": formatted \"%s\", want \"%s\"\n",
                    c->input, buf, c->canonical);
        }
        CHECK(strcmp(buf, c->canonical) == 0);
        if (a.family == CIDR_AF_INET) {
            static const uint8_t zero[12] = {0};
            CHECK(memcmp(a.bytes + 4, zero, sizeof zero) == 0);
        }
        /* The canonical form must parse back to the same address. */
        {
            cidr_addr b;
            CHECK(cidr_addr_parse(buf, strlen(buf), &b, c->flags) == CIDR_OK);
            CHECK(memcmp(&a, &b, sizeof a) == 0);
        }
    }
}

static void test_prefix_cases(void)
{
    size_t i;

    for (i = 0; i < sizeof prefix_cases / sizeof prefix_cases[0]; i++) {
        const struct prefix_case *c = &prefix_cases[i];
        cidr_prefix p;
        char buf[CIDR_PREFIX_STRLEN];
        int rc;

        rc = cidr_prefix_parse(c->input, strlen(c->input), &p, c->flags);
        if (rc != c->rc) {
            fprintf(stderr, "prefix \"%s\": rc %d, want %d\n", c->input, rc,
                    c->rc);
        }
        CHECK(rc == c->rc);
        if (rc != CIDR_OK || c->rc != CIDR_OK) {
            continue;
        }
        CHECK(cidr_prefix_format(&p, buf, sizeof buf) ==
              strlen(c->canonical));
        if (strcmp(buf, c->canonical) != 0) {
            fprintf(stderr, "prefix \"%s\": formatted \"%s\", want \"%s\"\n",
                    c->input, buf, c->canonical);
        }
        CHECK(strcmp(buf, c->canonical) == 0);
        {
            cidr_prefix q;
            CHECK(cidr_prefix_parse(buf, strlen(buf), &q, c->flags) ==
                  CIDR_OK);
            CHECK(memcmp(&p, &q, sizeof p) == 0);
        }
    }
}

static void test_explicit_length(void)
{
    /* Parsing honours the length argument instead of looking for a NUL. */
    const char text[] = "192.0.2.10xyz";
    cidr_addr a;
    cidr_prefix p;
    char buf[CIDR_ADDR_STRLEN];

    CHECK(cidr_addr_parse(text, 10, &a, 0) == CIDR_OK);
    CHECK(cidr_addr_format(&a, buf, sizeof buf) == 10u);
    CHECK(strcmp(buf, "192.0.2.10") == 0);
    CHECK(cidr_addr_parse(text, 9, &a, 0) == CIDR_OK); /* "192.0.2.1" */
    CHECK(cidr_addr_parse(text, sizeof text - 1, &a, 0) == CIDR_ERR_SYNTAX);
    /* An embedded NUL is just an invalid character. */
    CHECK(cidr_addr_parse("192.0.2.1\0", 10, &a, 0) == CIDR_ERR_SYNTAX);
    CHECK(cidr_prefix_parse("2001:db8::/32", 11, &p, 0) == CIDR_ERR_SYNTAX);
    CHECK(cidr_prefix_parse("2001:db8::/32", 13, &p, 0) == CIDR_OK);
}

static void test_format_buffers(void)
{
    cidr_addr a;
    cidr_prefix p;
    char small[8];
    char buf[CIDR_PREFIX_STRLEN];

    CHECK(cidr_addr_parse("2001:db8::1", 11, &a, 0) == CIDR_OK);
    memset(small, 'x', sizeof small);
    CHECK(cidr_addr_format(&a, small, sizeof small) == 0u);
    CHECK(small[0] == '\0');
    CHECK(cidr_addr_format(&a, buf, 12) == 11u);
    CHECK(cidr_addr_format(&a, buf, 11) == 0u);
    CHECK(cidr_addr_format(&a, buf, 0) == 0u);
    CHECK(cidr_addr_format(NULL, buf, sizeof buf) == 0u);

    /* Longest possible outputs fit the advertised sizes. */
    CHECK(cidr_prefix_parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
                            43, &p, 0) == CIDR_OK);
    CHECK(cidr_prefix_format(&p, buf, sizeof buf) == 43u);
    CHECK(cidr_addr_format(&p.addr, buf, CIDR_ADDR_STRLEN) == 39u);
    CHECK(cidr_prefix_parse("::ffff:255.255.255.255", 22, &p, 0) == CIDR_OK);
    CHECK(cidr_prefix_format(&p, buf, sizeof buf) == 26u);
    CHECK(strcmp(buf, "::ffff:255.255.255.255/128") == 0);

    /* Invalid structures are rejected rather than printed. */
    memset(&p, 0, sizeof p);
    p.addr.family = 5;
    CHECK(cidr_prefix_format(&p, buf, sizeof buf) == 0u);
    p.addr.family = CIDR_AF_INET;
    p.len = 33;
    CHECK(cidr_prefix_format(&p, buf, sizeof buf) == 0u);
}

static void test_helpers(void)
{
    cidr_addr a;
    cidr_addr b;
    cidr_prefix p;
    char buf[CIDR_PREFIX_STRLEN];

    CHECK(cidr_addr_parse("192.0.2.77", 10, &a, 0) == CIDR_OK);
    CHECK(cidr_prefix_init(&p, &a, 26) == CIDR_OK);
    CHECK(cidr_prefix_format(&p, buf, sizeof buf) > 0u);
    CHECK(strcmp(buf, "192.0.2.64/26") == 0);
    CHECK(cidr_prefix_contains(&p, &a) == 1);
    CHECK(cidr_addr_parse("192.0.2.128", 11, &b, 0) == CIDR_OK);
    CHECK(cidr_prefix_contains(&p, &b) == 0);
    CHECK(cidr_prefix_init(&p, &a, 33) == CIDR_ERR_INVALID);
    CHECK(cidr_prefix_init(&p, &a, 0) == CIDR_OK);
    CHECK(cidr_prefix_contains(&p, &b) == 1);

    CHECK(cidr_addr_parse("2001:db8::1", 11, &b, 0) == CIDR_OK);
    CHECK(cidr_prefix_contains(&p, &b) == 0); /* family mismatch */
    CHECK(cidr_prefix_init(&p, &b, 128) == CIDR_OK);
    CHECK(cidr_prefix_contains(&p, &b) == 1);
    CHECK(cidr_prefix_init(&p, &b, 129) == CIDR_ERR_INVALID);

    CHECK(cidr_addr_parse("::ffff:192.0.2.77", 17, &b, 0) == CIDR_OK);
    CHECK(b.family == CIDR_AF_INET6);
    CHECK(cidr_addr_unmap(&b) == 1);
    CHECK(memcmp(&a, &b, sizeof a) == 0);
    CHECK(cidr_addr_unmap(&b) == 0);

    CHECK(cidr_addr_parse(NULL, 0, &a, 0) == CIDR_ERR_INVALID);
    CHECK(cidr_prefix_parse("192.0.2.0/24", 12, NULL, 0) == CIDR_ERR_INVALID);
    CHECK(strcmp(cidr_strerror(CIDR_ERR_HOSTBITS),
                 "host bits set after prefix length") == 0);
    CHECK(strcmp(cidr_strerror(12345), "unknown error") == 0);
    CHECK(strcmp(cidr_version(), CIDRSET_VERSION_STRING) == 0);
}

int main(void)
{
    test_addr_cases();
    test_prefix_cases();
    test_explicit_length();
    test_format_buffers();
    test_helpers();
    return check_summary("test_parse");
}
