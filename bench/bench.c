/*
 * Lookup benchmark: cidr_set longest-prefix match versus a linear scan over
 * the same prefixes. Prints a Markdown table (used in the CI job summary).
 *
 * Usage: cidrset_bench [scale]   (scale multiplies the lookup counts)
 *
 * SPDX-License-Identifier: MIT
 */
#include <cidrset/cidrset.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>

/* Notes are printed after the table so they do not break the Markdown. */
static char notes[4096];
static size_t notes_len;

static void note(const char *fmt, ...)
{
    va_list ap;
    int n;

    if (notes_len >= sizeof notes) {
        return;
    }
    va_start(ap, fmt);
    n = vsnprintf(notes + notes_len, sizeof notes - notes_len, fmt, ap);
    va_end(ap);
    if (n > 0) {
        notes_len += (size_t)n;
    }
}

static uint64_t rng_state = 0x2545F4914F6CDD1Dull;

static uint64_t rng_next(void)
{
    uint64_t z = (rng_state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

struct linear_entry {
    uint32_t net;
    uint32_t mask;
    unsigned len;
};

static uint32_t mask_of(unsigned len)
{
    return len == 0u ? 0u : (uint32_t)(0xFFFFFFFFu << (32u - len));
}

/* Rough mix of lengths seen in real block lists. */
static unsigned random_len(void)
{
    unsigned r = (unsigned)(rng_next() % 100u);

    if (r < 50u) {
        return 24u;
    }
    if (r < 70u) {
        return 16u + (unsigned)(rng_next() % 8u);
    }
    if (r < 90u) {
        return 25u + (unsigned)(rng_next() % 8u);
    }
    return 8u + (unsigned)(rng_next() % 8u);
}

static void to_addr(uint32_t v, cidr_addr *a)
{
    memset(a, 0, sizeof *a);
    a->family = CIDR_AF_INET;
    a->bytes[0] = (uint8_t)(v >> 24);
    a->bytes[1] = (uint8_t)(v >> 16);
    a->bytes[2] = (uint8_t)(v >> 8);
    a->bytes[3] = (uint8_t)v;
}

static double seconds_since(clock_t start)
{
    double s = (double)(clock() - start) / (double)CLOCKS_PER_SEC;
    return s > 1e-9 ? s : 1e-9;
}

static void row(size_t prefixes, const char *family, const char *method,
                size_t lookups, double secs)
{
    printf("| %lu | %s | %s | %lu | %.3f | %.0f |\n", (unsigned long)prefixes,
           family, method, (unsigned long)lookups, secs,
           (double)lookups / secs);
}

static int bench_v4(size_t nprefixes, size_t trie_lookups, size_t lin_lookups)
{
    struct linear_entry *lin;
    uint32_t *queries;
    cidr_set *set;
    size_t i;
    size_t j;
    size_t hits_trie = 0;
    size_t hits_lin = 0;
    size_t agree = 0;
    clock_t t0;
    double secs;

    lin = (struct linear_entry *)malloc(nprefixes * sizeof *lin);
    queries = (uint32_t *)malloc(trie_lookups * sizeof *queries);
    set = cidr_set_new();
    if (lin == NULL || queries == NULL || set == NULL) {
        fputs("out of memory\n", stderr);
        free(lin);
        free(queries);
        cidr_set_free(set);
        return 1;
    }

    t0 = clock();
    for (i = 0; i < nprefixes; i++) {
        cidr_addr a;
        cidr_prefix p;
        unsigned len = random_len();
        uint32_t net = (uint32_t)rng_next() & mask_of(len);

        to_addr(net, &a);
        (void)cidr_prefix_init(&p, &a, len);
        if (cidr_set_insert(set, &p, (uintptr_t)(i + 1u)) < 0) {
            fputs("insert failed\n", stderr);
            return 1;
        }
        lin[i].net = net;
        lin[i].mask = mask_of(len);
        lin[i].len = len;
    }
    secs = seconds_since(t0);
    note("* IPv4, %lu random prefixes: %lu unique, inserted in %.3f s, set uses %lu bytes\n",
           (unsigned long)nprefixes, (unsigned long)cidr_set_count(set), secs,
           (unsigned long)cidr_set_memory(set));

    /* Half of the queries fall inside a stored prefix. */
    for (i = 0; i < trie_lookups; i++) {
        uint32_t r = (uint32_t)rng_next();
        if ((i & 1u) == 0u) {
            const struct linear_entry *e = &lin[rng_next() % nprefixes];
            r = e->net | (r & ~e->mask);
        }
        queries[i] = r;
    }

    t0 = clock();
    for (i = 0; i < trie_lookups; i++) {
        cidr_addr a;
        to_addr(queries[i], &a);
        hits_trie += (size_t)cidr_set_contains(set, &a);
    }
    secs = seconds_since(t0);
    row(nprefixes, "IPv4", "cidr_set", trie_lookups, secs);

    t0 = clock();
    for (i = 0; i < lin_lookups; i++) {
        uint32_t q = queries[i];
        unsigned best = 33u;
        for (j = 0; j < nprefixes; j++) {
            if ((q & lin[j].mask) == lin[j].net &&
                (best == 33u || lin[j].len > best)) {
                best = lin[j].len;
            }
        }
        if (best != 33u) {
            hits_lin++;
        }
    }
    secs = seconds_since(t0);
    row(nprefixes, "IPv4", "linear scan", lin_lookups, secs);

    /* Sanity: both methods agree on the queries they share. */
    for (i = 0; i < lin_lookups; i++) {
        cidr_addr a;
        to_addr(queries[i], &a);
        agree += (size_t)cidr_set_contains(set, &a);
    }
    if (agree != hits_lin) {
        fprintf(stderr, "MISMATCH: trie %lu hits, linear %lu hits\n",
                (unsigned long)agree, (unsigned long)hits_lin);
        return 1;
    }
    note("* IPv4, %lu prefixes: %lu of %lu queries matched; linear scan agrees on its subset\n", (unsigned long)nprefixes, (unsigned long)hits_trie,
           (unsigned long)trie_lookups);

    free(lin);
    free(queries);
    cidr_set_free(set);
    return 0;
}

static int bench_v6(size_t nprefixes, size_t lookups)
{
    cidr_set *set = cidr_set_new();
    cidr_addr *queries = (cidr_addr *)malloc(lookups * sizeof *queries);
    size_t i;
    size_t hits = 0;
    clock_t t0;
    double secs;

    if (set == NULL || queries == NULL) {
        fputs("out of memory\n", stderr);
        cidr_set_free(set);
        free(queries);
        return 1;
    }
    for (i = 0; i < nprefixes; i++) {
        cidr_addr a;
        cidr_prefix p;
        unsigned len = 32u + (unsigned)(rng_next() % 33u); /* /32../64 */
        uint64_t hi = rng_next();
        int b;

        memset(&a, 0, sizeof a);
        a.family = CIDR_AF_INET6;
        a.bytes[0] = 0x20;
        a.bytes[1] = 0x01;
        a.bytes[2] = 0x0d;
        a.bytes[3] = 0xb8;
        for (b = 4; b < 8; b++) {
            a.bytes[b] = (uint8_t)(hi >> (8 * b));
        }
        (void)cidr_prefix_init(&p, &a, len);
        if (cidr_set_insert(set, &p, 1) < 0) {
            fputs("insert failed\n", stderr);
            return 1;
        }
        if (i < lookups) {
            queries[i] = p.addr;
        }
    }
    for (i = 0; i < lookups; i++) {
        int b;
        if (i >= nprefixes || (i & 1u) != 0u) {
            memset(&queries[i], 0, sizeof queries[i]);
            queries[i].family = CIDR_AF_INET6;
            queries[i].bytes[0] = 0x20;
            queries[i].bytes[1] = 0x01;
            queries[i].bytes[2] = 0x0d;
            queries[i].bytes[3] = 0xb8;
        }
        for (b = 8; b < 16; b++) {
            queries[i].bytes[b] = (uint8_t)rng_next();
        }
    }
    t0 = clock();
    for (i = 0; i < lookups; i++) {
        hits += (size_t)cidr_set_contains(set, &queries[i]);
    }
    secs = seconds_since(t0);
    row(nprefixes, "IPv6", "cidr_set", lookups, secs);
    note("* IPv6, %lu random /32-/64 prefixes: %lu of %lu queries matched, set uses %lu bytes\n", (unsigned long)nprefixes, (unsigned long)hits,
           (unsigned long)lookups, (unsigned long)cidr_set_memory(set));
    free(queries);
    cidr_set_free(set);
    return 0;
}

int main(int argc, char **argv)
{
    unsigned long scale = 1;
    int rc = 0;

    if (argc > 1) {
        scale = strtoul(argv[1], NULL, 10);
        if (scale == 0u) {
            scale = 1;
        }
    }
    printf("cidrset %s lookup benchmark (clock(), single thread)\n\n",
           cidr_version());
    printf("| Prefixes | Family | Method | Lookups | Seconds | Lookups/s |\n");
    printf("|---:|---|---|---:|---:|---:|\n");
    rc |= bench_v6(100000, 2000000ul * scale);
    printf("\n%s", notes);
    return rc;|= bench_v4(1000, 2000000ul * scale, 200000ul * scale);
    rc |= bench_v4(100000, 2000000ul * scale, 2000ul * scale);
    rc |= bench_v6(100000, 2000000ul * scale);
    return rc;
}
