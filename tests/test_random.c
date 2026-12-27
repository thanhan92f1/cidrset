/*
 * Randomized differential test: every operation is mirrored on a naive
 * linear-scan model and the results must agree. Seeds are fixed, so a
 * failure is reproducible; pass a number to run a single other seed.
 *
 * SPDX-License-Identifier: MIT
 */
#include "check.h"

#include <cidrset/cidrset.h>

#include <stdlib.h>
#include <string.h>

#define MAX_ENTRIES 4096
#define OPS_PER_SEED 6000
#define SEEDS 8

/* ---- deterministic PRNG (splitmix64) ---------------------------------- */

static uint64_t rng_state;

static uint64_t rng_next(void)
{
    uint64_t z = (rng_state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

static unsigned rnd(unsigned n)
{
    return (unsigned)(rng_next() % n);
}

/* ---- naive model -------------------------------------------------------- */

struct model_entry {
    cidr_prefix prefix;
    uintptr_t value;
};

static struct model_entry model[MAX_ENTRIES];
static size_t model_count;

static int bit_at(const uint8_t *b, unsigned i)
{
    return (b[i / 8u] >> (7u - i % 8u)) & 1;
}

/* Independent of the library: whole bytes, then the rest bit by bit. */
static int model_contains(const cidr_prefix *p, const cidr_addr *a)
{
    unsigned full = p->len / 8u;
    unsigned i;

    if (p->addr.family != a->family) {
        return 0;
    }
    if (memcmp(p->addr.bytes, a->bytes, full) != 0) {
        return 0;
    }
    for (i = full * 8u; i < p->len; i++) {
        if (bit_at(p->addr.bytes, i) != bit_at(a->bytes, i)) {
            return 0;
        }
    }
    return 1;
}

static int same_prefix(const cidr_prefix *x, const cidr_prefix *y)
{
    return x->addr.family == y->addr.family && x->len == y->len &&
           memcmp(x->addr.bytes, y->addr.bytes, 16) == 0;
}

static long model_find(const cidr_prefix *p)
{
    size_t i;

    for (i = 0; i < model_count; i++) {
        if (same_prefix(&model[i].prefix, p)) {
            return (long)i;
        }
    }
    return -1;
}

static const struct model_entry *model_lookup(const struct model_entry *set,
                                              size_t n, const cidr_addr *a)
{
    const struct model_entry *best = NULL;
    size_t i;

    for (i = 0; i < n; i++) {
        if (model_contains(&set[i].prefix, a) &&
            (best == NULL || set[i].prefix.len > best->prefix.len)) {
            best = &set[i];
        }
    }
    return best;
}

/* ---- random inputs ------------------------------------------------------ */

/* A few documentation networks as anchors so that random prefixes overlap
 * and nest a lot; the low bits are random. */
static const uint8_t v4_anchor[4][4] = {
    {192, 0, 2, 0}, {198, 51, 100, 0}, {203, 0, 113, 0}, {192, 0, 0, 0}};
static const uint8_t v6_anchor[3][16] = {
    {0x20, 0x01, 0x0d, 0xb8},
    {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01},
    {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 0}};

static void randomize_tail(uint8_t *bytes, unsigned maxbits, unsigned nbits)
{
    unsigned i;

    for (i = maxbits - nbits; i < maxbits; i++) {
        unsigned byte = i / 8u;
        unsigned mask = 0x80u >> (i % 8u);
        if (rnd(2) != 0u) {
            bytes[byte] = (uint8_t)(bytes[byte] | mask);
        } else {
            bytes[byte] = (uint8_t)(bytes[byte] & ~mask);
        }
    }
}

static void random_addr(cidr_addr *a, int v6)
{
    memset(a, 0, sizeof *a);
    if (!v6) {
        a->family = CIDR_AF_INET;
        memcpy(a->bytes, v4_anchor[rnd(4)], 4);
        randomize_tail(a->bytes, 32, rnd(4) == 0 ? rnd(33) : rnd(13));
    } else {
        a->family = CIDR_AF_INET6;
        memcpy(a->bytes, v6_anchor[rnd(3)], 16);
        randomize_tail(a->bytes, 128, rnd(4) == 0 ? rnd(129) : rnd(41));
    }
}

static void random_prefix(cidr_prefix *p, int v6)
{
    cidr_addr a;
    unsigned maxbits = v6 ? 128u : 32u;
    unsigned len;

    random_addr(&a, v6);
    if (rnd(4) == 0) {
        len = rnd(maxbits + 1u);
    } else {
        len = maxbits - rnd(v6 ? 41u : 13u);
    }
    if (cidr_prefix_init(p, &a, len) != CIDR_OK) {
        fprintf(stderr, "cidr_prefix_init failed\n");
        exit(2);
    }
}

/* ---- checks ------------------------------------------------------------- */

struct walk_state {
    cidr_prefix prev;
    int have_prev;
    size_t seen;
    int ordered;
    int known;
};

static int compare_order(const cidr_prefix *a, const cidr_prefix *b)
{
    int c;

    if (a->addr.family != b->addr.family) {
        return a->addr.family < b->addr.family ? -1 : 1;
    }
    c = memcmp(a->addr.bytes, b->addr.bytes, 16);
    if (c != 0) {
        return c;
    }
    return (int)a->len - (int)b->len;
}

static int walk_check(const cidr_prefix *p, uintptr_t value, void *ctx)
{
    struct walk_state *w = (struct walk_state *)ctx;
    long idx = model_find(p);

    if (idx < 0 || model[idx].value != value) {
        w->known = 0;
    }
    if (w->have_prev && compare_order(&w->prev, p) >= 0) {
        w->ordered = 0;
    }
    w->prev = *p;
    w->have_prev = 1;
    w->seen++;
    return 0;
}

static void check_lookup(const cidr_set *set, const cidr_addr *a,
                         unsigned long seed, int op)
{
    const struct model_entry *want = model_lookup(model, model_count, a);
    cidr_prefix got;
    uintptr_t value = 0;
    int rc = cidr_set_lookup(set, a, &got, &value);
    int ok;

    if (want == NULL) {
        ok = rc == 0;
    } else {
        ok = rc == 1 && same_prefix(&got, &want->prefix) &&
             value == want->value;
    }
    if (!ok) {
        char buf[CIDR_ADDR_STRLEN];
        (void)cidr_addr_format(a, buf, sizeof buf);
        fprintf(stderr, "seed %lu op %d: lookup %s disagrees with model\n",
                seed, op, buf);
    }
    CHECK(ok);
}

static struct model_entry flat[MAX_ENTRIES];
static size_t flat_count;

static int flat_collect(const cidr_prefix *p, uintptr_t value, void *ctx)
{
    (void)ctx;
    if (flat_count == MAX_ENTRIES) {
        return 1;
    }
    flat[flat_count].prefix = *p;
    flat[flat_count].value = value;
    flat_count++;
    return 0;
}

static void check_aggregate(const cidr_set *original, unsigned long seed)
{
    cidr_set *agg = cidr_set_new();
    int bad_redundant = 0;
    int bad_mergeable = 0;
    size_t i;
    size_t j;
    int mismatches = 0;
    int k;

    for (i = 0; i < model_count; i++) {
        CHECK(cidr_set_insert(agg, &model[i].prefix, model[i].value) ==
              CIDR_OK);
    }
    CHECK(cidr_set_aggregate(agg) == CIDR_OK);
    CHECK(cidr_set_count(agg) <= cidr_set_count(original));

    /* Same value for every address (the matched prefix may differ). */
    for (k = 0; k < 4000; k++) {
        cidr_addr a;
        uintptr_t v1 = 0;
        uintptr_t v2 = 0;
        int r1;
        int r2;

        random_addr(&a, rnd(2) != 0u);
        r1 = cidr_set_lookup(original, &a, NULL, &v1);
        r2 = cidr_set_lookup(agg, &a, NULL, &v2);
        if (r1 != r2 || (r1 == 1 && v1 != v2)) {
            mismatches++;
        }
    }
    if (mismatches != 0) {
        fprintf(stderr, "seed %lu: aggregate changed %d lookups\n", seed,
                mismatches);
    }
    CHECK(mismatches == 0);

    /* No redundant entry and no mergeable sibling pair remains. */
    flat_count = 0;
    CHECK(cidr_set_walk(agg, flat_collect, NULL) == 0);
    for (i = 0; i < flat_count; i++) {
        const cidr_prefix *p = &flat[i].prefix;
        const struct model_entry *cover = NULL;
        cidr_prefix sibling;

        for (j = 0; j < flat_count; j++) {
            const cidr_prefix *q = &flat[j].prefix;
            if (q->len < p->len && model_contains(q, &p->addr) &&
                (cover == NULL || q->len > cover->prefix.len)) {
                cover = &flat[j];
            }
        }
        if (cover != NULL && cover->value == flat[i].value) {
            bad_redundant++;
        }
        if (p->len == 0u) {
            continue;
        }
        sibling = *p;
        {
            unsigned bit = (unsigned)p->len - 1u;
            sibling.addr.bytes[bit / 8u] =
                (uint8_t)(sibling.addr.bytes[bit / 8u] ^ (0x80u >> (bit % 8u)));
        }
        for (j = 0; j < flat_count; j++) {
            if (same_prefix(&flat[j].prefix, &sibling) &&
                flat[j].value == flat[i].value) {
                bad_mergeable++;
            }
        }
    }
    if (bad_redundant != 0 || bad_mergeable != 0) {
        fprintf(stderr, "seed %lu: %d redundant, %d mergeable after aggregate\n",
                seed, bad_redundant, bad_mergeable);
    }
    CHECK(bad_redundant == 0);
    CHECK(bad_mergeable == 0);
    cidr_set_free(agg);
}

int main(int argc, char **argv)
{
    unsigned long first = 1;
    unsigned long last = SEEDS;
    unsigned long seed;

    if (argc > 1) {
        first = last = strtoul(argv[1], NULL, 10);
    }
    for (seed = first; seed <= last; seed++) {
        cidr_set *set = cidr_set_new();
        size_t base = cidr_set_memory(set);
        int op;

        rng_state = seed;
        model_count = 0;
        for (op = 0; op < OPS_PER_SEED; op++) {
            unsigned kind = rnd(10);
            int v6 = rnd(3) == 0;

            if (kind < 4) {
                cidr_prefix p;
                uintptr_t value = (uintptr_t)(rnd(4) + 1u);
                long idx;
                int rc;

                random_prefix(&p, v6);
                idx = model_find(&p);
                if (idx < 0 && model_count == MAX_ENTRIES) {
                    continue;
                }
                rc = cidr_set_insert(set, &p, value);
                if (idx >= 0) {
                    CHECK(rc == CIDR_REPLACED);
                    model[idx].value = value;
                } else {
                    CHECK(rc == CIDR_OK);
                    model[model_count].prefix = p;
                    model[model_count].value = value;
                    model_count++;
                }
            } else if (kind < 6) {
                cidr_prefix p;
                uintptr_t got = 0;
                long idx;
                int rc;

                if (model_count > 0u && rnd(2) == 0u) {
                    p = model[rnd((unsigned)model_count)].prefix;
                } else {
                    random_prefix(&p, v6);
                }
                idx = model_find(&p);
                rc = cidr_set_remove(set, &p, &got);
                if (idx >= 0) {
                    CHECK(rc == CIDR_OK);
                    CHECK(got == model[idx].value);
                    model[idx] = model[model_count - 1u];
                    model_count--;
                } else {
                    CHECK(rc == CIDR_ERR_NOTFOUND);
                }
            } else {
                cidr_addr a;
                random_addr(&a, v6);
                check_lookup(set, &a, seed, op);
            }
            CHECK(cidr_set_count(set) == model_count);

            if (op % 1000 == 999) {
                struct walk_state w;
                size_t i;

                memset(&w, 0, sizeof w);
                w.ordered = 1;
                w.known = 1;
                CHECK(cidr_set_walk(set, walk_check, &w) == 0);
                CHECK(w.seen == model_count);
                CHECK(w.ordered);
                CHECK(w.known);
                for (i = 0; i < model_count; i++) {
                    uintptr_t v = 0;
                    CHECK(cidr_set_get(set, &model[i].prefix, &v) == CIDR_OK);
                    CHECK(v == model[i].value);
                    /* Sampled: a stored prefix's network address. */
                    if (i % 8u == 0u) {
                        check_lookup(set, &model[i].prefix.addr, seed, op);
                    }
                }
            }
        }

        check_aggregate(set, seed);

        /* Removing everything must free every node. */
        while (model_count > 0u) {
            model_count--;
            CHECK(cidr_set_remove(set, &model[model_count].prefix, NULL) ==
                  CIDR_OK);
        }
        CHECK(cidr_set_count(set) == 0u);
        CHECK(cidr_set_memory(set) == base);
        cidr_set_free(set);
    }
    return check_summary("test_random");
}
