/*
 * Path-compressed binary radix trie, one per address family.
 *
 * Every node represents a prefix (key, len). A node either carries a value
 * or is a "glue" node that exists only to branch; glue nodes always have two
 * children. A child's prefix extends its parent's prefix, and it hangs off
 * child[b] where b is the child's bit at position parent->len. Because each
 * level strictly increases the prefix length, a path has at most 129 nodes.
 *
 * SPDX-License-Identifier: MIT
 */
#include "internal.h"

#include <stdlib.h>
#include <string.h>

/* Upper bound for the explicit traversal stacks: path length (<= 129 nodes)
 * plus one pending sibling per level. */
#define CIDR_STACK_DEPTH 272

struct cidr_node {
    struct cidr_node *child[2];
    uintptr_t value;
    uint8_t key[16];
    uint8_t len;
    uint8_t has_value;
};

struct cidr_set {
    struct cidr_node *root[2]; /* [0] IPv4, [1] IPv6 */
    size_t count;              /* prefixes with a value */
    size_t nodes;              /* allocated nodes, including glue */
};

static int family_index(int family)
{
    return family == CIDR_AF_INET ? 0 : 1;
}

static unsigned get_bit(const uint8_t *key, unsigned i)
{
    return ((unsigned)key[i >> 3] >> (7u - (i & 7u))) & 1u;
}

/* Number of leading bits shared by a and b, capped at limit. Bytes before
 * from / 8 are assumed equal (already verified by the caller). */
static unsigned common_bits(const uint8_t *a, const uint8_t *b, unsigned from,
                            unsigned limit)
{
    unsigned nbytes = (limit + 7u) / 8u;
    unsigned i;

    for (i = from / 8u; i < nbytes; i++) {
        unsigned x = (unsigned)(a[i] ^ b[i]);
        if (x != 0u) {
            unsigned bit = i * 8u;
            while ((x & 0x80u) == 0u) {
                x <<= 1;
                bit++;
            }
            return bit < limit ? bit : limit;
        }
    }
    return limit;
}

static struct cidr_node *node_new(cidr_set *set, const uint8_t *key,
                                  unsigned len, unsigned maxbits)
{
    struct cidr_node *n = (struct cidr_node *)calloc(1, sizeof *n);

    if (n == NULL) {
        return NULL;
    }
    memcpy(n->key, key, sizeof n->key);
    cidr_priv_mask(n->key, len, maxbits);
    n->len = (uint8_t)len;
    set->nodes++;
    return n;
}

static void node_free(cidr_set *set, struct cidr_node *n)
{
    free(n);
    set->nodes--;
}

static void free_tree(cidr_set *set, struct cidr_node *root)
{
    struct cidr_node *stack[CIDR_STACK_DEPTH];
    size_t top = 0;

    if (root != NULL) {
        stack[top++] = root;
    }
    while (top > 0u) {
        struct cidr_node *n = stack[--top];
        if (n->child[0] != NULL) {
            stack[top++] = n->child[0];
        }
        if (n->child[1] != NULL) {
            stack[top++] = n->child[1];
        }
        node_free(set, n);
    }
}

static int check_prefix(const cidr_prefix *p, unsigned *maxbits)
{
    unsigned mb;

    if (p == NULL) {
        return CIDR_ERR_INVALID;
    }
    mb = cidr_priv_maxbits(p->addr.family);
    if (mb == 0u || p->len > mb) {
        return CIDR_ERR_INVALID;
    }
    if (!cidr_priv_hostbits_clear(p->addr.bytes, p->len, mb)) {
        return CIDR_ERR_HOSTBITS;
    }
    *maxbits = mb;
    return CIDR_OK;
}

/* Deepest node with a value whose prefix contains key and whose length is
 * at most limit (limit <= maxbits of the family). */
static const struct cidr_node *longest_match(const struct cidr_node *n,
                                             const uint8_t *key,
                                             unsigned limit)
{
    const struct cidr_node *best = NULL;
    unsigned verified = 0;

    while (n != NULL && n->len <= limit) {
        if (common_bits(n->key, key, verified, n->len) < n->len) {
            break;
        }
        verified = n->len;
        if (n->has_value) {
            best = n;
        }
        if (n->len == limit) {
            break;
        }
        n = n->child[get_bit(key, n->len)];
    }
    return best;
}

static const struct cidr_node *find_exact(const cidr_set *set,
                                          const cidr_prefix *p)
{
    const struct cidr_node *n = set->root[family_index(p->addr.family)];
    unsigned len = p->len;
    unsigned verified = 0;

    while (n != NULL && n->len <= len) {
        if (common_bits(n->key, p->addr.bytes, verified, n->len) < n->len) {
            return NULL;
        }
        if (n->len == len) {
            return n->has_value ? n : NULL;
        }
        verified = n->len;
        n = n->child[get_bit(p->addr.bytes, n->len)];
    }
    return NULL;
}

cidr_set *cidr_set_new(void)
{
    cidr_set *set = (cidr_set *)calloc(1, sizeof *set);

    return set;
}

void cidr_set_clear(cidr_set *set)
{
    int f;

    if (set == NULL) {
        return;
    }
    for (f = 0; f < 2; f++) {
        free_tree(set, set->root[f]);
        set->root[f] = NULL;
    }
    set->count = 0;
}

void cidr_set_free(cidr_set *set)
{
    if (set == NULL) {
        return;
    }
    cidr_set_clear(set);
    free(set);
}

int cidr_set_insert(cidr_set *set, const cidr_prefix *prefix,
                    uintptr_t value)
{
    struct cidr_node **link;
    struct cidr_node *fresh;
    unsigned maxbits = 0;
    unsigned len;
    unsigned verified = 0;
    int rc;

    if (set == NULL) {
        return CIDR_ERR_INVALID;
    }
    rc = check_prefix(prefix, &maxbits);
    if (rc != CIDR_OK) {
        return rc;
    }
    len = prefix->len;
    link = &set->root[family_index(prefix->addr.family)];

    while (*link != NULL) {
        struct cidr_node *n = *link;
        unsigned nlen = n->len;
        unsigned cpl = common_bits(n->key, prefix->addr.bytes, verified,
                                   nlen < len ? nlen : len);

        if (cpl < nlen) {
            if (cpl == len) {
                /* The new prefix is an ancestor of n. */
                fresh = node_new(set, prefix->addr.bytes, len, maxbits);
                if (fresh == NULL) {
                    return CIDR_ERR_NOMEM;
                }
                fresh->child[get_bit(n->key, len)] = n;
            } else {
                /* They diverge at bit cpl: add a glue node there. */
                struct cidr_node *leaf;
                struct cidr_node *glue;

                leaf = node_new(set, prefix->addr.bytes, len, maxbits);
                if (leaf == NULL) {
                    return CIDR_ERR_NOMEM;
                }
                glue = node_new(set, prefix->addr.bytes, cpl, maxbits);
                if (glue == NULL) {
                    node_free(set, leaf);
                    return CIDR_ERR_NOMEM;
                }
                glue->child[get_bit(prefix->addr.bytes, cpl)] = leaf;
                glue->child[get_bit(n->key, cpl)] = n;
                *link = glue;
                fresh = leaf;
            }
            if (*link == n) {
                *link = fresh;
            }
            fresh->has_value = 1;
            fresh->value = value;
            set->count++;
            return CIDR_OK;
        }
        if (nlen == len) {
            if (n->has_value) {
                n->value = value;
                return CIDR_REPLACED;
            }
            n->has_value = 1;
            n->value = value;
            set->count++;
            return CIDR_OK;
        }
        verified = nlen;
        link = &n->child[get_bit(prefix->addr.bytes, nlen)];
    }

    fresh = node_new(set, prefix->addr.bytes, len, maxbits);
    if (fresh == NULL) {
        return CIDR_ERR_NOMEM;
    }
    fresh->has_value = 1;
    fresh->value = value;
    *link = fresh;
    set->count++;
    return CIDR_OK;
}

int cidr_set_remove(cidr_set *set, const cidr_prefix *prefix,
                    uintptr_t *value)
{
    struct cidr_node **link;
    struct cidr_node **parent_link = NULL;
    struct cidr_node *n = NULL;
    unsigned maxbits = 0;
    unsigned len;
    unsigned verified = 0;
    int rc;

    if (set == NULL) {
        return CIDR_ERR_INVALID;
    }
    rc = check_prefix(prefix, &maxbits);
    if (rc != CIDR_OK) {
        return rc;
    }
    len = prefix->len;
    link = &set->root[family_index(prefix->addr.family)];
    for (;;) {
        n = *link;
        if (n == NULL || n->len > len ||
            common_bits(n->key, prefix->addr.bytes, verified, n->len) <
                n->len) {
            return CIDR_ERR_NOTFOUND;
        }
        if (n->len == len) {
            break;
        }
        verified = n->len;
        parent_link = link;
        link = &n->child[get_bit(prefix->addr.bytes, n->len)];
    }
    if (!n->has_value) {
        return CIDR_ERR_NOTFOUND;
    }
    if (value != NULL) {
        *value = n->value;
    }
    n->has_value = 0;
    n->value = 0;
    set->count--;

    if (n->child[0] != NULL && n->child[1] != NULL) {
        return CIDR_OK; /* keeps branching: becomes a glue node */
    }
    *link = n->child[0] != NULL ? n->child[0] : n->child[1];
    node_free(set, n);

    /* A glue parent that lost a child no longer branches: splice it out. */
    if (parent_link != NULL) {
        struct cidr_node *parent = *parent_link;
        if (!parent->has_value &&
            (parent->child[0] == NULL || parent->child[1] == NULL)) {
            *parent_link =
                parent->child[0] != NULL ? parent->child[0] : parent->child[1];
            node_free(set, parent);
        }
    }
    return CIDR_OK;
}

int cidr_set_get(const cidr_set *set, const cidr_prefix *prefix,
                 uintptr_t *value)
{
    const struct cidr_node *n;
    unsigned maxbits = 0;
    int rc;

    if (set == NULL) {
        return CIDR_ERR_INVALID;
    }
    rc = check_prefix(prefix, &maxbits);
    if (rc != CIDR_OK) {
        return rc;
    }
    n = find_exact(set, prefix);
    if (n == NULL) {
        return CIDR_ERR_NOTFOUND;
    }
    if (value != NULL) {
        *value = n->value;
    }
    return CIDR_OK;
}

int cidr_set_lookup(const cidr_set *set, const cidr_addr *addr,
                    cidr_prefix *match, uintptr_t *value)
{
    const struct cidr_node *best;
    unsigned maxbits;

    if (set == NULL || addr == NULL) {
        return CIDR_ERR_INVALID;
    }
    maxbits = cidr_priv_maxbits(addr->family);
    if (maxbits == 0u) {
        return CIDR_ERR_INVALID;
    }
    best = longest_match(set->root[family_index(addr->family)], addr->bytes,
                         maxbits);
    if (best == NULL) {
        return 0;
    }
    if (match != NULL) {
        memset(match, 0, sizeof *match);
        match->addr.family = addr->family;
        memcpy(match->addr.bytes, best->key, sizeof match->addr.bytes);
        match->len = best->len;
    }
    if (value != NULL) {
        *value = best->value;
    }
    return 1;
}

int cidr_set_contains(const cidr_set *set, const cidr_addr *addr)
{
    return cidr_set_lookup(set, addr, NULL, NULL) == 1;
}

size_t cidr_set_count(const cidr_set *set)
{
    return set != NULL ? set->count : 0u;
}

size_t cidr_set_memory(const cidr_set *set)
{
    if (set == NULL) {
        return 0;
    }
    return sizeof *set + set->nodes * sizeof(struct cidr_node);
}

static int walk_tree(const struct cidr_node *root, int family,
                     cidr_walk_fn fn, void *ctx)
{
    const struct cidr_node *stack[CIDR_STACK_DEPTH];
    size_t top = 0;

    if (root != NULL) {
        stack[top++] = root;
    }
    while (top > 0u) {
        const struct cidr_node *n = stack[--top];

        if (n->has_value) {
            cidr_prefix p;
            int rc;

            memset(&p, 0, sizeof p);
            p.addr.family = (uint8_t)family;
            memcpy(p.addr.bytes, n->key, sizeof p.addr.bytes);
            p.len = n->len;
            rc = fn(&p, n->value, ctx);
            if (rc != 0) {
                return rc;
            }
        }
        /* Push the 1-branch first so the 0-branch is visited first. */
        if (n->child[1] != NULL) {
            stack[top++] = n->child[1];
        }
        if (n->child[0] != NULL) {
            stack[top++] = n->child[0];
        }
    }
    return 0;
}

int cidr_set_walk(const cidr_set *set, cidr_walk_fn fn, void *ctx)
{
    int rc;

    if (set == NULL || fn == NULL) {
        return CIDR_ERR_INVALID;
    }
    rc = walk_tree(set->root[0], CIDR_AF_INET, fn, ctx);
    if (rc != 0) {
        return rc;
    }
    return walk_tree(set->root[1], CIDR_AF_INET6, fn, ctx);
}

/* ---- Aggregation ------------------------------------------------------- */

struct agg_entry {
    cidr_prefix prefix;
    uintptr_t value;
};

struct agg_list {
    struct agg_entry *items;
    size_t count;
    size_t cap;
    int len; /* only collect prefixes of this length; -1 for all */
    int oom;
};

static int agg_collect(const cidr_prefix *p, uintptr_t value, void *ctx)
{
    struct agg_list *list = (struct agg_list *)ctx;

    if (list->len >= 0 && (int)p->len != list->len) {
        return 0;
    }
    if (list->count == list->cap) {
        size_t cap = list->cap != 0u ? list->cap * 2u : 64u;
        struct agg_entry *items;

        if (cap > SIZE_MAX / sizeof *items) {
            list->oom = 1;
            return 1;
        }
        items = (struct agg_entry *)realloc(list->items, cap * sizeof *items);
        if (items == NULL) {
            list->oom = 1;
            return 1;
        }
        list->items = items;
        list->cap = cap;
    }
    list->items[list->count].prefix = *p;
    list->items[list->count].value = value;
    list->count++;
    return 0;
}

/* Merges same-valued sibling pairs of length len into their parent. */
static int agg_merge_level(cidr_set *set, int f, int len,
                           struct agg_list *list)
{
    unsigned bit = (unsigned)len - 1u;
    size_t i;

    list->count = 0;
    list->len = len;
    (void)walk_tree(set->root[f], f == 0 ? CIDR_AF_INET : CIDR_AF_INET6,
                    agg_collect, list);
    if (list->oom) {
        return CIDR_ERR_NOMEM;
    }
    for (i = 0; i < list->count; i++) {
        const cidr_prefix *left = &list->items[i].prefix;
        uintptr_t value = list->items[i].value;
        uintptr_t other = 0;
        cidr_prefix right;
        cidr_prefix parent;
        int rc;

        if (get_bit(left->addr.bytes, bit) != 0u) {
            continue; /* handled together with its left sibling */
        }
        right = *left;
        right.addr.bytes[bit >> 3] = (uint8_t)(right.addr.bytes[bit >> 3] |
                                               (0x80u >> (bit & 7u)));
        if (cidr_set_get(set, &right, &other) != CIDR_OK || other != value) {
            continue;
        }
        /* Both halves exist, so a node for the parent exists too and this
         * insert does not allocate; it may overwrite a parent value that no
         * address could reach any more. */
        parent = *left;
        parent.len = (uint8_t)(len - 1);
        rc = cidr_set_insert(set, &parent, value);
        if (rc < 0) {
            return rc;
        }
        (void)cidr_set_remove(set, left, NULL);
        (void)cidr_set_remove(set, &right, NULL);
    }
    return CIDR_OK;
}

/* Drops prefixes whose nearest covering prefix carries the same value.
 * Removing such a prefix never changes the nearest covering value seen by
 * any other prefix, so a single pass is enough. */
static int agg_drop_redundant(cidr_set *set, struct agg_list *list)
{
    size_t i;

    list->count = 0;
    list->len = -1;
    (void)cidr_set_walk(set, agg_collect, list);
    if (list->oom) {
        return CIDR_ERR_NOMEM;
    }
    for (i = 0; i < list->count; i++) {
        const cidr_prefix *p = &list->items[i].prefix;
        const struct cidr_node *cover;

        if (p->len == 0u) {
            continue;
        }
        cover = longest_match(set->root[family_index(p->addr.family)],
                              p->addr.bytes, (unsigned)p->len - 1u);
        if (cover != NULL && cover->value == list->items[i].value) {
            (void)cidr_set_remove(set, p, NULL);
        }
    }
    return CIDR_OK;
}

int cidr_set_aggregate(cidr_set *set)
{
    struct agg_list list;
    int rc = CIDR_OK;
    int f;

    if (set == NULL) {
        return CIDR_ERR_INVALID;
    }
    memset(&list, 0, sizeof list);
    /* Longest prefixes first, so merged parents are themselves considered
     * for merging at the next shorter length. */
    for (f = 0; f < 2 && rc == CIDR_OK; f++) {
        int len;
        for (len = f == 0 ? 32 : 128; len >= 1 && rc == CIDR_OK; len--) {
            rc = agg_merge_level(set, f, len, &list);
        }
    }
    if (rc == CIDR_OK) {
        rc = agg_drop_redundant(set, &list);
    }
    free(list.items);
    return rc;
}
