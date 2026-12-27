/*
 * cidrset - IPv4/IPv6 CIDR sets with longest-prefix match.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef CIDRSET_CIDRSET_H
#define CIDRSET_CIDRSET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) && defined(CIDRSET_SHARED)
#  if defined(CIDRSET_BUILDING)
#    define CIDRSET_API __declspec(dllexport)
#  else
#    define CIDRSET_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__) && defined(CIDRSET_SHARED)
#  define CIDRSET_API __attribute__((visibility("default")))
#else
#  define CIDRSET_API
#endif

#define CIDRSET_VERSION_MAJOR 0
#define CIDRSET_VERSION_MINOR 1
#define CIDRSET_VERSION_PATCH 0
#define CIDRSET_VERSION_STRING "0.1.0"

/* Address families. The values are the IP version numbers. */
#define CIDR_AF_INET 4
#define CIDR_AF_INET6 6

/* Buffer sizes (including the terminating NUL) that always suffice for the
 * formatting functions. */
#define CIDR_ADDR_STRLEN 46
#define CIDR_PREFIX_STRLEN 50

/* Return codes. Errors are negative. */
enum cidr_status {
    CIDR_OK = 0,
    CIDR_REPLACED = 1,      /* insert: prefix existed, value was replaced */
    CIDR_ERR_SYNTAX = -1,   /* malformed address or prefix text */
    CIDR_ERR_HOSTBITS = -2, /* bits beyond the prefix length are set */
    CIDR_ERR_NOMEM = -3,    /* allocation failed */
    CIDR_ERR_NOTFOUND = -4, /* prefix not present */
    CIDR_ERR_INVALID = -5   /* bad argument (NULL, unknown family, length) */
};

/* Parse flags. */
/* Accept prefixes with host bits set and clear them ("192.0.2.1/24" becomes
 * 192.0.2.0/24) instead of failing with CIDR_ERR_HOSTBITS. */
#define CIDR_PARSE_LENIENT 0x1u
/* Convert IPv4-mapped IPv6 (::ffff:a.b.c.d, and ::ffff:0:0/96 or longer
 * prefixes) to plain IPv4. */
#define CIDR_PARSE_V4MAPPED 0x2u
/* cidr_prefix_parse: require an explicit "/len". By default a bare address is
 * accepted as a host prefix (/32 or /128). */
#define CIDR_PARSE_NO_BARE 0x4u

/* An IPv4 or IPv6 address. `bytes` is in network byte order; IPv4 uses the
 * first four bytes and the library keeps the rest zero. */
typedef struct cidr_addr {
    uint8_t family; /* CIDR_AF_INET or CIDR_AF_INET6 */
    uint8_t bytes[16];
} cidr_addr;

/* A network prefix. All bits after `len` are zero. */
typedef struct cidr_prefix {
    cidr_addr addr;
    uint8_t len; /* 0..32 for IPv4, 0..128 for IPv6 */
} cidr_prefix;

/* ---- Addresses and prefixes ------------------------------------------ */

/* Parses exactly `n` bytes of `s` (no NUL terminator needed, no surrounding
 * whitespace allowed). IPv4 must be four decimal octets without leading
 * zeros; IPv6 follows RFC 4291 text forms (including an embedded IPv4 tail).
 * Zone identifiers ("%eth0") are rejected. */
CIDRSET_API int cidr_addr_parse(const char *s, size_t n, cidr_addr *out,
                                unsigned flags);

/* Parses "address/len" (or a bare address, see CIDR_PARSE_NO_BARE). The
 * length must be decimal without leading zeros. */
CIDRSET_API int cidr_prefix_parse(const char *s, size_t n, cidr_prefix *out,
                                  unsigned flags);

/* Writes the canonical text form (dotted quad, or RFC 5952 for IPv6, which
 * prints IPv4-mapped addresses as ::ffff:a.b.c.d) and a NUL terminator.
 * Returns the length without the NUL, or 0 if the buffer is too small or the
 * input is invalid. */
CIDRSET_API size_t cidr_addr_format(const cidr_addr *addr, char *buf,
                                    size_t size);
CIDRSET_API size_t cidr_prefix_format(const cidr_prefix *prefix, char *buf,
                                      size_t size);

/* Builds a prefix from an address and length, clearing host bits.
 * Returns CIDR_OK or CIDR_ERR_INVALID. */
CIDRSET_API int cidr_prefix_init(cidr_prefix *out, const cidr_addr *addr,
                                 unsigned len);

/* Returns 1 if `addr` lies inside `prefix` (same family), 0 otherwise. */
CIDRSET_API int cidr_prefix_contains(const cidr_prefix *prefix,
                                     const cidr_addr *addr);

/* If `addr` is IPv4-mapped IPv6, converts it to IPv4 in place and returns 1;
 * otherwise leaves it unchanged and returns 0. */
CIDRSET_API int cidr_addr_unmap(cidr_addr *addr);

/* Static, human-readable description of a return code. */
CIDRSET_API const char *cidr_strerror(int code);

/* Library version string, e.g. "0.1.0". */
CIDRSET_API const char *cidr_version(void);

/* ---- Prefix sets --------------------------------------------------------- */

typedef struct cidr_set cidr_set;

/* Callback for cidr_set_walk. Return non-zero to stop the walk; that value
 * is then returned by cidr_set_walk (use positive values). The set must not
 * be modified from inside the callback. */
typedef int (*cidr_walk_fn)(const cidr_prefix *prefix, uintptr_t value,
                            void *ctx);

/* Creates an empty set, or returns NULL if allocation fails. */
CIDRSET_API cidr_set *cidr_set_new(void);

/* Frees the set and all of its nodes. NULL is allowed. */
CIDRSET_API void cidr_set_free(cidr_set *set);

/* Removes every prefix. */
CIDRSET_API void cidr_set_clear(cidr_set *set);

/* Inserts `prefix` with `value`. Returns CIDR_OK for a new prefix,
 * CIDR_REPLACED if it was present (its value is overwritten),
 * CIDR_ERR_HOSTBITS if bits after the length are set, CIDR_ERR_INVALID or
 * CIDR_ERR_NOMEM. */
CIDRSET_API int cidr_set_insert(cidr_set *set, const cidr_prefix *prefix,
                                uintptr_t value);

/* Removes exactly `prefix`. On success stores its value in `*value` (if not
 * NULL) and returns CIDR_OK; otherwise CIDR_ERR_NOTFOUND or an error. */
CIDRSET_API int cidr_set_remove(cidr_set *set, const cidr_prefix *prefix,
                                uintptr_t *value);

/* Exact-match lookup: CIDR_OK (value stored if `value` is not NULL) or
 * CIDR_ERR_NOTFOUND. */
CIDRSET_API int cidr_set_get(const cidr_set *set, const cidr_prefix *prefix,
                             uintptr_t *value);

/* Longest-prefix match. Returns 1 if some prefix contains `addr` (the most
 * specific one is stored in `*match` and its value in `*value`; either may be
 * NULL), 0 if none does, or CIDR_ERR_INVALID. IPv4-mapped IPv6 addresses
 * are not converted implicitly; see cidr_addr_unmap. */
CIDRSET_API int cidr_set_lookup(const cidr_set *set, const cidr_addr *addr,
                                cidr_prefix *match, uintptr_t *value);

/* Returns 1 if any prefix contains `addr`, 0 otherwise. */
CIDRSET_API int cidr_set_contains(const cidr_set *set, const cidr_addr *addr);

/* Number of prefixes stored. */
CIDRSET_API size_t cidr_set_count(const cidr_set *set);

/* Bytes currently allocated by the set (structure plus trie nodes). */
CIDRSET_API size_t cidr_set_memory(const cidr_set *set);

/* Visits every prefix: IPv4 first, then IPv6; within a family in ascending
 * address order, a covering prefix before the prefixes it contains. Returns
 * 0 after a full walk or the callback's non-zero return value. */
CIDRSET_API int cidr_set_walk(const cidr_set *set, cidr_walk_fn fn,
                              void *ctx);

/* Rewrites the set into fewer prefixes without changing the result of
 * cidr_set_lookup for any address: a prefix whose nearest covering prefix
 * has the same value is dropped, and two sibling prefixes with the same
 * value are merged into their parent (repeatedly, so four /26 become one
 * /24). The matched prefix reported by a lookup may become shorter; the
 * value never changes. Values are compared as plain integers. Returns
 * CIDR_OK or CIDR_ERR_NOMEM; on failure the set is still valid and
 * lookup-equivalent, just possibly not fully aggregated. */
CIDRSET_API int cidr_set_aggregate(cidr_set *set);

#ifdef __cplusplus
}
#endif

#endif /* CIDRSET_CIDRSET_H */
