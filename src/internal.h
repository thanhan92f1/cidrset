/*
 * Internal helpers shared between the cidrset translation units.
 * Not part of the public API.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef CIDRSET_INTERNAL_H
#define CIDRSET_INTERNAL_H

#include "cidrset/cidrset.h"

/* Number of address bits for a family, or 0 if the family is unknown. */
unsigned cidr_priv_maxbits(int family);

/* Clears every bit at position >= len (and every byte past the family's
 * width) in a 16-byte key. */
void cidr_priv_mask(uint8_t key[16], unsigned len, unsigned maxbits);

/* Returns 1 if no bit at position >= len (below maxbits) is set. */
int cidr_priv_hostbits_clear(const uint8_t key[16], unsigned len,
                             unsigned maxbits);

#endif /* CIDRSET_INTERNAL_H */
