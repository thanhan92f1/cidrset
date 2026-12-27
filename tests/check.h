/*
 * Minimal test harness: no dependencies, works with every compiler in CI.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef CIDRSET_TEST_CHECK_H
#define CIDRSET_TEST_CHECK_H

#include <stdio.h>

static int check_total;
static int check_failed;

static void check_at(int ok, const char *what, const char *file, int line)
{
    check_total++;
    if (!ok) {
        check_failed++;
        fprintf(stderr, "%s:%d: FAILED: %s\n", file, line, what);
    }
}

#define CHECK(cond) check_at((cond) != 0, #cond, __FILE__, __LINE__)

static int check_summary(const char *name)
{
    printf("%s: %d checks, %d failed\n", name, check_total, check_failed);
    return check_failed == 0 ? 0 : 1;
}

#endif /* CIDRSET_TEST_CHECK_H */
