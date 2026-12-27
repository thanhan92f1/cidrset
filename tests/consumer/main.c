/* Smoke test for an installed cidrset (CMake package or pkg-config). */
#include <cidrset/cidrset.h>

#include <stdio.h>
#include <string.h>

int main(void)
{
    static const char block[] = "2001:db8::/32";
    static const char addr[] = "2001:db8::1";
    cidr_set *set = cidr_set_new();
    cidr_prefix p;
    cidr_addr a;
    int ok;

    if (set == NULL ||
        cidr_prefix_parse(block, strlen(block), &p, 0) != CIDR_OK ||
        cidr_set_insert(set, &p, 1) != CIDR_OK ||
        cidr_addr_parse(addr, strlen(addr), &a, 0) != CIDR_OK) {
        fputs("setup failed\n", stderr);
        cidr_set_free(set);
        return 1;
    }
    ok = cidr_set_contains(set, &a) == 1;
    printf("cidrset %s: %s %s %s\n", cidr_version(), addr,
           ok ? "is in" : "is NOT in", block);
    cidr_set_free(set);
    return ok ? 0 : 1;
}
