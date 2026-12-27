# cidrset

[![CI](https://github.com/thanhan92f1/cidrset/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/cidrset/actions/workflows/ci.yml)

A small, portable C99 library for answering "is this IP address inside any of
these N CIDR blocks, and which one is the most specific?" for both IPv4 and
IPv6, plus `cidrmatch`, a grep-like command line tool built on it.

* C99, no dependencies beyond libc; builds warning-free with GCC, Clang and MSVC.
* Path-compressed binary radix trie per address family: insert, remove, exact
  get, **longest-prefix match**, ordered iteration, memory accounting.
* One user value (`uintptr_t`) per prefix.
* Strict parsing: no leading zeros, host bits set is an error unless you ask for
  lenient parsing, zone IDs rejected; IPv4-mapped IPv6 handling; RFC 5952
  output.
* Aggregation that merges adjacent prefixes and drops redundant ones without
  changing any lookup result.

## Why

Log processors, firewall tooling, rate limiters and web servers keep needing
the same primitive: match an address against a list of networks, ideally with
longest-prefix-match semantics so that a more specific block can override a
broader one. In C the usual answers are a hand-rolled mask-and-compare loop
over every block (linear in the number of blocks, and usually IPv4 only), or a
radix tree buried inside a large project that is not packaged for reuse.

* "Check if an IP address is in a subnet" questions for C on Stack Overflow are
  answered with a single mask comparison, e.g.
  <https://stackoverflow.com/a/10283942>. That does not scale to thousands of
  blocks and leaves IPv6 out.
* Suricata ships a capable radix tree (`src/util-radix-tree.c`) and NetBSD NPF
  has `lpm.c`, but both are internal to their projects.
* Go users reach for packages such as
  [cidranger](https://github.com/yl2chen/cidranger); cidrset aims to be the
  equivalent dependency-free building block for C.

## Install

### Prebuilt archives

Each [release](https://github.com/thanhan92f1/cidrset/releases) has archives
for Linux x86_64 (statically linked `cidrmatch`), macOS arm64 and Windows x64
(MSVC, dynamic CRT) containing `bin/cidrmatch`, the static library, the header,
a CMake package and a pkg-config file. Check them against `SHA256SUMS`.

### From source

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build
cmake --install build --prefix /usr/local
```

Options: `-DBUILD_SHARED_LIBS=ON`, `-DCIDRSET_BUILD_TOOLS=OFF`,
`-DCIDRSET_BUILD_TESTS=OFF`, `-DCIDRSET_BUILD_BENCH=ON`.

### Using it

CMake (installed, or vendored with `add_subdirectory`):

```cmake
find_package(cidrset 0.1 REQUIRED)
target_link_libraries(app PRIVATE cidrset::cidrset)
```

pkg-config:

```sh
cc app.c $(pkg-config --cflags --libs cidrset)
```

Or copy `include/cidrset/cidrset.h`, `src/addr.c`, `src/set.c` and
`src/internal.h` into your tree.

## Library example

```c
#include <cidrset/cidrset.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    static const char *blocks[] = {"192.0.2.0/24", "192.0.2.128/25",
                                   "2001:db8::/32"};
    cidr_set *set = cidr_set_new();
    cidr_prefix p, match;
    cidr_addr a;
    uintptr_t value;
    char text[CIDR_PREFIX_STRLEN];

    for (size_t i = 0; i < 3; i++) {
        if (cidr_prefix_parse(blocks[i], strlen(blocks[i]), &p, 0) != CIDR_OK)
            return 1;
        cidr_set_insert(set, &p, (uintptr_t)i); /* value: any integer/pointer */
    }

    cidr_addr_parse("192.0.2.200", 11, &a, 0);
    if (cidr_set_lookup(set, &a, &match, &value) == 1) {
        cidr_prefix_format(&match, text, sizeof text);
        printf("%s (value %lu)\n", text, (unsigned long)value);
        /* prints: 192.0.2.128/25 (value 1) */
    }
    cidr_set_free(set);
    return 0;
}
```

Highlights of the API (all in [`cidrset.h`](include/cidrset/cidrset.h)):

| Function | Purpose |
|---|---|
| `cidr_addr_parse`, `cidr_prefix_parse` | Parse exactly `n` bytes (no NUL needed). Flags: `CIDR_PARSE_LENIENT` (clear host bits instead of failing), `CIDR_PARSE_V4MAPPED` (turn `::ffff:a.b.c.d` into IPv4), `CIDR_PARSE_NO_BARE` (require `/len`). |
| `cidr_addr_format`, `cidr_prefix_format` | Canonical text (RFC 5952 for IPv6). |
| `cidr_set_insert` / `remove` / `get` | Exact-prefix operations; insert returns `CIDR_REPLACED` when overwriting. |
| `cidr_set_lookup`, `cidr_set_contains` | Longest-prefix match for an address. |
| `cidr_set_walk` | Ordered iteration (IPv4 then IPv6, ascending, covering prefix first). |
| `cidr_set_aggregate` | Merge same-valued siblings, drop redundant prefixes; lookup values unchanged. |
| `cidr_set_count`, `cidr_set_memory` | Size and bytes allocated. |

Errors are negative `CIDR_ERR_*` codes; `cidr_strerror` describes them.

## cidrmatch

```text
cidrmatch [OPTIONS] -f BLOCKS [FILE...]
  -f FILE   blocks file (one CIDR per line, '#' comments, extra fields ignored)
  -b CIDR   add a single block (repeatable)
  -k N      take the address from field N (default 1; 0 = whole line)
  -d C      field delimiter (default: runs of blanks)
  -v        invert: print lines that do NOT match
  -c        count selected lines
  -p        prefix each line with the matched block and a tab
  -L        accept blocks with host bits set
  -A        print the aggregated block list and exit
```

Exit status follows grep: 0 if a line was selected, 1 if none, 2 on error.

```sh
# Requests from listed networks in an access log (client IP is field 1)
cidrmatch -f blocks.txt access.log

# Everything NOT from those networks, counted
cidrmatch -vc -f blocks.txt access.log

# CSV with the address in column 2, show which block matched
cidrmatch -p -d , -k 2 -b 192.0.2.0/24 -b 2001:db8::/32 clients.csv

# Shrink a block list
cidrmatch -A -f blocks.txt
```

IPv4-mapped IPv6 (`::ffff:192.0.2.1`) in the input and in block lists is
treated as IPv4, and a field wrapped in brackets (`[2001:db8::1]`) is
unwrapped. Lines whose field is not an address never match (so `-v` prints
them).

## Performance

Numbers from the CI benchmark job (`bench/bench.c`, built with
`-DCMAKE_BUILD_TYPE=Release`) on a GitHub-hosted `ubuntu-latest` runner:
Linux x86_64, 4 vCPU Intel Xeon 6973P-C, GCC 15.2, single thread, measured
with `clock()`
([run 52103035114](https://github.com/thanhan92f1/cidrset/actions/runs/52103035114)).
Random IPv4 prefixes with a mix of lengths (/8 to /32); half of the queries
fall inside a stored prefix. Shared runners are noisy, so treat these as rough.

| Prefixes | Family | Method | Lookups/s |
|---:|---|---|---:|
| 1,000 | IPv4 | cidr_set | 8.1 M |
| 1,000 | IPv4 | linear scan | 3.3 M |
| 100,000 | IPv4 | cidr_set | 2.4 M |
| 100,000 | IPv4 | linear scan | 0.027 M |
| 100,000 | IPv6 | cidr_set | 11.1 M |

Memory in that run: about 94 KB for 1,000 IPv4 prefixes and 8.4 MB for
~97,000 (one 48-byte node per prefix plus branching nodes, on 64-bit). Every
CI run prints a fresh table in its job summary.

## Limitations

* Not thread-safe for concurrent writers. Concurrent lookups are fine as long
  as nothing modifies the set at the same time.
* Nodes are allocated individually with `malloc`; very large sets (millions of
  prefixes) would benefit from a pool allocator, which is not provided.
* Plain binary trie (one bit per level after path compression): lookups cost
  up to 32/128 node visits in the worst case. Multibit tries (as in kernel
  routing tables) are faster but use more memory and code.
* `cidr_set_aggregate` compares values as integers; it does not know what your
  pointers point to.
* Aggregation removes redundant prefixes and merges siblings; it does not
  search for the theoretically smallest equivalent set (which may need
  "exception" prefixes, as in ORTC).
* No zone IDs (`fe80::1%eth0`), no IPv4 shorthand forms (`127.1`, octal,
  hex), no `address:port` parsing in `cidrmatch`.
* `cidrmatch -c` prints one total, not a per-file count.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). CI runs GCC and Clang on Linux, Clang
on macOS and MSVC on Windows (static and shared, warnings as errors),
ASan+UBSan, clang-tidy, cppcheck, a 60-second libFuzzer run, an install +
consumer check (CMake package and pkg-config), the benchmark, and gitleaks.

## License

MIT, see [LICENSE](LICENSE).
