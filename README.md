# cidrset

A small, portable C99 library for answering "is this IP address inside any of
these N CIDR blocks, and which one is the most specific?" for both IPv4 and
IPv6, plus a grep-like command line tool, `cidrmatch`, built on top of it.

> Status: early development. The API described below is the target for v0.1.0.

## Why

Log processors, firewall tooling, rate limiters and web servers keep needing
the same primitive: match an address against a list of networks, ideally with
longest-prefix-match semantics so that a more specific block can override a
broader one. In C the usual answers are either a hand-rolled mask-and-compare
loop over every block (linear in the number of blocks, and usually IPv4 only),
or a radix tree buried inside a large project that is not packaged for reuse.

* "Check if an IP address is in a subnet" questions for C on Stack Overflow are
  answered with a single mask comparison, e.g.
  <https://stackoverflow.com/a/10283942>; that does not scale to thousands of
  blocks and leaves IPv6 out.
* Suricata ships a capable radix tree (`src/util-radix-tree.c`) and NetBSD NPF
  has `lpm.c`, but both are internal to their projects.
* Go users reach for packages such as
  [cidranger](https://github.com/yl2chen/cidranger); cidrset aims to be the
  equivalent dependency-free building block for C.

## Goals

* C99, no dependencies beyond libc, builds with GCC, Clang and MSVC.
* Path-compressed binary radix trie per address family: insert, remove, exact
  get, longest-prefix match, ordered iteration.
* One user value (`uintptr_t`) per prefix.
* Strict parsing of addresses and CIDR strings (host bits set is an error unless
  you ask for lenient parsing), IPv4-mapped IPv6 handling, RFC 5952 formatting.
* Aggregation of adjacent and redundant prefixes without changing lookup
  results.
* Memory accounting.

## License

MIT, see [LICENSE](LICENSE).
