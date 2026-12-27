# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- Strict IPv4/IPv6 address and CIDR parsing (`cidr_addr_parse`,
  `cidr_prefix_parse`) with lenient, IPv4-mapped and no-bare-address flags.
- RFC 5952 formatting (`cidr_addr_format`, `cidr_prefix_format`).
- `cidr_set`: path-compressed radix trie with insert, remove, exact get,
  longest-prefix match, ordered walk and memory accounting.
- CMake package export and pkg-config file.
- `cidr_set_aggregate`: merge same-valued sibling prefixes and drop redundant
  ones without changing any lookup result.
- `cidrmatch` command line tool: grep-like filtering of lines by address
  (`-v`, `-c`, `-p`, `-k`, `-d`, `-L`, `-A`).
- Randomized differential test against a naive linear model, libFuzzer
  target, and a lookup benchmark run in CI.
- Release workflow publishing static library, header, CMake package,
  relocatable pkg-config file and `cidrmatch` for Linux x86_64, macOS arm64
  and Windows x64, with SHA256SUMS.

[Unreleased]: https://github.com/thanhan92f1/cidrset/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/cidrset/releases/tag/v0.1.0
