# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Strict IPv4/IPv6 address and CIDR parsing (`cidr_addr_parse`,
  `cidr_prefix_parse`) with lenient, IPv4-mapped and no-bare-address flags.
- RFC 5952 formatting (`cidr_addr_format`, `cidr_prefix_format`).
- `cidr_set`: path-compressed radix trie with insert, remove, exact get,
  longest-prefix match, ordered walk and memory accounting.
- CMake package export and pkg-config file.
