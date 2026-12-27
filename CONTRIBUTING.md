# Contributing

Thanks for taking the time to contribute.

## Ground rules

* The library is C99 and depends only on the C standard library. Please keep it
  that way: no compiler extensions in the public header, no POSIX-only calls in
  `src/`.
* Every behaviour change needs a test. Parser changes go in
  `tests/test_parse.c`, trie changes in `tests/test_set.c`, and anything that
  could disagree with the naive model should keep `tests/test_random.c` green.
* The build must stay warning-free with `-Wall -Wextra -Wpedantic -Werror`
  (GCC/Clang) and `/W4 /WX` (MSVC).

## Building and testing

```sh
cmake -S . -B build -DCIDRSET_WERROR=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

Sanitizers (GCC or Clang):

```sh
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DCIDRSET_SANITIZE=ON
cmake --build build-asan && ctest --test-dir build-asan --output-on-failure
```

Fuzzing (Clang with libFuzzer):

```sh
CC=clang cmake -S . -B build-fuzz -DCIDRSET_FUZZ=ON
cmake --build build-fuzz --target fuzz_cidr
./build-fuzz/fuzz_cidr -max_total_time=60 fuzz/corpus
```

## Pull requests

1. Fork, create a topic branch, keep commits focused.
2. Make sure CI is green (all compilers, sanitizers, clang-tidy, fuzz smoke run).
3. Add an entry under "Unreleased" in `CHANGELOG.md` for user-visible changes.

Use only documentation address ranges in tests and examples
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`).
