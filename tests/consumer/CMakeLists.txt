# Builds a tiny program against an *installed* cidrset, to check the
# exported CMake package. Used by CI; not part of the main build.
cmake_minimum_required(VERSION 3.14)
project(cidrset_consumer LANGUAGES C)

find_package(cidrset 0.1 REQUIRED)

add_executable(consumer main.c)
target_link_libraries(consumer PRIVATE cidrset::cidrset)
