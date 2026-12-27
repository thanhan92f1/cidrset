function(cidrset_add_test name)
    add_executable(${name} ${name}.c)
    target_link_libraries(${name} PRIVATE cidrset::cidrset)
    cidrset_warnings(${name})
    add_test(NAME ${name} COMMAND ${name})
endfunction()

cidrset_add_test(test_parse)
cidrset_add_test(test_set)
cidrset_add_test(test_random)

# End-to-end tests for the cidrmatch tool.
if(TARGET cidrmatch)
    set(cli ${CMAKE_CURRENT_SOURCE_DIR}/cli)

    # cidrmatch_test(NAME ARGS INPUT EXPECTED RC); ARGS separated by "|".
    function(cidrmatch_test name args input expected rc)
        add_test(NAME cli_${name}
            COMMAND ${CMAKE_COMMAND}
                "-DCIDRMATCH=$<TARGET_FILE:cidrmatch>"
                "-DARGS=${args}"
                "-DINPUT=${input}"
                "-DEXPECTED=${expected}"
                "-DRC=${rc}"
                -P ${cli}/run.cmake)
    endfunction()

    cidrmatch_test(match "-f|${cli}/blocks.txt"
        ${cli}/access.log ${cli}/match.out 0)
    cidrmatch_test(invert "-v|-f|${cli}/blocks.txt"
        ${cli}/access.log ${cli}/invert.out 0)
    cidrmatch_test(count "-c|-f${cli}/blocks.txt"
        ${cli}/access.log ${cli}/count.out 0)
    cidrmatch_test(invert_count "-vc|-f|${cli}/blocks.txt"
        ${cli}/access.log ${cli}/invert-count.out 0)
    cidrmatch_test(print_prefix "-p|-f|${cli}/blocks.txt"
        ${cli}/access.log ${cli}/prefix.out 0)
    cidrmatch_test(csv_field "-d|,|-k|2|-b|192.0.2.0/24|-b|2001:db8::/32"
        ${cli}/clients.csv ${cli}/csv.out 0)
    cidrmatch_test(aggregate "-A|-f|${cli}/aggregate.txt"
        ${cli}/access.log ${cli}/aggregate.out 0)
    cidrmatch_test(hostbits_rejected "-f|${cli}/hostbits.txt"
        ${cli}/access.log "" 2)
    cidrmatch_test(hostbits_lenient "-L|-c|-f|${cli}/hostbits.txt"
        ${cli}/access.log ${cli}/lenient.out 0)
    cidrmatch_test(no_match "-c|-k|2|-b|203.0.113.0/24"
        ${cli}/access.log ${cli}/zero.out 1)
    cidrmatch_test(no_blocks "-c"
        ${cli}/access.log "" 2)
    cidrmatch_test(bad_option "-x|-b|192.0.2.0/24"
        ${cli}/access.log "" 2)
    cidrmatch_test(missing_file "-b|192.0.2.0/24|${cli}/does-not-exist.log"
        ${cli}/access.log "" 2)
endif()
