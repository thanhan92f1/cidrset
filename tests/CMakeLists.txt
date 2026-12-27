function(cidrset_add_test name)
    add_executable(${name} ${name}.c)
    target_link_libraries(${name} PRIVATE cidrset::cidrset)
    cidrset_warnings(${name})
    add_test(NAME ${name} COMMAND ${name})
endfunction()

cidrset_add_test(test_parse)
cidrset_add_test(test_set)
