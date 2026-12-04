set(LZRC_TEST_SOURCES
    test_crypto.cpp
    test_mlkem.cpp
    test_envelope.cpp
    test_binary_envelope.cpp
    test_session.cpp
    test_protected_code_image.cpp
    test_strings.cpp
    test_license_vault.cpp
    test_timing.cpp
    test_transport.cpp
    test_attacks.cpp
    test_hybrid_rekey.cpp
    test_threshold_mesh.cpp
    test_group_ledger.cpp
    test_hardening.cpp
    test_envkey_onion.cpp
    test_engagement.cpp
    test_capi.cpp)

foreach(source IN LISTS LZRC_TEST_SOURCES)
    get_filename_component(name "${source}" NAME_WE)
    add_executable(${name} ${source})
    target_include_directories(${name} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/../include")
    target_compile_features(${name} PRIVATE cxx_std_23)
    if(LZRC_BUILD_STATIC)
        target_link_libraries(${name} PRIVATE lzrc_mlkem_static)
    else()
        target_link_libraries(${name} PRIVATE lzrc_mlkem)
    endif()
    add_test(NAME ${name} COMMAND ${name})
endforeach()

# The CLI smoke test exercises key generation, binary envelope sealing, and opening
# through the installed command line interface surface.
if(LZRC_BUILD_CLI)
    add_test(NAME cli_round_trip
        COMMAND ${CMAKE_COMMAND}
            -DLZRC=$<TARGET_FILE:lzrc_cli>
            -DWORKDIR=${CMAKE_CURRENT_BINARY_DIR}/cli-work
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cli_round_trip.cmake")
endif()
