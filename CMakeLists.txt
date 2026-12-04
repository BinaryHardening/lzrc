cmake_minimum_required(VERSION 3.25)

project(lzrc-mlkem
    VERSION 1.0.0
    DESCRIPTION "Post-quantum software protection with ML-KEM-1024"
    LANGUAGES C CXX)

option(LZRC_BUILD_TESTS "Build the test suite" ON)
option(LZRC_BUILD_CLI "Build the lzrc command line tool" ON)
option(LZRC_BUILD_SHARED "Build the shared library" ON)
option(LZRC_BUILD_STATIC "Build the static library" ON)
option(LZRC_ENABLE_SANITIZERS "Enable address and undefined behaviour sanitizers" OFF)

if(NOT CMAKE_CXX_STANDARD)
    set(CMAKE_CXX_STANDARD 23)
endif()
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/W4 /permissive- /Zc:__cplusplus /EHsc)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN)
else()
    add_compile_options(-Wall -Wextra -Wpedantic -Wconversion -Wshadow)
endif()

if(LZRC_ENABLE_SANITIZERS AND NOT MSVC)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

set(LZRC_MLKEM_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mlkem")

set(LZRC_MLKEM_SOURCES
    "${LZRC_MLKEM_DIR}/cbd.c"
    "${LZRC_MLKEM_DIR}/fips202.c"
    "${LZRC_MLKEM_DIR}/indcpa.c"
    "${LZRC_MLKEM_DIR}/kem.c"
    "${LZRC_MLKEM_DIR}/ntt.c"
    "${LZRC_MLKEM_DIR}/poly.c"
    "${LZRC_MLKEM_DIR}/polyvec.c"
    "${LZRC_MLKEM_DIR}/reduce.c"
    "${LZRC_MLKEM_DIR}/symmetric-shake.c"
    "${LZRC_MLKEM_DIR}/verify.c")

set(LZRC_SOURCES
    src/base64.cpp
    src/capi.cpp
    src/crypto.cpp
    src/engagement.cpp
    src/envelope.cpp
    src/envkey.cpp
    src/group.cpp
    src/hybrid.cpp
    src/keystore.cpp
    src/ledger.cpp
    src/license.cpp
    src/memguard.cpp
    src/mesh.cpp
    src/mlkem.cpp
    src/onion.cpp
    src/binary_envelope.cpp
    src/selftest.cpp
    src/session.cpp
    src/protected_code_image.cpp
    src/strings.cpp
    src/threshold.cpp
    src/transport.cpp
    src/vault.cpp)

set(LZRC_PUBLIC_HEADERS
    include/lzrc/base64.hpp
    include/lzrc/crypto.hpp
    include/lzrc/engagement.hpp
    include/lzrc/envelope.hpp
    include/lzrc/envkey.hpp
    include/lzrc/error.hpp
    include/lzrc/group.hpp
    include/lzrc/hybrid.hpp
    include/lzrc/keystore.hpp
    include/lzrc/ledger.hpp
    include/lzrc/license.hpp
    include/lzrc/lzrc.h
    include/lzrc/memguard.hpp
    include/lzrc/mesh.hpp
    include/lzrc/mlkem1024.hpp
    include/lzrc/onion.hpp
    include/lzrc/binary_envelope.hpp
    include/lzrc/secure.hpp
    include/lzrc/selftest.hpp
    include/lzrc/session.hpp
    include/lzrc/protected_code_image.hpp
    include/lzrc/strings.hpp
    include/lzrc/threshold.hpp
    include/lzrc/transport.hpp
    include/lzrc/vault.hpp)

set(LZRC_LIBRARY_TARGETS)

if(LZRC_BUILD_SHARED)
    add_library(lzrc_mlkem SHARED ${LZRC_SOURCES} ${LZRC_MLKEM_SOURCES})
    target_include_directories(lzrc_mlkem PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>)
    target_include_directories(lzrc_mlkem PRIVATE "${LZRC_MLKEM_DIR}")
    target_compile_definitions(lzrc_mlkem PRIVATE KYBER_K=4)
    target_compile_features(lzrc_mlkem PUBLIC cxx_std_23)
    if(WIN32)
        target_link_libraries(lzrc_mlkem PRIVATE bcrypt ws2_32)
    endif()
    set_target_properties(lzrc_mlkem PROPERTIES
        POSITION_INDEPENDENT_CODE ON
        CXX_VISIBILITY_PRESET hidden
        C_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
        VERSION ${PROJECT_VERSION}
        SOVERSION 1
        OUTPUT_NAME lzrc)
    if(WIN32)
        target_compile_definitions(lzrc_mlkem PRIVATE LZRC_BUILDING_DLL)
        set_target_properties(lzrc_mlkem PROPERTIES WINDOWS_EXPORT_ALL_SYMBOLS ON)
    endif()
    list(APPEND LZRC_LIBRARY_TARGETS lzrc_mlkem)
endif()

if(LZRC_BUILD_STATIC)
    add_library(lzrc_mlkem_static STATIC ${LZRC_SOURCES} ${LZRC_MLKEM_SOURCES})
    target_include_directories(lzrc_mlkem_static PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>)
    target_include_directories(lzrc_mlkem_static PRIVATE "${LZRC_MLKEM_DIR}")
    target_compile_definitions(lzrc_mlkem_static PRIVATE KYBER_K=4)
    target_compile_features(lzrc_mlkem_static PUBLIC cxx_std_23)
    if(WIN32)
        target_link_libraries(lzrc_mlkem_static PUBLIC bcrypt ws2_32)
    endif()
    set_target_properties(lzrc_mlkem_static PROPERTIES
        POSITION_INDEPENDENT_CODE ON
        OUTPUT_NAME lzrc_static)
    list(APPEND LZRC_LIBRARY_TARGETS lzrc_mlkem_static)
endif()

if(LZRC_BUILD_CLI)
    add_executable(lzrc_cli tools/main.cpp)
    target_include_directories(lzrc_cli PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
    target_compile_features(lzrc_cli PRIVATE cxx_std_23)
    if(LZRC_BUILD_STATIC)
        target_link_libraries(lzrc_cli PRIVATE lzrc_mlkem_static)
    else()
        target_link_libraries(lzrc_cli PRIVATE lzrc_mlkem)
    endif()
    set_target_properties(lzrc_cli PROPERTIES OUTPUT_NAME lzrc)
endif()

if(LZRC_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

include(GNUInstallDirs)

install(TARGETS ${LZRC_LIBRARY_TARGETS}
    EXPORT lzrc-mlkem-targets
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})

if(LZRC_BUILD_CLI)
    install(TARGETS lzrc_cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

install(DIRECTORY include/lzrc DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT lzrc-mlkem-targets
    FILE lzrc-mlkem-targets.cmake
    NAMESPACE lzrc::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/lzrc-mlkem)
