file(REMOVE_RECURSE "${WORKDIR}")
file(MAKE_DIRECTORY "${WORKDIR}")

set(public_key "${WORKDIR}/recipient.pk")
set(secret_key "${WORKDIR}/recipient.sk")
set(plaintext "${WORKDIR}/artifact.bin")
set(sealed "${WORKDIR}/artifact.lzrc")
set(opened "${WORKDIR}/artifact.out")

file(WRITE "${plaintext}" "software protection binary wrapper\nwith multiple lines\n")

execute_process(COMMAND "${LZRC}" keygen --public "${public_key}" --secret "${secret_key}"
    RESULT_VARIABLE result)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "keygen failed")
endif()

execute_process(COMMAND "${LZRC}" seal --key "${public_key}" --in "${plaintext}" --out "${sealed}" --binary-envelope
    RESULT_VARIABLE result)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "seal failed")
endif()

execute_process(COMMAND "${LZRC}" open --key "${secret_key}" --in "${sealed}" --out "${opened}" --binary-envelope
    RESULT_VARIABLE result)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "open failed")
endif()

file(READ "${plaintext}" original)
file(READ "${opened}" recovered)
if(NOT original STREQUAL recovered)
    message(FATAL_ERROR "CLI round trip mismatch")
endif()

execute_process(COMMAND "${LZRC}" session-demo --iterations 3
    RESULT_VARIABLE result)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "session demo failed")
endif()
