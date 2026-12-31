add_executable(ar-test main.cpp BIP39_tests.cpp SHA256_tests.cpp SHA384_tests.cpp BASE64_tests.cpp BASE64url_tests.cpp PEM_tests.cpp WalletRecovery_tests.cpp Transaction_tests.cpp Protocol_tests.cpp Crypto_tests.cpp ArfsMetadata_tests.cpp ArfsDriveReader_tests.cpp ArfsSnapshot_tests.cpp ArfsCrypto_tests.cpp ArfsDriveKey_tests.cpp ArfsDriveStateCache_tests.cpp ArfsDataItem_tests.cpp Error_tests.cpp Secret_tests.cpp DriveCommon_tests.cpp TLSClient_tests.cpp ${CMAKE_SOURCE_DIR}/ar-drive/Common.cpp)

find_package(Threads REQUIRED)

target_link_libraries(ar-test
 PRIVATE
  GTest::GTest
  artools
  OpenSSL::SSL
  OpenSSL::Crypto
  Threads::Threads)

target_include_directories(ar-test PRIVATE ${CMAKE_SOURCE_DIR}/ar-drive)

# Copy the arweave-js reference fixture next to the test binary so the
# reference test can load it regardless of the working directory.
add_custom_command(TARGET ar-test POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_directory
          ${CMAKE_CURRENT_SOURCE_DIR}/fixtures
          $<TARGET_FILE_DIR:ar-test>/fixtures)

# Discover each GoogleTest case as a separate CTest test (#21). This gives
# per-test reporting and lets CTest run tests in parallel.
include(GoogleTest)
gtest_discover_tests(ar-test)

if(FUSE3_FOUND)
  set(AR_FUSE_SMOKE_BIN $<TARGET_FILE:ar-fuse>)
else()
  set(AR_FUSE_SMOKE_BIN "")
endif()
add_test(NAME cli_smoke
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/cli_smoke.sh
          $<TARGET_FILE:ar-wallet> $<TARGET_FILE:ar-drive>
          ${AR_FUSE_SMOKE_BIN})