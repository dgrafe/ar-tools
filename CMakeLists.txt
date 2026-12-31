cmake_minimum_required(VERSION 3.25)
project(ar-tools VERSION 0.2.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# --- Compiler warnings & tooling (#20) --------------------------------------
# Export the compile commands so IDEs and tools (clangd, etc.) can use them.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Enable a consistent set of warnings across all targets.
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(-Wall -Wextra)
  # -Werror is opt-in via -DARTOOLS_WERROR=ON (default OFF) so the project
  # still builds with older compilers that may warn on newer constructs.
  option(ARTOOLS_WERROR "Treat compiler warnings as errors" OFF)
  if(ARTOOLS_WERROR)
    add_compile_options(-Werror)
  endif()
endif()

# --- Dependencies -----------------------------------------------------------
find_package(OpenSSL 3.0 REQUIRED)
find_package(GTest REQUIRED)

# Argon2 for the ArFS argon2id-v1 drive key derivation (#18). Prefer a system
# package via pkg-config, then find_library, then FetchContent.
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(ARGON2 QUIET libargon2)
endif()
if(NOT ARGON2_FOUND)
  find_library(ARGON2_LIBRARY NAMES argon2)
  if(ARGON2_LIBRARY)
    set(ARGON2_FOUND TRUE)
  endif()
endif()
if(NOT ARGON2_FOUND)
  message(FATAL_ERROR "libargon2 not found. Install libargon2-dev (or argon2).")
endif()

# FUSE3 for the ar-fuse filesystem (optional; only built if available) (#23).
# Prefer pkg-config, then fall back to find_path/find_library.
if(PkgConfig_FOUND)
  pkg_check_modules(FUSE3 QUIET fuse3)
endif()
if(NOT FUSE3_FOUND)
  find_path(FUSE3_INCLUDE_DIR fuse3/fuse.h)
  find_library(FUSE3_LIBRARY fuse3)
  if(FUSE3_INCLUDE_DIR AND FUSE3_LIBRARY)
    set(FUSE3_FOUND TRUE)
  endif()
endif()

# rapidjson is a header-only library. Prefer a system package; fall back to
# fetching a pinned commit if none is installed. The dependency stays private
# to the library and is exposed through an interface target.
find_package(RapidJSON CONFIG QUIET)
if(TARGET RapidJSON::RapidJSON)
  set(ARTOOLS_RAPIDJSON_TARGET RapidJSON::RapidJSON)
elseif(RapidJSON_FOUND AND RAPIDJSON_INCLUDE_DIRS)
  add_library(artools_rapidjson INTERFACE)
  target_include_directories(artools_rapidjson SYSTEM INTERFACE
    ${RAPIDJSON_INCLUDE_DIRS})
  set(ARTOOLS_RAPIDJSON_TARGET artools_rapidjson)
else()
  include(FetchContent)
  FetchContent_Declare(
    rapidjson
    GIT_REPOSITORY https://github.com/Tencent/rapidjson.git
    # Pinned master commit (v1.1.0 does not compile with C++23).
    GIT_TAG        297637bc0a0f00dc504dbc1a47ebdaa577f8ae19
    GIT_SHALLOW    FALSE
    # Keep the header-only dependency out of the build graph: the
    # nonexistent SOURCE_SUBDIR prevents add_subdirectory().
    SOURCE_SUBDIR  _artools_header_only_no_subdir)
  FetchContent_MakeAvailable(rapidjson)
  add_library(artools_rapidjson INTERFACE)
  target_include_directories(artools_rapidjson SYSTEM INTERFACE
    $<BUILD_INTERFACE:${rapidjson_SOURCE_DIR}/include>)
  set(ARTOOLS_RAPIDJSON_TARGET artools_rapidjson)
endif()

# --- Library -----------------------------------------------------------------
set(ARTOOLS_SOURCES
    libartools/src/wallet.cpp
    libartools/src/crypto/base64.cpp
    libartools/src/crypto/base64url.cpp
    libartools/src/crypto/bip39.cpp
    libartools/src/crypto/jwk.cpp
    libartools/src/crypto/pem.cpp
    libartools/src/crypto/sha256.cpp
    libartools/src/crypto/sha384.cpp
    libartools/src/crypto/hkdf.cpp
    libartools/src/crypto/aesgcm.cpp
    libartools/src/crypto/aesctr.cpp
    libartools/src/crypto/argon2id_v1.cpp
    libartools/src/crypto/deep_hash.cpp
    libartools/src/transport/TLSClient.cpp
    libartools/src/transport/TlsConnection.cpp
    libartools/src/transport/HttpParser.cpp
    libartools/src/transport/HttpRequest.cpp
    libartools/src/arfs/ANS104.cpp
    libartools/src/arfs/DataItem.cpp
    libartools/src/arfs/TurboUpload.cpp
    libartools/src/arfs/ArfsWriter.cpp
    libartools/src/arfs/Drives.cpp
    libartools/src/arfs/DriveKey.cpp
    libartools/src/arfs/UUID.cpp
    libartools/src/arfs/Tags.cpp
    libartools/src/arfs/Metadata.cpp
    libartools/src/arfs/DriveReader.cpp
    libartools/src/arfs/Snapshot.cpp
    libartools/src/arfs/DriveKeyVersions.cpp
    libartools/src/arfs/DriveStateCache.cpp
    libartools/src/arfs/DriveCache.cpp
    libartools/src/arfs/CacheFile.cpp
    libartools/src/protocol/GetBalance.cpp
    libartools/src/protocol/GetTurboBalance.cpp
    libartools/src/protocol/GetPaymentAddresses.cpp
    libartools/src/protocol/ClaimPayment.cpp
    libartools/src/protocol/GetTxAnchor.cpp
    libartools/src/protocol/GetPrice.cpp
    libartools/src/protocol/TopUpTurbo.cpp
    libartools/src/protocol/Transaction.cpp
    libartools/src/cli/Options.cpp
    libartools/src/cli/Secret.cpp
    libartools/src/cli/Paths.cpp
    libartools/src/cli/Cli.cpp
    libartools/src/cli/WalletLoader.cpp)

if(WIN32)
  list(APPEND ARTOOLS_SOURCES libartools/src/transport/TcpSocketWin32.cpp)
else()
  list(APPEND ARTOOLS_SOURCES libartools/src/transport/TcpSocketPosix.cpp)
endif()

add_library(artools SHARED ${ARTOOLS_SOURCES})
# ABI versioning (#17): the library carries the project version and a
# SOVERSION so incompatible changes bump the soname.
set_target_properties(artools PROPERTIES
  VERSION ${PROJECT_VERSION}
  SOVERSION ${PROJECT_VERSION_MAJOR})
target_include_directories(artools
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/libartools/inc>
    $<INSTALL_INTERFACE:include>)
# Expose the project version to the library sources (e.g. for the User-Agent).
target_compile_definitions(artools
  PUBLIC
    ARTOOLS_VERSION="${PROJECT_VERSION}")
# OpenSSL is PRIVATE: no public header includes OpenSSL headers anymore (the
# OpenSSL types were moved behind Pimpl/helper classes), so consumers do not
# need OpenSSL's include paths or link libraries. RapidJSON is header-only
# and private as well.
target_link_libraries(artools
  PRIVATE
    OpenSSL::Crypto
    OpenSSL::SSL
    ${ARTOOLS_RAPIDJSON_TARGET})
# Argon2 is linked via the resolved library (#18).
if(ARGON2_LIBRARY)
  target_link_libraries(artools PRIVATE ${ARGON2_LIBRARY})
else()
  target_link_libraries(artools PRIVATE ${ARGON2_LINK_LIBRARIES})
endif()

# --- Executable --------------------------------------------------------------
add_executable(ar-wallet
  ar-wallet/main.cpp
  ar-wallet/Usage.cpp
  ar-wallet/WalletCommands.cpp
  ar-wallet/KeyCommands.cpp)
target_link_libraries(ar-wallet PRIVATE artools)

add_executable(ar-drive
  ar-drive/main.cpp
  ar-drive/Usage.cpp
  ar-drive/Common.cpp
  ar-drive/DriveCommands.cpp
  ar-drive/WriteCommands.cpp)
target_link_libraries(ar-drive PRIVATE artools)

# ar-fuse: FUSE filesystem for ArFS drives (only built when FUSE3 is present).
if(FUSE3_FOUND)
  add_executable(ar-fuse
    ar-fuse/main.cpp
    ar-fuse/FuseOps.cpp)
  if(FUSE3_INCLUDE_DIRS)
    target_include_directories(ar-fuse PRIVATE ${FUSE3_INCLUDE_DIRS})
  else()
    target_include_directories(ar-fuse PRIVATE ${FUSE3_INCLUDE_DIR})
  endif()
  if(FUSE3_LIBRARIES)
    target_link_libraries(ar-fuse PRIVATE artools ${FUSE3_LIBRARIES})
  else()
    target_link_libraries(ar-fuse PRIVATE artools ${FUSE3_LIBRARY})
  endif()
  if(FUSE3_CFLAGS_OTHER)
    target_compile_options(ar-fuse PRIVATE ${FUSE3_CFLAGS_OTHER})
  endif()
endif()

# --- Tests -------------------------------------------------------------------
enable_testing()
add_subdirectory(tests)

# --- Install -----------------------------------------------------------------
include(GNUInstallDirs)
install(TARGETS artools ar-wallet ar-drive
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
if(FUSE3_FOUND)
  install(TARGETS ar-fuse RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()
install(DIRECTORY libartools/inc/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})