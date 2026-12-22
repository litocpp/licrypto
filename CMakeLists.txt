cmake_minimum_required(VERSION 3.29)

project(
  licrypto
  VERSION 0.2.5
  DESCRIPTION "Cryptographic primitives for lito projects"
  LANGUAGES CXX)

if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
  message(FATAL_ERROR "licrypto only supports clang++")
endif()

if(PROJECT_IS_TOP_LEVEL)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
  set(CMAKE_POSITION_INDEPENDENT_CODE ON)

  add_compile_options(
    "$<$<COMPILE_LANGUAGE:CXX>:-fmodules-reduced-bmi>"
    "$<$<COMPILE_LANGUAGE:CXX>:-Wall>"
    "$<$<COMPILE_LANGUAGE:CXX>:-Wpedantic>"
    "$<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>"
    "$<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>"
    "$<$<COMPILE_LANGUAGE:CXX>:-Wno-gnu-statement-expression>"
    "$<$<COMPILE_LANGUAGE:CXX>:-Wno-deprecated-declarations>"
    "$<$<COMPILE_LANGUAGE:CXX>:-Wunknown-attributes>"
    "$<$<COMPILE_LANGUAGE:CXX>:-fsized-deallocation>")
endif()

include(FetchContent)

if(NOT TARGET rstd.std)
  set(RSTD_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(
    rstd
    GIT_REPOSITORY https://github.com/litocpp/rstd.git
    GIT_TAG 886c4b1e5f148796d92b0d3ca460e5a424d10020)
  FetchContent_MakeAvailable(rstd)
endif()

add_library(licrypto STATIC)
target_compile_features(licrypto PUBLIC cxx_std_20)
target_sources(
  licrypto
  PUBLIC FILE_SET
         modules
         TYPE
         CXX_MODULES
         FILES
         src/backend/algorithm.cppm
         src/backend/digest.cppm
         src/backend/native.cppm
         src/backend/native/md5.cppm
         src/backend/native/sha1.cppm
         src/backend/native/sha256.cppm
         src/backend/native/sha512.cppm
         src/adler32.cppm
         src/encoding.cppm
         src/base64.cppm
         src/crc32.cppm
         src/error.cppm
         src/hmac_sha256.cppm
         src/lib.cppm
         src/md5.cppm
         src/sha1.cppm
         src/sha256.cppm
         src/sha512.cppm)
target_link_libraries(licrypto PUBLIC rstd.std)
