# Use from an application's CMake build:
#
#   add_subdirectory(lib/pico-se050)
#   target_link_libraries(app PRIVATE pico_se050 pico_se050_i2c)
#
# pico_se050 is the driver: plain C, no vendor SDK, any toolchain.
# pico_se050_i2c is the i2c_bus for the RP2040/RP2350, defined only when
# the Pico SDK is in the build (pico_sdk_init() called before this file).
# pico_se050_i2c_linux is the i2c_bus over Linux's i2c-dev (/dev/i2c-N),
# defined only when the build is for Linux.
cmake_minimum_required(VERSION 3.13)

# The version is written in src/se050_version.h alone; read it from there,
# and configure again when that file changes.
set(_pico_se050_version_h ${CMAKE_CURRENT_LIST_DIR}/src/se050_version.h)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${_pico_se050_version_h})
set(_pico_se050_version "")
foreach(_part MAJOR MINOR PATCH)
  file(STRINGS ${_pico_se050_version_h} _line REGEX "^#define PICO_SE050_VERSION_${_part} [0-9]+$")
  if(NOT _line MATCHES "^#define PICO_SE050_VERSION_${_part} ([0-9]+)$")
    message(FATAL_ERROR "pico-se050: cannot read PICO_SE050_VERSION_${_part} from src/se050_version.h")
  endif()
  list(APPEND _pico_se050_version ${CMAKE_MATCH_1})
endforeach()
string(REPLACE ";" "." _pico_se050_version "${_pico_se050_version}")
project(pico_se050 VERSION ${_pico_se050_version} LANGUAGES C)
message(STATUS "pico-se050 ${PROJECT_VERSION}")

# Platform SCP03 (se050_scp03.h) adds about 8 kB of code; OFF leaves it
# out of the library, for an application that never opens the channel.
option(PICO_SE050_SCP03 "Build pico-se050 with Platform SCP03" ON)

add_library(pico_se050 STATIC
  src/se050_t1.c
  src/se050_apdu.c
  src/se050_p256.c
)
target_include_directories(pico_se050 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
if(PICO_SE050_SCP03)
  target_sources(pico_se050 PRIVATE src/se050_aes.c src/se050_scp03.c)
else()
  target_compile_definitions(pico_se050 PUBLIC SE050_NO_SCP03)
endif()
# Commands that have not run on a part (se050_unverified.h). There is none
# now; the option stays for the next. See docs/status.md.
option(PICO_SE050_UNVERIFIED "Build pico-se050 with the commands that have not run on a part" OFF)
if(PICO_SE050_UNVERIFIED)
  target_sources(pico_se050 PRIVATE src/se050_unverified.c)
  target_compile_definitions(pico_se050 PUBLIC SE050_UNVERIFIED)
  message(STATUS "pico-se050: with the commands of se050_unverified.h (docs/status.md)")
endif()
target_compile_options(pico_se050 PRIVATE -Wall -Wextra)

if(COMMAND pico_add_extra_outputs)
  add_library(pico_se050_i2c INTERFACE)
  target_sources(pico_se050_i2c INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/port/pico/i2c_bus_pico.c)
  target_include_directories(pico_se050_i2c INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/port/pico)
  target_link_libraries(pico_se050_i2c INTERFACE pico_se050 hardware_i2c hardware_gpio pico_time)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_library(pico_se050_i2c_linux STATIC port/linux/i2c_bus_linux.c)
  target_include_directories(pico_se050_i2c_linux PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/port/linux)
  target_link_libraries(pico_se050_i2c_linux PUBLIC pico_se050)
  target_compile_options(pico_se050_i2c_linux PRIVATE -Wall -Wextra)
endif()
