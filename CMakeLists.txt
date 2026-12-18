# Use from an application's CMake build:
#
#   add_subdirectory(lib/pico-se050)
#   target_link_libraries(app PRIVATE pico_se050 pico_se050_i2c)
#
# pico_se050 is the driver: plain C, no vendor SDK, any toolchain.
# pico_se050_i2c is the i2c_bus for the RP2040/RP2350, defined only when
# the Pico SDK is in the build (pico_sdk_init() called before this file).
cmake_minimum_required(VERSION 3.13)

# The version is written in src/se050_version.h alone; read it from there.
file(STRINGS ${CMAKE_CURRENT_LIST_DIR}/src/se050_version.h _pico_se050_version
     REGEX "^#define PICO_SE050_VERSION_(MAJOR|MINOR|PATCH) [0-9]+$")
string(REGEX REPLACE "#define [A-Z0-9_]+ ([0-9]+)" "\\1" _pico_se050_version "${_pico_se050_version}")
list(LENGTH _pico_se050_version _pico_se050_version_parts)
if(NOT _pico_se050_version_parts EQUAL 3)
  message(FATAL_ERROR "pico-se050: cannot read the version from src/se050_version.h")
endif()
string(REPLACE ";" "." _pico_se050_version "${_pico_se050_version}")
project(pico_se050 VERSION ${_pico_se050_version} LANGUAGES C)
message(STATUS "pico-se050 ${PROJECT_VERSION}")

add_library(pico_se050 STATIC
  src/se050_t1.c
  src/se050_apdu.c
)
target_include_directories(pico_se050 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_options(pico_se050 PRIVATE -Wall -Wextra)

if(COMMAND pico_add_extra_outputs)
  add_library(pico_se050_i2c INTERFACE)
  target_sources(pico_se050_i2c INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/port/pico/i2c_bus_pico.c)
  target_include_directories(pico_se050_i2c INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/port/pico)
  target_link_libraries(pico_se050_i2c INTERFACE pico_se050 hardware_i2c hardware_gpio pico_time)
endif()
