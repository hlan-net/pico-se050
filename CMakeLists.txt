# Use from an application's CMake build:
#
#   add_subdirectory(lib/pico-se050)
#   target_link_libraries(app PRIVATE pico_se050 pico_se050_i2c)
#
# pico_se050 is the driver: plain C, no vendor SDK, any toolchain.
# pico_se050_i2c is the i2c_bus for the RP2040/RP2350, defined only when
# the Pico SDK is in the build (pico_sdk_init() called before this file).
cmake_minimum_required(VERSION 3.13)
project(pico_se050 VERSION 0.1.0 LANGUAGES C)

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
