# Example: open a Platform SCP03 channel to the SE050 over I2C1 (GPIO2 SDA,
# GPIO3 SCL) with the SE050E's published default keys, read through it and
# print on USB serial what happened.
#
#   cmake -S examples/pico_scp03 -B build-scp03 -DPICO_BOARD=pico2
#   cmake --build build-scp03
cmake_minimum_required(VERSION 3.13)
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)
project(pico_se050_scp03 C CXX ASM)
pico_sdk_init()

add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/../.. pico-se050)

add_executable(pico_se050_scp03 main.c)
target_link_libraries(pico_se050_scp03 pico_stdlib pico_rand pico_se050 pico_se050_i2c)
pico_enable_stdio_usb(pico_se050_scp03 1)
pico_enable_stdio_uart(pico_se050_scp03 0)
pico_add_extra_outputs(pico_se050_scp03)
