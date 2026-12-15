# Example: read the SE050's applet version, free memory and some random
# bytes over I2C1 (GPIO2 SDA, GPIO3 SCL) and print them on USB serial.
#
#   cmake -S examples/pico_info -B build-pico -DPICO_BOARD=pico2
#   cmake --build build-pico
cmake_minimum_required(VERSION 3.13)
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)
project(pico_se050_info C CXX ASM)
pico_sdk_init()

add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/../.. pico-se050)

add_executable(pico_se050_info main.c)
target_link_libraries(pico_se050_info pico_stdlib pico_se050 pico_se050_i2c)
pico_enable_stdio_usb(pico_se050_info 1)
pico_enable_stdio_uart(pico_se050_info 0)
pico_add_extra_outputs(pico_se050_info)
