# Example: se050_info, which reads from an SE050 on a Linux I2C bus
# (/dev/i2c-1 on a Raspberry Pi) with the eight read-only commands.
#
#   cmake -S examples/linux_info -B build-linux
#   cmake --build build-linux
#   build-linux/se050_info            (or: se050_info -t /dev/i2c-1 0x48)
#
# "make linux" at the top builds the same program without CMake.
cmake_minimum_required(VERSION 3.13)
project(se050_info C)

# The example sends nothing through a Platform SCP03 channel.
set(PICO_SE050_SCP03 OFF CACHE BOOL "Build pico-se050 with Platform SCP03")
add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/../.. pico-se050)

add_executable(se050_info main.c)
target_compile_options(se050_info PRIVATE -Wall -Wextra)
target_link_libraries(se050_info pico_se050 pico_se050_i2c_linux)
