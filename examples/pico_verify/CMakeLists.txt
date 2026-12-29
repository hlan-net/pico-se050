# Example: run the object reads and the key commands on an SE050 over I2C1
# (GPIO2 SDA, GPIO3 SCL) and print a report on USB serial, for the "Ran on
# a part" issue form. Reads only, unless VERIFY_KEYS, VERIFY_POLICY or
# VERIFY_SESSION is ON: then it generates, uses and deletes a key pair
# (and with VERIFY_SESSION writes and deletes a UserID and opens a
# session), which CHANGES THE CHIP. See main.c.
#
#   cmake -S examples/pico_verify -B build-verify -DPICO_BOARD=pico2
#   cmake -S examples/pico_verify -B build-verify -DPICO_BOARD=pico2 -DVERIFY_KEYS=ON
#   cmake -S examples/pico_verify -B build-verify -DPICO_BOARD=pico2 -DVERIFY_POLICY=ON
#   cmake -S examples/pico_verify -B build-verify -DPICO_BOARD=pico2 -DVERIFY_SESSION=ON
#   cmake --build build-verify
cmake_minimum_required(VERSION 3.13)
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)
project(pico_se050_verify C CXX ASM)
pico_sdk_init()

option(VERIFY_KEYS "Also generate, use and delete a key pair: CHANGES THE CHIP" OFF)
option(VERIFY_POLICY "Also generate a key pair with a policy set, try it and delete it: CHANGES THE CHIP" OFF)
option(VERIFY_SESSION "Also write a UserID, open a session with it, try a key pair in it and delete both: CHANGES THE CHIP" OFF)
option(VERIFY_CLEANUP "Delete the example's key pair and UserID if an earlier run left them: CHANGES THE CHIP" OFF)
option(VERIFY_SHOW_IDENTITY "Print the unique identifier and the contents of objects, which name the part" OFF)

# The reads, the key commands and a pair with a policy set are in the
# default library; a session is made by the commands of
# se050_unverified.h. FORCE: a build directory of an earlier version may
# have it ON.
if(VERIFY_SESSION)
  set(PICO_SE050_UNVERIFIED ON CACHE BOOL "" FORCE)
else()
  set(PICO_SE050_UNVERIFIED OFF CACHE BOOL "" FORCE)
endif()
# Platform SCP03 is not used here.
set(PICO_SE050_SCP03 OFF CACHE BOOL "" FORCE)
add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/../.. pico-se050)

add_executable(pico_se050_verify main.c verify_run.c)
set(_steps "VERIFY_READS")
if(VERIFY_KEYS)
  string(APPEND _steps "|VERIFY_KEYS")
  message(STATUS "pico_se050_verify: with VERIFY_KEYS, the image CHANGES THE CHIP")
endif()
if(VERIFY_POLICY)
  string(APPEND _steps "|VERIFY_POLICY")
  message(STATUS "pico_se050_verify: with VERIFY_POLICY, the image CHANGES THE CHIP")
endif()
if(VERIFY_SESSION)
  string(APPEND _steps "|VERIFY_SESSION")
  message(STATUS "pico_se050_verify: with VERIFY_SESSION, the image CHANGES THE CHIP")
endif()
if(VERIFY_CLEANUP)
  string(APPEND _steps "|VERIFY_CLEANUP")
  message(STATUS "pico_se050_verify: with VERIFY_CLEANUP, the image CHANGES THE CHIP")
endif()
if(VERIFY_SHOW_IDENTITY)
  string(APPEND _steps "|VERIFY_SHOW_IDENTITY")
endif()
target_compile_definitions(pico_se050_verify PRIVATE "VERIFY_STEPS=(${_steps})")
target_link_libraries(pico_se050_verify pico_stdlib pico_se050 pico_se050_i2c)
pico_enable_stdio_usb(pico_se050_verify 1)
pico_enable_stdio_uart(pico_se050_verify 0)
pico_add_extra_outputs(pico_se050_verify)
