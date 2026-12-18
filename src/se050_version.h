/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The version of pico-se050, as in RELEASING.md. This file is the one
 * place the version is written: CMakeLists.txt and the release workflow
 * read it from here, so sources copied into another build still say
 * which version they are.
 */
#ifndef SE050_VERSION_H
#define SE050_VERSION_H

#define PICO_SE050_VERSION_MAJOR 0
#define PICO_SE050_VERSION_MINOR 1
#define PICO_SE050_VERSION_PATCH 0

#define PICO_SE050_VERSION_STR2(a, b, c) #a "." #b "." #c
#define PICO_SE050_VERSION_STR1(a, b, c) PICO_SE050_VERSION_STR2(a, b, c)
/* "0.1.0" */
#define PICO_SE050_VERSION_STRING \
  PICO_SE050_VERSION_STR1(PICO_SE050_VERSION_MAJOR, PICO_SE050_VERSION_MINOR, PICO_SE050_VERSION_PATCH)

#endif
