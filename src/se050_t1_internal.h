/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Not for applications: the transport's entry for the library's own files
 * (se050_apdu.c, se050_scp03.c), which send through or open a Platform
 * SCP03 channel and so must be able to send while one is attached. The
 * public se050_t1_transceive and se050_t1_transceive_once (se050_t1.h)
 * refuse then.
 */
#ifndef SE050_T1_INTERNAL_H
#define SE050_T1_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "se050_t1.h"

/* As se050_t1_transceive (once false) or se050_t1_transceive_once (once
 * true), whether a channel is attached or not. The caller answers for
 * what it sends: inside a channel, only what the channel wrapped. */
int se050_t1_exchange(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, uint8_t *rsp, size_t cap,
                      size_t *rsp_len, bool once);

/* Zero n bytes at p so that the compiler cannot leave the writes out. */
void se050_t1_wipe(void *p, size_t n);

#endif
