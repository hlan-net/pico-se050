/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The run behind examples/pico_verify: the object reads of se050_apdu.h,
 * the key commands of se050_p256.h and, where SE050_UNVERIFIED is defined,
 * the command of se050_unverified.h, one after another, with a report of
 * what the chip answered. Apart from main.c so that it runs on any bus,
 * and against the model on the development machine (test/test_verify.c).
 */
#ifndef VERIFY_RUN_H
#define VERIFY_RUN_H

#include <stdint.h>

#include "se050_t1.h"

#define VERIFY_READS 0x01 /* the commands that only read */
#define VERIFY_KEYS  0x02 /* generate a key pair, use it and delete it: CHANGES THE CHIP */
#define VERIFY_SHOW_IDENTITY 0x04 /* print the unique identifier and whole objects, which name the part */
#define VERIFY_CLEANUP 0x08 /* delete object VERIFY_KEY_ID if a run that stopped early left it: CHANGES THE CHIP */
#ifdef SE050_UNVERIFIED
#define VERIFY_POLICY 0x10 /* generate a key pair with a policy set, try it and delete it: CHANGES THE CHIP */
#endif

/* The identifier the key pair of VERIFY_KEYS, and after it that of
 * VERIFY_POLICY, is made under, in the range left to the application. The run does not touch it if it exists. */
#ifndef VERIFY_KEY_ID
#define VERIFY_KEY_ID 0x7B5E0500u
#endif

/* printf, or anything like it. */
typedef int (*verify_print)(const char *fmt, ...);

/* Run the steps (VERIFY_* or'ed) on t, which is initialised and has its
 * answer buffer, with no Platform SCP03 channel. Stops at the first
 * failure of the transport, and after any command whose outcome is
 * unknown. Returns 0 if it ran to the end, whatever the chip answered. */
int verify_run(struct se050_t1 *t, unsigned steps, verify_print print);

#endif
