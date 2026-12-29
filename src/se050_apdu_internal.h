/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Not for applications: the path that commands which change the chip take
 * (CONTRIBUTING.md, "Commands that change the chip"), and what the
 * library's other files (se050_p256.c, and se050_unverified.c when it has
 * a command) share with se050_apdu.c.
 * Declared here, apart from se050_apdu.h, so that the tests can reach it
 * and the public header keeps only commands that read.
 *
 * Like se050_t1_transceive_once, it sends whatever it is given; unlike it,
 * it sends through the Platform SCP03 channel when one is attached
 * (se050_scp03.h), where se050_t1_transceive_once refuses.
 */
#ifndef SE050_APDU_INTERNAL_H
#define SE050_APDU_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "se050_t1.h"

/* Send cmd, written as in the clear, at most once: through the channel if
 * one is attached (wrapped, and the wrapped block put on the bus at most
 * once), otherwise in the clear, both as se050_t1_transceive_once sends.
 * The answer's data, without its status word, is then se050_last_answer
 * (*data_len bytes), the status word in *sw. Unlike the commands of
 * se050_apdu.h, it leaves the answer in the buffer after success and
 * SE050_ERR_SW too: the caller takes what it needs and then calls
 * se050_forget_answer.
 *
 * Returns as the commands of se050_apdu.h do, and SE050_T1_ERR_UNKNOWN when
 * the command may or may not have run (t->cause holds why). In a channel,
 * any transport failure, SE050_T1_ERR_UNKNOWN included, closes the channel
 * on this side (se050_scp03.h). After SE050_T1_ERR_UNKNOWN, and after
 * SE050_ERR_SW in a channel, the caller reads the chip's state before
 * anything else, and does not simply send the command again. */
int se050_exchange_once(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, size_t *data_len, uint16_t *sw);

/* For the library's other files: the same for a command that only reads,
 * which the transport may send again as the protocol asks. The answer is
 * left in the buffer in the same way. */
int se050_exchange_read(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, size_t *data_len, uint16_t *sw);

#ifdef SE050_UNVERIFIED
/* UNVERIFIED (se050_unverified.c): cmd, a whole command as it is sent
 * outside a session, as ProcessSessionCmd for session s, to out. Both
 * exchanges above call it while t->session is set, before the Platform
 * SCP03 channel wraps what is sent. SE050_T1_ERR_ARG for a command that is
 * not the applet's (SELECT), or whose form or length it does not take. */
struct se050_session;
/* Defined in se050_apdu.c only when it too is built with SE050_UNVERIFIED:
 * se050_session_open reads it, so that a build in which se050_apdu.c
 * would send a session's commands outside the session does not link. */
extern const uint8_t se050_exchange_wraps_sessions;
int se050_session_wrap(const struct se050_session *s, const uint8_t *cmd, size_t cmd_len, uint8_t *out, size_t cap,
                       size_t *out_len);
#endif

/* The TLV at buf[*pos] must have this tag: its value in *val and *val_len,
 * and *pos moves past it. Any of the three length forms (one byte, 81h and
 * one, 82h and two). SE050_ERR_FORMAT otherwise. */
int se050_tlv_next(const uint8_t *buf, size_t len, size_t *pos, uint8_t tag, const uint8_t **val, size_t *val_len);

#endif
