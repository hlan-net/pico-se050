/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Platform SCP03: a channel to the SE050 that is encrypted and
 * authenticated both ways (GlobalPlatform Card Specification 2.3,
 * Amendment D, "SCP03"), so that someone on the I2C bus can no longer read
 * the commands and answers or change them unseen.
 *
 * How it is used:
 *
 *   struct se050_scp03 scp;
 *   se050_set_buffer(&t, buf, sizeof(buf));   (se050_apdu.h; SE050_BUFFER_SIZE bytes)
 *   r = se050_scp03_open(&t, &scp, &keys, host_challenge, &sw);
 *   ... se050_get_random(&t, ...) and the other commands of se050_apdu.h,
 *       now sent through the channel ...
 *   se050_scp03_close(&t, &scp);
 *
 * se050_scp03_open sends SELECT of the IoT applet (in the clear: the
 * channel is opened with the applet selected, as NXP's middleware does),
 * then INITIALIZE UPDATE and EXTERNAL AUTHENTICATE. From then on every
 * command of se050_apdu.h is encrypted (C-DECRYPTION), carries a MAC
 * (C-MAC), and its answer's MAC (R-MAC) is checked and its data decrypted
 * (R-ENCRYPTION): security level 33h.
 *
 * The keys: the ENC and MAC keys of the chip's Platform SCP03 key set and
 * its key version number. Each SE050 variant leaves the factory with a
 * default set that NXP publishes (docs/se050.md, "Platform SCP03"); a
 * channel opened with published keys protects nothing. Changing the keys
 * (PUT KEY) is not here: it changes the chip.
 *
 * The host challenge: 8 bytes the application takes from a good random
 * source (on the RP2040 and RP2350, get_rand_64() of pico_rand), new for
 * every opening. Do not take them from the SE050's GetRandom before the
 * channel is open: they would come over the bus they are meant to
 * protect.
 *
 * What it guarantees, and what not:
 *  - An answer with status word 9000 is taken only if its R-MAC verifies;
 *    such an answer cannot be forged or replayed by someone on the bus
 *    without the keys.
 *  - AN ANSWER WITH ANY OTHER STATUS WORD IS NOT AUTHENTICATED. It comes as
 *    two bytes in the clear, without a MAC (as NXP's middleware takes it,
 *    se050_scp03.c, F), and the channel stays open after it. Someone on
 *    the bus can turn any answer into any error. So from SE050_ERR_SW in
 *    the channel a caller may conclude only that it did not get an
 *    authenticated answer: not that the chip refused the command, not
 *    that the command did not run, and not which error the chip meant.
 *    For a command that changes the chip, read its state back through
 *    the channel (an answer with 9000) before relying on either outcome.
 *  - The open fails with SE050_ERR_FORMAT, before EXTERNAL AUTHENTICATE,
 *    if the key information in the answer to INITIALIZE UPDATE names
 *    another key version, another SCP than 03h, or an i parameter other
 *    than SE050_SCP03_I_SEEN (00h, the one value seen on a part). The i
 *    parameter says, in GlobalPlatform's SCP03, how the card behaves
 *    (whether its challenge is pseudo-random, whether it does R-MAC and
 *    R-ENCRYPTION). This code assumes one behaviour, that of the part
 *    seen: a random card challenge, and C-MAC, C-DECRYPTION, R-MAC and
 *    R-ENCRYPTION on every command. The part reports 00h and still does
 *    R-MAC and R-ENCRYPTION, which by GlobalPlatform's table as read here
 *    (Amendment D) 00h does not announce; so the byte cannot be checked
 *    against the specification, only against what was seen. A part that
 *    reports another value stops at the first step, instead of failing
 *    later at a MAC with an error that does not point at the cause. The
 *    byte is in key_info[2] after such a failure too: please report it
 *    (the "Ran on a part" issue form), so that the values of other parts
 *    are known.
 *  - If the card cryptogram of INITIALIZE UPDATE does not verify (wrong
 *    keys, or not the chip), EXTERNAL AUTHENTICATE is not sent and the open
 *    fails with SE050_ERR_SCP03_AUTH.
 *  - After any other failure in the channel (a MAC that does not verify,
 *    an answer of the wrong form, a transport error) the channel is
 *    closed on this side and its keys wiped: every further command of
 *    se050_apdu.h fails with SE050_ERR_SCP03_CLOSED, nothing is sent in the
 *    clear instead, until se050_scp03_open succeeds again or
 *    se050_scp03_close is called.
 *  - se050_select is refused (SE050_T1_ERR_ARG) while a channel is attached:
 *    selecting the applet again ends the channel on the chip.
 *  - se050_t1_transceive and se050_t1_transceive_once, which send whatever
 *    they are given in the clear, are refused (SE050_T1_ERR_ARG, nothing
 *    sent) from se050_scp03_open until se050_scp03_close, after a failed
 *    open or a closed channel too: nothing goes around the channel.
 *
 * Status: written from NXP's Plug & Trust middleware and tested against
 * the model in test/fake_se050.c. Run once on an SE050E2 (2026-12-19):
 * opened with the published keys, and GetVersion, GetFreeMemory,
 * ReadIDList and GetRandom answered through it. What the chip does with
 * a command whose MAC does not verify has not been tried. See
 * docs/se050.md, "Platform SCP03".
 *
 * Built without it: define SE050_NO_SCP03 (CMake: PICO_SE050_SCP03=OFF),
 * and se050_apdu.c needs neither this file nor se050_aes.c.
 *
 * Single context, not reentrant, as the transport.
 */
#ifndef SE050_SCP03_H
#define SE050_SCP03_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "se050_aes.h"
#include "se050_t1.h"

#define SE050_SCP03_KVN_DEFAULT 0x0B /* the key version of the platform keys ([P&T] ex_sss_auth.h) */
#define SE050_SCP03_I_SEEN      0x00 /* the i parameter of the key information, as an SE050E2 reported it */
#define SE050_SCP03_OVERHEAD    24   /* the most an answer grows on the wire: padding (16) and R-MAC (8) */

struct se050_scp03_keys {
  uint8_t enc[16]; /* the static ENC key */
  uint8_t mac[16]; /* the static MAC key */
  uint8_t kvn;     /* key version number, P1 of INITIALIZE UPDATE */
};

struct se050_scp03 {
  bool open;               /* the channel is up: commands go through it */
  bool every_command;      /* the counter steps for every command (applet 4.3 and later), not only those with data */
  uint8_t version[7];      /* the answer to SELECT at opening (the applet's version), as it came, in the clear */
  size_t version_len;
  uint8_t key_info[3];     /* from INITIALIZE UPDATE: key version, SCP identifier (03), i parameter */
  uint8_t div_data[10];    /* ... and the key diversification data */
  /* internal */
  struct se050_aes s_enc, s_mac, s_rmac; /* the session keys */
  uint8_t mcv[16];         /* MAC chaining value: the last C-MAC, whole */
  uint8_t counter[16];     /* encryption counter, big-endian */
};

/* Open the channel on t; see above. keys and host_challenge are not kept.
 * The session is attached to t (t->scp03) at once, whether the open
 * succeeds or not, so that no command goes out in the clear after a
 * failed attempt. *sw is the status word of the last command answered.
 * Returns SE050_T1_OK, a transport error, SE050_ERR_SW (a step was
 * refused; see *sw), SE050_ERR_FORMAT, or SE050_ERR_SCP03_AUTH. */
int se050_scp03_open(struct se050_t1 *t, struct se050_scp03 *s, const struct se050_scp03_keys *keys,
                     const uint8_t host_challenge[8], uint16_t *sw);

/* Detach the channel from t and wipe it; the commands go in the clear
 * again. Sends nothing: the chip ends the session when the applet is
 * selected again or the power goes. */
void se050_scp03_close(struct se050_t1 *t, struct se050_scp03 *s);

/* For se050_apdu.c. Wrap a command written as se050_apdu.c writes it in the
 * clear into wire (cap bytes). SE050_T1_ERR_ARG for a form it does not know,
 * SE050_T1_ERR_UNSUPPORTED if the wrapped command is longer than one block;
 * neither changes the channel. */
int se050_scp03_wrap(struct se050_scp03 *s, const uint8_t *cmd, size_t len, uint8_t *wire, size_t cap,
                     size_t *wire_len);
/* Check and decrypt the answer in buf (*len bytes, status word included) in
 * place: on success buf holds the data in the clear and the status word,
 * *len their length. On any failure the channel is closed. */
int se050_scp03_unwrap(struct se050_scp03 *s, uint8_t *buf, size_t *len);
/* Close the channel on this side after a failure: keys wiped, open false,
 * still attached. */
void se050_scp03_fail(struct se050_scp03 *s);

#endif
