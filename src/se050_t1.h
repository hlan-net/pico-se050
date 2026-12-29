/* SPDX-License-Identifier: Apache-2.0 */
/*
 * NXP's T=1 over I2C, the block protocol the SE050 speaks on its I2C bus,
 * as far as it is needed to send a command and get the answer.
 *
 * The transport talks to the chip only through an i2c_bus (i2c_bus.h), with
 * the plain read and write transfers; it calls no vendor SDK, and is
 * tested on the development machine against test/fake_se050.c. Where each
 * constant comes from, and what was seen on a part, is in se050_t1.c and
 * docs/se050.md.
 *
 * What it does:
 *  - frames of node address, PCB, length, information field and CRC;
 *  - I-blocks with sequence numbers, one command per call;
 *  - a chained answer from the chip (I-blocks with the M bit), acknowledged
 *    block by block with R-blocks;
 *  - R-blocks to ask the chip to send a damaged block again, and sending
 *    our last block again when the chip asks with an R-block that carries
 *    an error code. If that last block is the command, the R-block must
 *    also name it, so that a command is never sent twice on a guess, and
 *    se050_t1_transceive_once never sends the command again at all; any
 *    other R-block ends the call;
 *  - the S-blocks RESYNCH, GET ATR, interface soft reset (requests), and
 *    the answer to every waiting time extension the chip asks for, after
 *    which the chip has multiplier x BWT for its next block;
 *  - after ten further attempts in a row at a damaged exchange, S(interface
 *    soft reset) (UM11225 2.4.1; se050_t1.c, O); the command is not sent again;
 *  - polling for the answer: the chip does not acknowledge a read until it
 *    has one.
 *  - telling a failure that leaves the command's fate unknown from one
 *    that does not (outcome_unknown; se050_t1_transceive_once returns it
 *    as SE050_T1_ERR_UNKNOWN). After an R-block of our own, an R-block of
 *    the chip that names the command does not make it send the command
 *    again, unlike [P&T]: the sources do not show that the chip cannot
 *    have run it (se050_t1.c, P).
 *
 * What it does not do:
 *  - send a command longer than one block (254 bytes): refused with
 *    SE050_T1_ERR_UNSUPPORTED before anything is sent. None of the commands
 *    the commands of se050_apdu.h needs it.
 *  - S-blocks other than those above. In particular it never sends the
 *    chip reset, end of APDU session or deep power-down requests.
 *  - IFS negotiation; the values in the ATR are reported, not used.
 *
 * Every call is bounded by budget_ms (its deadline). How the time is
 * counted depends on the bus (i2c_bus.h):
 *  - with a clock (now_ms): by the clock, from the start of the call, the
 *    bus transfers included. No block is written or polled for once the
 *    deadline has passed, so the call returns at most the transfers of
 *    one block, which the bus implementation bounds, after it;
 *  - without one: as the delays the call asks the bus for (one
 *    millisecond between polls) only. The time of the transfers
 *    themselves then comes on top, and a call can take longer than
 *    budget_ms by all of it.
 * In both cases answering a waiting time extension read at the deadline
 * may add its write attempts (up to 8 ms of delays). Waiting time
 * extensions are all answered but do not extend the deadline. Each block
 * the chip owes is waited for at most bwt_ms, or multiplier x bwt_ms after
 * a WTX answer, counted the same way. Retries are limited to
 * SE050_T1_RETRIES in a row. While it waits, idle is called at least every
 * SE050_T1_IDLE_MS of the time counted, for a watchdog.
 *
 * Nothing of an exchange stays in the transport after a call: the block
 * buffers (rx, last) are zeroed before every call returns.
 *
 * Single context, not reentrant; but all state is in struct se050_t1, so
 * two chips on two buses each have their own.
 */
#ifndef SE050_T1_H
#define SE050_T1_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "i2c_bus.h"
#include "se050_version.h"

#define SE050_I2C_ADDR 0x48 /* docs/se050.md, "Interface"; seen on the bus */

#define SE050_T1_INF_MAX   254             /* the most we send in one block */
#define SE050_T1_FRAME_MAX (3 + 255 + 2)   /* header, the largest LEN, CRC */
#define SE050_T1_RETRIES   10              /* further attempts in a row, then the soft reset: UM11225 2.4.1 */
#define SE050_T1_BWT_MS    1000            /* block waiting time: the ATR's BWT, seen 1000 ms */
#define SE050_T1_BUDGET_MS 10000           /* default deadline of one call; see se050_t1.c */
#define SE050_T1_IDLE_MS   100             /* idle() at least this often while waiting */

enum {
  SE050_T1_OK = 0,
  SE050_T1_ERR_ARG = -1,         /* bad arguments, a bus without read, write or delay, or a call that is
                                  * refused while an SCP03 channel is attached */
  SE050_T1_ERR_BUS = -2,         /* a block could not be written: never acknowledged */
  SE050_T1_ERR_TIMEOUT = -3,     /* no answer within the budget */
  SE050_T1_ERR_CRC = -4,         /* blocks kept arriving damaged, or the chip kept asking for ours again */
  SE050_T1_ERR_PROTOCOL = -5,    /* a block that does not fit: wrong sequence number, unexpected type */
  SE050_T1_ERR_OVERFLOW = -6,    /* the answer is larger than the caller's buffer */
  SE050_T1_ERR_UNSUPPORTED = -7, /* a command longer than one block */
  SE050_T1_ERR_UNKNOWN = -8,     /* se050_t1_transceive_once only: the call failed after the command may
                                  * have reached the chip; whether it ran is not known (cause holds why) */
};

/* What one call did, for reports. Reset at the start of every call. */
struct se050_t1_stats {
  unsigned polls;        /* reads of a block header, answered or not */
  unsigned nacked;       /* of those, not acknowledged */
  unsigned bus_errors;   /* failed transfers other than a plain no-acknowledge */
  unsigned write_nacks;  /* writes not acknowledged and tried again */
  unsigned bad_blocks;   /* blocks from the chip that failed their checks */
  unsigned resent;       /* our blocks sent again because the chip asked */
  unsigned wtx;          /* waiting time extensions answered */
  unsigned soft_resets;  /* S(interface soft reset) sent after the retries were used up */
  uint32_t waited_ms;    /* delays asked of the bus */
  uint32_t took_ms;      /* the whole call by the bus's clock, transfers included; 0 without a clock */
};

struct se050_scp03;
struct se050_session;

struct se050_t1 {
  struct i2c_bus bus;
  uint8_t addr;
  uint8_t ns;          /* N(S) of the next I-block we send */
  uint8_t nr;          /* N(S) we expect on the next I-block from the chip */
  bool desync;         /* the last exchange ended midway; resynchronise first */
  bool need_reset;     /* a soft reset is owed (se050_t1.c, O); made before anything else */
  uint32_t budget_ms;  /* the deadline of one call; SE050_T1_BUDGET_MS after init */
  uint32_t bwt_ms;     /* block waiting time; SE050_T1_BWT_MS after init */
  /* Called while waiting, at least every SE050_T1_IDLE_MS of waiting, if
   * set: to feed a watchdog through a long wait the deadline bounds. */
  void (*idle)(void *ctx);
  void *idle_ctx;
  /* Called with every block written to and read from the chip, whole, if
   * set: a block written once the chip has acknowledged it, a block read
   * as it was read, damaged or not. */
  void (*trace)(void *ctx, bool to_chip, const uint8_t *frame, size_t len);
  /* Called, if set, with every attempt to write a block that the bus
   * reports as failed, whole, and the bus's result (I2C_BUS_NACK or
   * another error of i2c_bus.h); counted in stats as well. Such an attempt
   * may have reached the chip whole (se050_t1.c, P): for a command that
   * ends in SE050_T1_ERR_UNKNOWN with cause SE050_T1_ERR_BUS, this is
   * where the command shows. With trace and trace_fail both set, every
   * write attempt is in the record, in order. Gets trace_ctx. */
  void (*trace_fail)(void *ctx, const uint8_t *frame, size_t len, int bus_result);
  void *trace_ctx;
  struct se050_t1_stats stats;
  /* Set by every se050_t1_transceive: true if it failed after the command
   * may have reached the chip, so that the chip may or may not have run
   * it. False on success, on an answer too large for the buffer (the chip
   * answered, so it ran the command), and on a failure before any byte of
   * the first attempt to write the command (bad arguments, an owed soft
   * reset or a RESYNCH that failed or left no time for the command). A write of the command that was never
   * acknowledged counts as unknown: the bus cannot say at which byte it
   * was refused. See se050_t1.c, P. */
  bool outcome_unknown;
  int cause; /* with outcome_unknown: the error that ended the call */
  /* The Platform SCP03 channel the commands of se050_apdu.h go through,
   * set by se050_scp03_open and cleared by se050_scp03_close (se050_scp03.h);
   * NULL: in the clear. While it is set, se050_t1_transceive and
   * se050_t1_transceive_once refuse to send: they would go around it. */
  struct se050_scp03 *scp03;
  /* UNVERIFIED, and NULL in the default build, which has nothing that sets
   * it: the session the commands are sent in (se050_unverified.h,
   * "Sessions"), set by se050_session_open and cleared by
   * se050_session_close and se050_session_forget. */
  struct se050_session *session;
  /* The answer buffer of the commands of se050_apdu.h: the caller's, given
   * with se050_set_buffer. The transport does not look at it. */
  uint8_t *answer;
  size_t answer_cap;
  size_t answer_len; /* the data kept in it for se050_last_answer */

  /* internal */
  uint32_t left_ms;
  uint32_t block_left_ms;
  uint32_t idle_count;
  uint32_t clock;                   /* the bus's clock when time was last counted */
  uint32_t began;                   /* ... and at the start of the call */
  bool reset_made;                  /* give_up() made the soft reset in this call */
  uint8_t rx[SE050_T1_FRAME_MAX];
  size_t rx_len;
  uint8_t last[SE050_T1_FRAME_MAX]; /* the last block sent, to send again */
  size_t last_len;
  bool last_is_cmd;                 /* that block is a command (an I-block), not an R-block or an answer to WTX */
  bool once;                        /* in se050_t1_transceive_once: the command is put on the bus once only */
};

/* Take the bus. Sends nothing. SE050_T1_ERR_ARG if the bus lacks read,
 * write or delay_ms. The sequence numbers start at 0, as after the chip
 * powers up. */
int se050_t1_init(struct se050_t1 *t, const struct i2c_bus *bus, uint8_t addr);

/* S(RESYNCH request). On success both sequence numbers are 0 again. If it,
 * GET ATR or the soft reset fails, the next se050_t1_transceive
 * resynchronises first. A soft reset owed after used-up retries
 * (need_reset) is made first by this call, se050_t1_get_atr and
 * se050_t1_transceive alike. */
int se050_t1_resync(struct se050_t1 *t);

/* S(GET ATR request): the chip's answer to reset, its information field,
 * into atr (at most cap bytes). */
int se050_t1_get_atr(struct se050_t1 *t, uint8_t *atr, size_t cap, size_t *atr_len);

/* S(interface soft reset request): the chip resets its end of the protocol
 * and answers with the ATR. Sequence numbers are 0 again on success. */
int se050_t1_soft_reset(struct se050_t1 *t, uint8_t *atr, size_t cap, size_t *atr_len);

/* Send one command (an APDU) of 1 to SE050_T1_INF_MAX bytes and receive the
 * answer, all its chained blocks, into rsp (at most cap bytes). For a
 * command that only reads: the command may be put on the bus more than
 * once, as the protocol's retries ask. A command that must not run twice
 * goes with se050_t1_transceive_once. If the last
 * call ended midway, it first resynchronises; if that takes the whole
 * deadline, the command is not sent and the call returns
 * SE050_T1_ERR_TIMEOUT.
 *
 * It sends whatever it is given, in the clear. While a Platform SCP03
 * channel is attached (t->scp03, from se050_scp03_open until
 * se050_scp03_close) it is refused with SE050_T1_ERR_ARG and nothing is
 * sent: a command in the clear would go around the channel and put its
 * counters out of step. The same holds for se050_t1_transceive_once. */
int se050_t1_transceive(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, uint8_t *rsp, size_t cap,
                        size_t *rsp_len);

/* For a command that writes, generates, signs or deletes: the command
 * block is put on the bus at most once. Use this, and not
 * se050_t1_transceive, for any command that must not run twice.
 *
 * Any failure with outcome_unknown set is returned as SE050_T1_ERR_UNKNOWN,
 * the error itself in t->cause; the caller must then find out from the
 * chip's state whether the command ran (for a new object:
 * CheckObjectExists), and must not simply send it again. The command
 * block is written once: an attempt the bus reports as failed may still
 * have reached the chip, so it is not written again (cause
 * SE050_T1_ERR_BUS); and when the chip answers the command with an R-block
 * that asks for it again and names it, it is not sent again either (cause
 * SE050_T1_ERR_CRC), although the protocol asks for that retransmission:
 * that the chip never runs a command it answers so has not been seen on
 * the part (se050_t1.c, P). The blocks before and after the command
 * (RESYNCH, R-blocks, answers to WTX) are retried as usual. Other failures
 * and success are returned as se050_t1_transceive returns them.
 *
 * (se050_t1_transceive_at_most_once of 0.2.0 and 0.3.0 was the same call
 * and is gone in 0.4.0: use this one.) */
int se050_t1_transceive_once(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, uint8_t *rsp, size_t cap,
                             size_t *rsp_len);

/* The CRC of a block, as it is sent: first byte, then second. Exposed for
 * the tests and the fake chip. */
void se050_t1_crc(const uint8_t *buf, size_t len, uint8_t out[2]);

const char *se050_t1_strerror(int err);

#endif
