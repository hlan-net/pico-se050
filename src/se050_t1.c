/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See se050_t1.h.
 *
 * Written for this project; no code was copied. Consulted, as references for
 * the protocol's facts, on 2026-12-12; both are public:
 *
 *  [P&T] NXP's Plug & Trust middleware, github.com/NXP/plug-and-trust,
 *        commit 7102413e, hostlib/hostLib/libCommon/smCom/T1oI2C/:
 *        phNxpEseProto7816_3.c and .h, phNxpEse_Api.c, phNxpEsePal_i2c.c
 *        and .h. Built there with T1oI2C_UM11225 for the SE050.
 *  [NK]  Nitrokey's se05x crate, github.com/Nitrokey/se05x, commit
 *        ac7bd0ec, src/t1.rs: a second, independent implementation, which
 *        cites the tables of UM11225 for its constants.
 *
 *  [UM11225] NXP UM11225, "NXP SE05x T=1 Over I2C Specification", Rev.
 *        1.2, 10 December 2020 (classified Company Public), read on
 *        2026-12-13. It agrees with A to O below where it speaks of them;
 *        it refers to ISO 7816-3 for the rest of its rules, and ISO 7816-3
 *        was not read.
 *
 * "Seen" marks what an SE050E2 on an OM-SE050ARD-E board did (docs/se050.md).
 *
 *  A. A block is NAD, PCB, LEN (one byte), LEN bytes of information, and a
 *     CRC of two bytes. [P&T] block diagram in phNxpEseProto7816_3.h,
 *     PH_PROTO_7816_HEADER_LEN 3; [NK] HEADER_LEN 3, TRAILER_LEN 2.
 *  B. NAD is 0x5A from host to chip and 0xA5 from chip to host. [P&T]
 *     SEND_PACKET_SOF, RECIEVE_PACKET_SOF; [NK] NAD_HD_TO_SE, NAD_SE_TO_HD,
 *     "table 4 of UM1225".
 *  C. The CRC is CRC-16 with the reflected polynomial 0x8408, initial value
 *     0xFFFF and the result inverted (the X.25 CRC), over NAD to the end of
 *     the information field, sent low byte first. [P&T] ComputeCRC, then
 *     swapped and stored high byte first, which is the low byte of the
 *     computed value first; [NK] crc16::X_25, to_le_bytes.
 *  D. PCB. I-block: bit 7 clear, N(S) in bit 6, M (more follows) in bit 5.
 *     R-block: 10 in bits 7-6, N(R) in bit 4, an error code in bits 1-0
 *     (01 CRC, 10 other). S-block: 11 in bits 7-6, bit 5 set in a response,
 *     the type in bits 4-0: RESYNCH 00h, WTX 03h, GET ATR 07h, interface
 *     soft reset 0Fh; also IFS 01h, ABORT 02h, end of APDU session 05h, chip
 *     reset 06h, which are not sent here. [P&T] sFrameTypes, the
 *     PH_PROTO_7816_* masks, DecodeFrame; [NK] Pcb, SBlock, RBlockError.
 *  E. Sequence numbers are 0 for the first I-block either way after power
 *     up, RESYNCH and interface soft reset. [NK] new(), resync(),
 *     interface_soft_reset(); [P&T] ResetProtoParams stores 1 as "the last
 *     sent" and "the last received", so the first is 0.
 *  F. An R-block carries in N(R) the N(S) of the I-block its sender expects
 *     next. [P&T] sendRframe (the last received N(S), inverted); [NK] the
 *     acknowledgement of a chained block, R(!seq).
 *  G. WTX: the request carries one byte, a multiplier of the BWT; the host
 *     answers every request with S(WTX response) carrying a multiplier.
 *     [P&T] answers each WTX_REQ with WTX_RSP; [NK] likewise. [NK] echoes
 *     the multiplier; [P&T] always sends 01. This code echoes it, and waits
 *     multiplier x BWT for the next block, counted from the end of its
 *     answer ([UM11225] 2.3.4). Not yet seen on
 *     the part: the chip has asked for no extension.
 *  H. The chip does not acknowledge a read while it has no block to send,
 *     and the host polls. [P&T] phPalEse_i2c_read retries on a NACK with a
 *     back-off of 1 ms more each time; [NK] AddressNack, then waits MPOT
 *     (1 ms by default). Seen: 0x48 does not acknowledge a read when idle.
 *  I. A block may be read in several transfers. [P&T] reads 2 bytes, then
 *     1, then LEN + 2; [NK] reads 3, then LEN, then 2. This code reads the
 *     header (3 bytes), then LEN + 2.
 *  J. The chip may not acknowledge a write while it is busy; the host tries
 *     again. [P&T] phPalEse_i2c_write, up to 8 more times; [NK] on an
 *     address NACK, up to its retry count.
 *  K. At most 254 bytes of information in a block the host sends. [P&T]
 *     IFSC_SIZE_SEND 254; [NK] MAX_FRAME_DATA_LEN 0xFE, "UM1225 2.1.1".
 *  L. A damaged block from the chip is answered with an R-block asking for
 *     it again; an R-block from the chip that reports an error makes the
 *     host send its last block again. [P&T] ProcessResponse (R-NACK on a bad
 *     CRC) and DecodeFrame, which on an R-block with an error code does one
 *     of three things by what it sent last: an I-frame is sent again,
 *     whatever the R-block's N(R); an S-frame is sent again; after an
 *     R-frame it compares N(R) with the last I-frame's N(S) and sends an
 *     R-frame of one kind or the other. [NK] does none of it, it returns an
 *     error.
 *  N. BWT, the block waiting time: the time the chip may take to process a
 *     block before it answers or asks for more time ([UM11225] 2.3.4; given
 *     in the ATR). Seen in the ATR: 1000 ms (SE050_T1_BWT_MS).
 *  O. After a transmission error, the host makes at most ten further
 *     attempts in a row, by R-block or by sending its last block again,
 *     and then sends S(interface soft reset request) ([UM11225] 2.4.1). The soft reset
 *     resets the protocol context and is answered with the ATR; it is not
 *     an answer to a WTX request. [P&T] PH_PROTO_7816_FRAME_RETRY_COUNT 10
 *     (phNxpEseProto7816_3.h), after which phNxpEseProto7816_3.c gives up
 *     and resets the interface (INTF_RESET_REQ 0Fh, answered with
 *     INTF_RESET_RSP and the ATR); [NK] has no retransmission.
 *  M. An R-block from the chip without an error code acknowledges a block
 *     of a chained command. [P&T] DecodeFrame: with no error code and an
 *     N(R) other than the last I-block's N(S), it sends the next block of
 *     the chain. This code never chains a command, so such a block has
 *     nothing to acknowledge.
 *
 * Choices of this code, not from the sources:
 *  - Two limits on waiting, both counted by the bus's clock if it has one
 *    (i2c_bus.h, now_ms: the transfers' own time is then counted, read
 *    after every transfer and delay), and otherwise in the 1 ms delays
 *    between polls and between write attempts only: the block waiting time of N (BWT, or
 *    multiplier x BWT after a WTX answer), after which the chip is taken
 *    to have failed to answer; and a deadline for the whole call
 *    (budget_ms), which no number of WTX requests can lengthen. A WTX
 *    request that has been read is always answered, the deadline
 *    notwithstanding (G), with all the write attempts of J, which can
 *    take the call up to WRITE_TRIES - 1 ms past it; once the deadline
 *    has passed no further block is read and the call ends with
 *    SE050_T1_ERR_TIMEOUT. What the chip is then doing is not known: the
 *    next call resynchronises. The block waiting time starts when a block
 *    has been written, not before the attempts to write it. Apart from
 *    that answer, no attempt to write a block is made once the deadline
 *    has passed, so that nothing reaches the chip whose answer could no
 *    longer be read: a command is not sent if the RESYNCH or owed soft
 *    reset before it left no time for its answer, nor written again after
 *    refused attempts used up the deadline, nor is a RESYNCH or GET ATR
 *    sent after an owed reset that did; the call ends with
 *    SE050_T1_ERR_TIMEOUT instead.
 *  - While waiting, idle() is called at least every SE050_T1_IDLE_MS, so
 *    that a caller can feed a watchdog through a long but bounded wait.
 *  - A block whose NAD is not 0xA5 is taken as damaged without reading
 *    further; [P&T] tries to find 0xA5 in the second byte as well.
 *  - On a timeout, no R-block is sent to prompt the chip ([P&T] does,
 *    following ISO 7816-3 rule 7.1, which was not read). The
 *    call fails, and the next call resynchronises first. Prompting a chip
 *    that may still be working was judged the less careful choice.
 *  - Damaged blocks, R-blocks asking for ours again and I-blocks with the
 *    wrong N(S) are the transmission errors of O. They are counted in a
 *    row: a block that moves the exchange on (a chained block, a WTX
 *    request) starts the count again. After SE050_T1_RETRIES (ten) further
 *    attempts the call sends S(interface soft reset) at once, if the
 *    deadline leaves time, and ends with the error; the command is never
 *    sent again after the reset, whatever became of it. If the soft reset
 *    cannot be made or fails, or a soft reset asked for by the caller
 *    uses up its own retries, the next call (a command, RESYNCH or GET
 *    ATR) makes it before anything else. A block that does not fit the protocol at all (an unexpected
 *    type, an R-block naming another block) is not a transmission error:
 *    the call ends at once and the next call resynchronises with RESYNCH,
 *    as before. The sources do not say what to do there.
 *  - A command is sent again only when the chip plainly asks for that very
 *    block: an R-block with an error code, no information field, and an
 *    N(R) equal to the command's own N(S) (F). An R-block that names
 *    another block, while the command is the last thing sent, ends the
 *    call with SE050_T1_ERR_PROTOCOL and nothing is sent again. [P&T] is
 *    looser there: it resends its I-frame whatever the N(R). The stricter
 *    rule is for the commands to come: sending a command twice that the
 *    chip has already taken would run it twice.
 *  - When the last block sent is not the command but an R-block or the
 *    answer to a waiting time extension, an R-block with an error code and
 *    no information field makes this end send that block again, whatever
 *    its N(R): the chip has taken the command by then, so its N(R) names
 *    the next one, and sending an R-block or a WTX answer twice runs
 *    nothing twice.
 *  - An R-block without an error code (M), or with both error bits or an
 *    information field, ends the call.
 *    TO BE CHECKED on a part, all of the three points above: no block was
 *    damaged on the bench, so the chip's R-blocks have not been seen.
 *  - P. Outcome unknown. After an R-block of our own,
    an R-block from the chip whose N(R) names the command could be read
    as "the chip does not have the command", and [P&T] (DecodeFrame, "I-
    frame sent first, followed by R-NACK and we receive a R-NACK with last
    sent I-frame sequence number") sends the command again there. This
    code does not, because the sources do not show that the chip cannot
    have run the command in that situation:
      1. The block that made us send our R-block was damaged, so we cannot
         tell what it was: the chip's R-block about a damaged command, or
         its answer (an I-block) to a command it took and ran. A damaged
         LEN makes us read fewer bytes than the chip sent (I).
      2. A chip whose block has not been read out in full when the host
         writes a new one may drop its answer and reset its protocol
         context as an interface soft reset does, its numbers included
         (E); [UM11225] 2.3.2 and 2.4.2 describe this. Not seen on the
         part. So a chip that
         has run a command sent as I(0) and whose answer we read short may
         then expect I(0) again, and name it in N(R).
      3. What the chip puts in N(R) of an R-block that answers ours, or
         how it answers an R-block at all after such a reset, is a matter
         of ISO 7816-3 11.6.3, which was not read; it was not seen on the
         part either.
    So N(R) naming the command is not proof that the command did not run,
    and sending it again could run it twice. Instead every failure after
    the command may have reached the chip is marked: outcome_unknown, and
    se050_t1_transceive_once returns SE050_T1_ERR_UNKNOWN. A caller of a
    command that writes must then read the chip's state (whether the
    object exists) before it does anything else. The outcome is known
    only when the call succeeds, when the answer was too large for the
    buffer (the chip answered, so it ran the command), and when it failed
    before the first attempt to write the command: a failed RESYNCH or
    owed soft reset, or one that left no time for the command, which is
    then not sent. A write of the command that was never acknowledged
    still counts as unknown: i2c_bus.h reports a data byte refused the
    same way as the address, and the chip may have taken every byte.
    For the same reason se050_t1_transceive_once does not write the
    command again after a failed attempt (J's retries are for the other
    blocks, and for se050_t1_transceive): an attempt reported as failed
    may have reached the chip whole, and a second one that succeeds would
    run the command twice with no sign of it. It fails at once, outcome
    unknown, cause SE050_T1_ERR_BUS. A command the chip asks for again
    with an R-block that names it, in answer to the command itself, is
    sent again by se050_t1_transceive (L), as the protocol asks, but not
    by se050_t1_transceive_once: that the chip never runs a command it
    answers so is the protocol's promise, not yet seen on the part. The
    call fails, outcome unknown, cause SE050_T1_ERR_CRC. (Until 0.2.0
    _once made that one exception; issue #11.)
  - An S request whose answer does not come leaves the sequence numbers
 *    unknown (the chip may have reset its own and the answer been lost), so
 *    a failed RESYNCH or GET ATR marks the link for a RESYNCH before the
 *    next command, or for a soft reset if its retries were used up (O).
 */
#include "se050_t1.h"
#include "se050_t1_internal.h"

#include <string.h>

#define NAD_TO_CHIP   0x5A /* B */
#define NAD_FROM_CHIP 0xA5 /* B */

/* D */
#define PCB_I_NS   0x40
#define PCB_I_MORE 0x20
#define PCB_R      0x80
#define PCB_R_NR   0x10
#define PCB_R_ERR_CRC   0x01
#define PCB_R_ERR_OTHER 0x02
#define PCB_S_REQ  0xC0
#define PCB_S_RSP  0xE0
#define S_RESYNCH  0x00
#define S_WTX      0x03
#define S_GET_ATR  0x07
#define S_SOFT_RST 0x0F
/* Never sent: S(end of APDU session) 05h, S(chip reset) 06h, and [P&T]'s
 * deep power-down 1Fh. No code path builds an S request but with the four
 * types above (s_exchange is static and called with these constants). */

#define POLL_MS 1        /* H */
#define WRITE_TRIES 9    /* J: one and 8 more, as [P&T] */

enum { RX_OK, RX_BAD, RX_TIMEOUT };

void se050_t1_crc(const uint8_t *buf, size_t len, uint8_t out[2]) {
  uint16_t crc = 0xFFFF;
  size_t i;
  int bit;

  for (i = 0; i < len; i++) {
    crc ^= buf[i];
    for (bit = 0; bit < 8; bit++) crc = (crc & 1) ? (uint16_t) ((crc >> 1) ^ 0x8408) : (uint16_t) (crc >> 1);
  }
  crc ^= 0xFFFF;
  out[0] = (uint8_t) crc; /* C: low byte first */
  out[1] = (uint8_t) (crc >> 8);
}

const char *se050_t1_strerror(int err) {
  switch (err) {
  case SE050_T1_OK: return "ok";
  case SE050_T1_ERR_ARG: return "bad arguments";
  case SE050_T1_ERR_BUS: return "write not acknowledged";
  case SE050_T1_ERR_TIMEOUT: return "no answer in time";
  case SE050_T1_ERR_CRC: return "damaged blocks, retries used up";
  case SE050_T1_ERR_PROTOCOL: return "unexpected block";
  case SE050_T1_ERR_OVERFLOW: return "answer larger than the buffer";
  case SE050_T1_ERR_UNSUPPORTED: return "command longer than one block";
  case SE050_T1_ERR_UNKNOWN: return "outcome unknown: the command may or may not have run";
  default: return "unknown error";
  }
}

/* ms of the deadline and of the block waiting time have gone by. */
static void spend(struct se050_t1 *t, uint32_t ms) {
  t->left_ms = t->left_ms > ms ? t->left_ms - ms : 0;
  t->block_left_ms = t->block_left_ms > ms ? t->block_left_ms - ms : 0;
  t->idle_count = ms < SE050_T1_IDLE_MS - t->idle_count ? t->idle_count + ms : SE050_T1_IDLE_MS;
  if (t->idle_count >= SE050_T1_IDLE_MS) {
    t->idle_count = 0;
    if (t->idle) t->idle(t->idle_ctx);
  }
}

/* With a clock on the bus: count the time gone by since it was last read,
 * whatever took it (a transfer, a delay, the caller's idle()). Called
 * after every transfer and delay. The subtraction is right across a wrap
 * of the clock. Without a clock it does nothing, and only wait() counts. */
static void clock_tick(struct se050_t1 *t) {
  uint32_t now;

  if (!t->bus.now_ms) return;
  now = t->bus.now_ms(t->bus.ctx);
  spend(t, now - t->clock);
  t->clock = now;
}

static void wait(struct se050_t1 *t) {
  t->bus.delay_ms(t->bus.ctx, POLL_MS);
  t->stats.waited_ms += POLL_MS;
  if (t->bus.now_ms) clock_tick(t);
  else spend(t, POLL_MS);
}

static int bus_write(struct se050_t1 *t, const uint8_t *buf, size_t len) {
  int r = t->bus.write(t->bus.ctx, t->addr, buf, len);

  clock_tick(t);
  return r;
}

static int bus_read(struct se050_t1 *t, uint8_t *buf, size_t len) {
  int r = t->bus.read(t->bus.ctx, t->addr, buf, len);

  clock_tick(t);
  return r;
}

/* Write t->last, trying again while the chip does not acknowledge (J).
 * Once it is written, the chip has one BWT for its answer (N), counted from
 * the end of the block: the delays between attempts are not taken from it.
 * No attempt is made once the deadline has passed, so nothing reaches the
 * chip whose answer could no longer be read; except a block that must be
 * sent (the answer to a WTX request, G), which gets all its attempts even
 * past the deadline: at most WRITE_TRIES - 1 delays more. */
static int write_last(struct se050_t1 *t, bool must) {
  int i, r = I2C_BUS_ERR;

  for (i = 0; i < WRITE_TRIES; i++) {
    if (t->left_ms == 0 && !must) return SE050_T1_ERR_TIMEOUT;
    r = bus_write(t, t->last, t->last_len);
    if (r == I2C_BUS_OK) {
      if (t->trace) t->trace(t->trace_ctx, true, t->last, t->last_len); /* a block the chip acknowledged */
      t->block_left_ms = t->bwt_ms; /* N: the chip's time for this block */
      return SE050_T1_OK;
    }
    if (r != I2C_BUS_NACK) t->stats.bus_errors++;
    else t->stats.write_nacks++;
    /* an attempt that may have reached the chip whole (P) is in the record too */
    if (t->trace_fail) t->trace_fail(t->trace_ctx, t->last, t->last_len, r);
    /* P: a command that must not run twice is not written again after a
     * failed attempt, which may have reached the chip whole (a data byte
     * refused, a timeout or lost arbitration after the last byte) */
    if (t->once && t->last_is_cmd) break;
    if (i + 1 == WRITE_TRIES) break;
    wait(t);
  }
  return SE050_T1_ERR_BUS;
}

static int send_block(struct se050_t1 *t, uint8_t pcb, const uint8_t *inf, size_t len) {
  t->last_is_cmd = (pcb & 0x80) == 0;
  t->last[0] = NAD_TO_CHIP;
  t->last[1] = pcb;
  t->last[2] = (uint8_t) len;
  if (len) memcpy(t->last + 3, inf, len);
  se050_t1_crc(t->last, 3 + len, t->last + 3 + len);
  t->last_len = 3 + len + 2;
  return write_last(t, pcb == (PCB_S_RSP | S_WTX));
}

static int resend(struct se050_t1 *t) {
  t->stats.resent++;
  return write_last(t, false);
}

/* Poll for one block and read it into t->rx (H, I). RX_BAD for a block that
 * fails its checks: wrong NAD, a failed read after the header, a wrong
 * CRC. */
static int receive(struct se050_t1 *t) {
  int r;

  for (;;) {
    if (t->left_ms == 0 || t->block_left_ms == 0) return RX_TIMEOUT;
    wait(t);
    t->stats.polls++;
    r = bus_read(t, t->rx, 3);
    if (r == I2C_BUS_OK) break;
    if (r == I2C_BUS_NACK) t->stats.nacked++;
    else t->stats.bus_errors++;
  }
  t->rx_len = 3;
  if (t->rx[0] != NAD_FROM_CHIP) goto bad;
  r = bus_read(t, t->rx + 3, (size_t) t->rx[2] + 2);
  if (r != I2C_BUS_OK) {
    if (r != I2C_BUS_NACK) t->stats.bus_errors++;
    goto bad;
  }
  t->rx_len = 3 + (size_t) t->rx[2] + 2;
  if (t->trace) t->trace(t->trace_ctx, false, t->rx, t->rx_len);
  {
    uint8_t crc[2];

    se050_t1_crc(t->rx, t->rx_len - 2, crc);
    if (crc[0] != t->rx[t->rx_len - 2] || crc[1] != t->rx[t->rx_len - 1]) {
      t->stats.bad_blocks++;
      return RX_BAD;
    }
  }
  return RX_OK;
bad:
  if (t->trace) t->trace(t->trace_ctx, false, t->rx, t->rx_len);
  t->stats.bad_blocks++;
  return RX_BAD;
}

static bool is_wtx_request(const struct se050_t1 *t) {
  return t->rx[1] == (PCB_S_REQ | S_WTX);
}

/* G: answer a WTX request in t->rx, always, also past the deadline, with
 * all the write attempts of J; then give the chip multiplier x BWT for its
 * next block (N). A multiplier of 0 is answered as it came and given one
 * BWT. */
static int answer_wtx(struct se050_t1 *t) {
  uint8_t mult;
  int r;

  if (t->rx[2] != 1) return SE050_T1_ERR_PROTOCOL;
  t->stats.wtx++;
  mult = t->rx[3];
  r = send_block(t, PCB_S_RSP | S_WTX, &mult, 1);
  t->block_left_ms = (mult ? mult : 1) * t->bwt_ms;
  return r;
}

static void begin(struct se050_t1 *t) {
  memset(&t->stats, 0, sizeof(t->stats));
  t->left_ms = t->budget_ms;
  /* idle_count runs on from the last call: a driver that makes several
   * calls in a row still has idle() at least every SE050_T1_IDLE_MS */
  t->reset_made = false;
  if (t->bus.now_ms) {
    t->began = t->bus.now_ms(t->bus.ctx);
    t->clock = t->began;
  }
}

/* Zero n bytes at p through a volatile pointer, so that the writes stay
 * even where the compiler can see that the memory is not read again (a
 * caller's buffer on a stack frame about to end, with link-time
 * optimisation). The same as se050_wipe of se050_aes.c, which a build
 * without SCP03 does not have. */
void se050_t1_wipe(void *p, size_t n) {
  volatile uint8_t *v = p;

  while (n--) *v++ = 0;
}

/* Every call that began ends here: nothing of the exchange stays in the
 * transport. */
static int end(struct se050_t1 *t, int r) {
  se050_t1_wipe(t->rx, sizeof(t->rx));
  se050_t1_wipe(t->last, sizeof(t->last));
  t->rx_len = 0;
  t->last_len = 0;
  t->last_is_cmd = false;
  if (t->bus.now_ms) t->stats.took_ms = t->bus.now_ms(t->bus.ctx) - t->began;
  return r;
}

static int s_exchange(struct se050_t1 *t, uint8_t type, uint8_t *out, size_t cap, size_t *out_len);

/* O: the retries are used up. Send S(interface soft reset) now, its answer
 * (the ATR) dropped; on success the numbers are 0 again (E). If it cannot
 * be made, the next call makes it first. Returns err, the error that used
 * up the retries: the caller's command, if any, is not sent again. */
static int give_up(struct se050_t1 *t, int err) {
  uint8_t atr[64];
  size_t n;

  t->desync = true;
  t->need_reset = true;
  if (t->left_ms == 0) return err;
  t->stats.soft_resets++;
  if (s_exchange(t, S_SOFT_RST, atr, sizeof(atr), &n) == SE050_T1_OK) {
    t->ns = t->nr = 0;
    t->desync = t->need_reset = false;
    t->reset_made = true;
  }
  return err;
}

/* Send an S request and wait for its response; the response's information
 * field goes to out. The requests sent here have no effect that sending
 * them twice would change, so a damaged answer, or an R-block from the
 * chip, is met by sending the request again. */
static int s_exchange(struct se050_t1 *t, uint8_t type, uint8_t *out, size_t cap, size_t *out_len) {
  int r, errors = 0;

  if (out_len) *out_len = 0;
  r = send_block(t, PCB_S_REQ | type, NULL, 0);
  if (r != SE050_T1_OK) return r;
  for (;;) {
    r = receive(t);
    if (r == RX_TIMEOUT) return SE050_T1_ERR_TIMEOUT;
    if (r == RX_OK && is_wtx_request(t)) {
      errors = 0;
      r = answer_wtx(t);
      if (r != SE050_T1_OK) return r;
      continue;
    }
    if (r == RX_OK && t->rx[1] == (PCB_S_RSP | type)) break;
    if (r == RX_OK && ((t->rx[1] & 0xC0) != PCB_R || t->rx[2] != 0)) return SE050_T1_ERR_PROTOCOL;
    /* damaged, or an R-block: the chip did not take our request */
    if (++errors > SE050_T1_RETRIES) {
      if (type == S_SOFT_RST) { /* the reset itself: it stays owed, and the next call tries again (O) */
        t->desync = t->need_reset = true;
        return SE050_T1_ERR_CRC;
      }
      return give_up(t, SE050_T1_ERR_CRC);
    }
    r = resend(t);
    if (r != SE050_T1_OK) return r;
  }
  if (out) {
    if (t->rx[2] > cap) return SE050_T1_ERR_OVERFLOW;
    memcpy(out, t->rx + 3, t->rx[2]);
  }
  if (out_len) *out_len = t->rx[2];
  return SE050_T1_OK;
}

int se050_t1_init(struct se050_t1 *t, const struct i2c_bus *bus, uint8_t addr) {
  memset(t, 0, sizeof(*t));
  if (!bus || !bus->read || !bus->write || !bus->delay_ms) return SE050_T1_ERR_ARG;
  t->bus = *bus;
  t->addr = addr;
  t->budget_ms = SE050_T1_BUDGET_MS;
  t->bwt_ms = SE050_T1_BWT_MS;
  return SE050_T1_OK;
}

/* O: a soft reset owed since an earlier call is made before anything else
 * is sent. */
static int pay_reset(struct se050_t1 *t) {
  uint8_t atr[64];
  size_t n;
  int r;

  if (!t->need_reset) return SE050_T1_OK;
  t->stats.soft_resets++;
  r = s_exchange(t, S_SOFT_RST, atr, sizeof(atr), &n);
  if (r != SE050_T1_OK) return r;
  t->ns = t->nr = 0; /* E */
  t->desync = t->need_reset = false;
  return SE050_T1_OK;
}

static int resync(struct se050_t1 *t) {
  int r;

  t->desync = true; /* until the chip has answered: it may reset its numbers and the answer be lost */
  r = s_exchange(t, S_RESYNCH, NULL, 0, NULL);
  if (r == SE050_T1_OK) {
    t->ns = t->nr = 0; /* E */
    t->desync = t->need_reset; /* still owed a soft reset if give_up could not make it */
  }
  return r;
}

int se050_t1_resync(struct se050_t1 *t) {
  int r;

  begin(t);
  r = pay_reset(t);
  if (r == SE050_T1_OK) r = resync(t);
  return end(t, r);
}

int se050_t1_get_atr(struct se050_t1 *t, uint8_t *atr, size_t cap, size_t *atr_len) {
  int r;

  if (!atr || !atr_len) return SE050_T1_ERR_ARG;
  *atr_len = 0;
  begin(t);
  r = pay_reset(t);
  if (r != SE050_T1_OK) return end(t, r);
  r = s_exchange(t, S_GET_ATR, atr, cap, atr_len);
  /* what the chip made of it is not known; unless give_up() reset the link */
  if (r != SE050_T1_OK && !t->reset_made) t->desync = true;
  return end(t, r);
}

int se050_t1_soft_reset(struct se050_t1 *t, uint8_t *atr, size_t cap, size_t *atr_len) {
  int r;

  if (!atr || !atr_len) return SE050_T1_ERR_ARG;
  begin(t);
  t->desync = true; /* as in resync() */
  r = s_exchange(t, S_SOFT_RST, atr, cap, atr_len);
  if (r == SE050_T1_OK) {
    t->ns = t->nr = 0; /* E */
    t->desync = t->need_reset = false;
  }
  return end(t, r);
}

static int transceive(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, uint8_t *rsp, size_t cap,
                      size_t *rsp_len) {
  int r, errors = 0;
  bool acked = false; /* our I-block has been answered */
  size_t got = 0;

  /* P: from the first attempt to write the command on, a failure leaves
   * the outcome unknown. A write that was not acknowledged may have been
   * refused at a data byte, and i2c_bus.h cannot say which byte. */
  t->outcome_unknown = true;
  r = send_block(t, (uint8_t) (t->ns ? PCB_I_NS : 0), cmd, cmd_len);
  if (r != SE050_T1_OK) return r;
  for (;;) {
    uint8_t pcb;

    r = receive(t);
    if (r == RX_TIMEOUT) return SE050_T1_ERR_TIMEOUT;
    if (r == RX_BAD) {
      /* L: ask for the block again, naming the I-block we expect (F) */
      if (++errors > SE050_T1_RETRIES) return give_up(t, SE050_T1_ERR_CRC);
      r = send_block(t, (uint8_t) (PCB_R | (t->nr ? PCB_R_NR : 0) | PCB_R_ERR_CRC), NULL, 0);
      if (r != SE050_T1_OK) return r;
      continue;
    }
    pcb = t->rx[1];
    if ((pcb & 0x80) == 0) { /* I-block */
      size_t len = t->rx[2];

      if (((pcb & PCB_I_NS) ? 1 : 0) != t->nr) {
        if (++errors > SE050_T1_RETRIES) return give_up(t, SE050_T1_ERR_PROTOCOL);
        r = send_block(t, (uint8_t) (PCB_R | (t->nr ? PCB_R_NR : 0) | PCB_R_ERR_OTHER), NULL, 0);
        if (r != SE050_T1_OK) return r;
        continue;
      }
      if (!acked) {
        t->ns ^= 1;
        acked = true;
      }
      t->nr ^= 1;
      if (got + len > cap) {
        t->outcome_unknown = false; /* P: the chip answered, so it ran the command */
        return SE050_T1_ERR_OVERFLOW;
      }
      memcpy(rsp + got, t->rx + 3, len);
      got += len;
      *rsp_len = got;
      if (!(pcb & PCB_I_MORE)) return SE050_T1_OK;
      /* acknowledge a chained block: N(R) names the next one (F) */
      errors = 0;
      r = send_block(t, (uint8_t) (PCB_R | (t->nr ? PCB_R_NR : 0)), NULL, 0);
      if (r != SE050_T1_OK) return r;
    } else if ((pcb & 0xC0) == PCB_R) {
      /* L: the chip did not take our last block. Only if it says so
       * plainly: an error code and nothing else in the block. If the last
       * block is the command, the R-block must also name it: an R-block
       * naming the next one says the chip has taken the command, and that
       * is not a reason to send it a second time. If the last block is an
       * R-block of ours or an answer to WTX, the chip has the command and
       * names the next; sending such a block again runs nothing twice. */
      if (t->rx[2] != 0 || (pcb & 0x2C) != 0) return SE050_T1_ERR_PROTOCOL;
      if ((pcb & 0x03) == 0 || (pcb & 0x03) == 0x03) return SE050_T1_ERR_PROTOCOL;
      if (t->last_is_cmd && ((pcb & PCB_R_NR) ? 1 : 0) != t->ns) return SE050_T1_ERR_PROTOCOL;
      /* se050_t1_transceive_once: not even the retransmission the
       * protocol asks for; the outcome stays unknown (P) */
      if (t->once && t->last_is_cmd) return SE050_T1_ERR_CRC;
      if (++errors > SE050_T1_RETRIES) return give_up(t, SE050_T1_ERR_CRC);
      r = resend(t);
      if (r != SE050_T1_OK) return r;
    } else if (is_wtx_request(t)) {
      errors = 0;
      r = answer_wtx(t);
      if (r != SE050_T1_OK) return r;
    } else {
      return SE050_T1_ERR_PROTOCOL;
    }
  }
}

/* One command and its answer; see se050_t1.h. */
static int exchange(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, uint8_t *rsp, size_t cap,
                    size_t *rsp_len) {
  int r;

  t->outcome_unknown = false;
  t->cause = SE050_T1_OK;
  if (!cmd || !rsp || !rsp_len || cmd_len == 0) return SE050_T1_ERR_ARG;
  if (cmd_len > SE050_T1_INF_MAX) return SE050_T1_ERR_UNSUPPORTED;
  *rsp_len = 0;
  begin(t);
  if (t->need_reset) {
    r = pay_reset(t);
    if (r != SE050_T1_OK) return end(t, r);
  } else if (t->desync) {
    r = resync(t);
    if (r != SE050_T1_OK) return end(t, r);
  }
  /* If the recovery took the last of the deadline, the command is not sent:
   * the chip could run it with no time left to read its answer. */
  if (t->left_ms == 0) return end(t, SE050_T1_ERR_TIMEOUT);
  r = transceive(t, cmd, cmd_len, rsp, cap, rsp_len);
  /* Anything but a whole answer leaves the two ends unsure of each other's
   * sequence numbers. An answer too large for the buffer was received
   * whole only if it was the last block; resynchronising costs one
   * exchange, so do it in every case. */
  if (r != SE050_T1_OK && !t->reset_made) t->desync = true; /* give_up() has put both ends in step */
  if (r == SE050_T1_OK) t->outcome_unknown = false;
  if (t->outcome_unknown) t->cause = r;
  return end(t, r);
}

int se050_t1_exchange(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, uint8_t *rsp, size_t cap,
                      size_t *rsp_len, bool once) {
  int r;

  if (!t) return SE050_T1_ERR_ARG;
  t->once = once;
  r = exchange(t, cmd, cmd_len, rsp, cap, rsp_len);
  t->once = false;
  return once && r != SE050_T1_OK && t->outcome_unknown ? SE050_T1_ERR_UNKNOWN : r;
}

/* The public calls send in the clear whatever they are given: refused
 * while a channel is attached, which they would go around. */
static bool refused(struct se050_t1 *t, size_t *rsp_len) {
  if (!t || !t->scp03) return false;
  if (rsp_len) *rsp_len = 0; /* as every other failure leaves it */
  t->outcome_unknown = false; /* nothing was sent */
  t->cause = SE050_T1_OK;
  return true;
}

int se050_t1_transceive(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, uint8_t *rsp, size_t cap,
                        size_t *rsp_len) {
  if (refused(t, rsp_len)) return SE050_T1_ERR_ARG;
  return se050_t1_exchange(t, cmd, cmd_len, rsp, cap, rsp_len, false);
}

int se050_t1_transceive_once(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, uint8_t *rsp, size_t cap,
                             size_t *rsp_len) {
  if (refused(t, rsp_len)) return SE050_T1_ERR_ARG;
  return se050_t1_exchange(t, cmd, cmd_len, rsp, cap, rsp_len, true);
}
