/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Tests for the SE050 transport (se050_t1.c) and its commands
 * (se050_apdu.c, se050_p256.c), against a model of the chip's end of the protocol
 * (fake_se050.c). Run on the development machine with "make test", or:
 *
 *   cc -Wall -Wextra -O2 -Isrc -DSE050_UNVERIFIED -o /tmp/test_se050 test/test_se050.c test/fake_se050.c src/se050_t1.c src/se050_apdu.c src/se050_aes.c src/se050_scp03.c src/se050_p256.c src/se050_unverified.c && /tmp/test_se050
 *
 * The model is written from the same sources as the transport: these tests
 * show that the transport does what it intends, not that the chip agrees.
 */
#include <stdio.h>
#include <string.h>

#include "se050_aes.h"
#include "se050_apdu.h"
#include "se050_apdu_internal.h"
#include "se050_scp03.h"
#include "se050_p256.h"
#include "se050_t1.h"
#include "se050_unverified.h"
#include "fake_se050.h"

static int failures, checks;

static void check(const char *what, int ok) {
  checks++;
  if (!ok) failures++;
  printf("%-4s %s\n", ok ? "ok" : "FAIL", what);
}

static struct fake_se050 fake;
static struct se050_t1 t;
static uint8_t answer_buf[SE050_BUFFER_SIZE]; /* the caller's answer buffer (se050_set_buffer) */

/* Every block the code under test has written, in every test, is checked by
 * the model against the list of blocks that may reach the real chip
 * (fake_se050.h). The count is carried over each new start. */
static unsigned forbidden_total;
static uint8_t forbidden_last;

static unsigned unknown_total; /* commands the model did not know, outside tests that send their own */

static void reinit(void) {
  forbidden_total += fake.forbidden;
  if (fake.forbidden) forbidden_last = fake.forbidden_pcb;
  if (!fake.any_apdu) unknown_total += fake.unknown_apdus;
  fake_se050_init(&fake);
}

static void start(void) {
  struct i2c_bus bus;

  reinit();
  bus = fake_se050_bus(&fake);
  se050_t1_init(&t, &bus, SE050_I2C_ADDR);
  se050_set_buffer(&t, answer_buf, sizeof(answer_buf));
}

/* ---- the CRC --------------------------------------------------------- */

/* The same CRC computed another way: MSB first with the polynomial 0x1021 on
 * bit-reversed bytes, the result bit-reversed. */
static uint8_t rev8(uint8_t b) {
  uint8_t r = 0;
  int i;
  for (i = 0; i < 8; i++) r = (uint8_t) (r << 1 | ((b >> i) & 1));
  return r;
}

static uint16_t crc_other(const uint8_t *b, size_t len) {
  uint16_t c = 0xFFFF, r = 0;
  size_t i;
  int k;

  for (i = 0; i < len; i++) {
    c ^= (uint16_t) (rev8(b[i]) << 8);
    for (k = 0; k < 8; k++) c = (c & 0x8000) ? (uint16_t) (c << 1 ^ 0x1021) : (uint16_t) (c << 1);
  }
  for (k = 0; k < 16; k++) r = (uint16_t) (r << 1 | ((c >> k) & 1));
  return (uint16_t) (r ^ 0xFFFF);
}

static void test_crc(void) {
  static const uint8_t check_str[] = "123456789";
  uint8_t out[2], b[64];
  int i, same = 1;

  /* The published check value of the X.25 CRC (CRC-16/IBM-SDLC) */
  se050_t1_crc(check_str, 9, out);
  check("CRC of \"123456789\" is 906E, sent 6E 90", out[0] == 0x6E && out[1] == 0x90);
  for (i = 0; i < 64; i++) b[i] = (uint8_t) (i * 37 + 11);
  for (i = 0; i <= 64; i++) {
    uint16_t o = crc_other(b, (size_t) i);
    se050_t1_crc(b, (size_t) i, out);
    if (out[0] != (uint8_t) o || out[1] != (uint8_t) (o >> 8)) same = 0;
  }
  check("CRC agrees with a second formulation for 0 to 64 bytes", same);
  {
    /* Blocks the SE050E2 on the bench sent on 2026-12-12 (docs/se050.md):
     * the answer to RESYNCH and the answer to SELECT. */
    static const uint8_t rsp[] = {0xa5, 0xe0, 0x00, 0x3f, 0x19};
    static const uint8_t sel[] = {0xa5, 0x00, 0x09, 0x07, 0x02, 0x00, 0x3f, 0x9f, 0xff, 0xff, 0x90, 0x00, 0xc2, 0x76};
    uint8_t a[2], b[2];

    se050_t1_crc(rsp, 3, a);
    se050_t1_crc(sel, 12, b);
    check("CRC matches two blocks the chip sent", a[0] == 0x3f && a[1] == 0x19 && b[0] == 0xc2 && b[1] == 0x76);
  }
}

/* ---- set-up ------------------------------------------------------------ */

static void test_init(void) {
  struct i2c_bus bus;

  reinit();
  bus = fake_se050_bus(&fake);
  bus.read = NULL;
  check("bus without read: refused", se050_t1_init(&t, &bus, SE050_I2C_ADDR) == SE050_T1_ERR_ARG);
  bus = fake_se050_bus(&fake);
  bus.write = NULL;
  check("bus without write: refused", se050_t1_init(&t, &bus, SE050_I2C_ADDR) == SE050_T1_ERR_ARG);
  bus = fake_se050_bus(&fake);
  bus.delay_ms = NULL;
  check("bus without delay: refused", se050_t1_init(&t, &bus, SE050_I2C_ADDR) == SE050_T1_ERR_ARG);
  check("no bus: refused", se050_t1_init(&t, NULL, SE050_I2C_ADDR) == SE050_T1_ERR_ARG);
  start();
  check("init sends nothing", fake.writes == 0 && fake.reads == 0);
}

/* ---- S-blocks ------------------------------------------------------------ */

static const uint8_t *frames_out[16];
static size_t frames_len[16];
static uint8_t frames_buf[16][300];
static unsigned nframes_out;

static void rec(void *ctx, bool to_chip, const uint8_t *f, size_t len) {
  (void) ctx;
  if (to_chip && nframes_out < 16 && len <= 300) {
    memcpy(frames_buf[nframes_out], f, len);
    frames_out[nframes_out] = frames_buf[nframes_out];
    frames_len[nframes_out++] = len;
  }
}

static void test_s_blocks(void) {
  uint8_t atr[64], crc[2];
  size_t len;

  start();
  nframes_out = 0;
  t.trace = rec;
  check("GET ATR: ok", se050_t1_get_atr(&t, atr, sizeof(atr), &len) == SE050_T1_OK);
  check("GET ATR: 35 bytes, as the model sends", len == 35 && atr[0] == 0x00 && atr[1] == 0xa0 && atr[34] == 0x4f);
  se050_t1_crc((const uint8_t[]){0x5A, 0xC7, 0x00}, 3, crc);
  check("GET ATR: sent exactly 5A C7 00 and the CRC", nframes_out == 1 && frames_len[0] == 5 &&
                                                         !memcmp(frames_out[0], ((const uint8_t[]){0x5A, 0xC7, 0x00}), 3) &&
                                                         frames_out[0][3] == crc[0] && frames_out[0][4] == crc[1]);
  check("GET ATR: too small a buffer is refused", se050_t1_get_atr(&t, atr, 10, &len) == SE050_T1_ERR_OVERFLOW);

  nframes_out = 0;
  t.ns = t.nr = 1;
  check("RESYNCH: ok", se050_t1_resync(&t) == SE050_T1_OK);
  check("RESYNCH: sent 5A C0 00", nframes_out == 1 && frames_out[0][1] == 0xC0 && frames_out[0][2] == 0);
  check("RESYNCH: sequence numbers back to 0", t.ns == 0 && t.nr == 0);

  nframes_out = 0;
  t.ns = t.nr = 1;
  check("interface soft reset: ok", se050_t1_soft_reset(&t, atr, sizeof(atr), &len) == SE050_T1_OK);
  check("interface soft reset: sent 5A CF 00, ATR back", nframes_out == 1 && frames_out[0][1] == 0xCF && len == 35);
  check("interface soft reset: sequence numbers back to 0", t.ns == 0 && t.nr == 0);
  t.trace = NULL;

  start();
  fake.refuse_get_atr = true;
  check("GET ATR refused with R-blocks: an error, not a hang",
        se050_t1_get_atr(&t, atr, sizeof(atr), &len) == SE050_T1_ERR_CRC);
  check("GET ATR refused: sent 1 + 10 times, then S(interface soft reset), answered",
        fake.s_blocks_in == 1 + SE050_T1_RETRIES + 1 && fake.soft_resets_in == 1 && t.stats.soft_resets == 1 &&
            !t.need_reset && !t.desync);
  start();
  fake.corrupt_out = 1;
  check("GET ATR with a damaged answer: sent again, ok", se050_t1_get_atr(&t, atr, sizeof(atr), &len) == SE050_T1_OK && len == 35 && fake.s_blocks_in == 2);
  start();
  fake.wrong_s_response = true;
  check("GET ATR answered with another S response: SE050_T1_ERR_PROTOCOL",
        se050_t1_get_atr(&t, atr, sizeof(atr), &len) == SE050_T1_ERR_PROTOCOL);
  check("RESYNCH answered with another S response: SE050_T1_ERR_PROTOCOL",
        se050_t1_resync(&t) == SE050_T1_ERR_PROTOCOL);
  start();
  fake.wtx = 0;
  fake.busy_polls = 20;
  check("GET ATR polled for: ok", se050_t1_get_atr(&t, atr, sizeof(atr), &len) == SE050_T1_OK && t.stats.nacked == 20);
}

/* ---- the commands, normal paths --------------------------------------- */

static void test_commands(void) {
  static const uint8_t select[] = {0x00, 0xA4, 0x04, 0x00, 0x10, 0xA0, 0x00, 0x00, 0x03, 0x96, 0x54,
                                   0x53, 0x00, 0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00};
  static const uint8_t version[] = {0x80, 0x04, 0x00, 0x20, 0x00};
  static const uint8_t random16[] = {0x80, 0x04, 0x00, 0x49, 0x00, 0x00, 0x04, 0x41, 0x02, 0x00, 0x10, 0x00, 0x00};
  uint8_t data[300], cmd[13];
  size_t len;
  uint16_t sw;
  int i, ok;

  check("SELECT bytes are as written in the header", sizeof(se050_cmd_select) == sizeof(select) &&
                                                         !memcmp(se050_cmd_select, select, sizeof(select)));
  se050_cmd_get_random(16, cmd);
  check("GetRandom 16 bytes are as written in the header", !memcmp(cmd, random16, 13));

  start();
  check("SELECT: ok", se050_select(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK && sw == 0x9000);
  check("SELECT: the chip got exactly the command", fake.last_apdu_len == sizeof(select) &&
                                                       !memcmp(fake.last_apdu, select, sizeof(select)));
  check("SELECT: 7 bytes of version", len == 7 && !memcmp(data, fake.version, 7));
  check("GetVersion: ok", se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK && sw == 0x9000);
  check("GetVersion: the chip got exactly 80 04 00 20 00",
        fake.last_apdu_len == 5 && !memcmp(fake.last_apdu, version, 5));
  check("GetVersion: tag 41 read", len == 7 && !memcmp(data, fake.version, 7));
  check("GetRandom 16: ok", se050_get_random(&t, data, 16, &sw) == SE050_T1_OK && sw == 0x9000);
  check("GetRandom 16: the chip got exactly the command", fake.last_apdu_len == 13 && !memcmp(fake.last_apdu, random16, 13));
  for (ok = 1, i = 0; i < 16; i++) ok &= data[i] == (uint8_t) (0x10 + i);
  check("GetRandom 16: the bytes", ok);
  check("GetRandom 128 (one block of 132): ok", se050_get_random(&t, data, 128, &sw) == SE050_T1_OK);
  check("GetRandom 0 and 129: refused, nothing sent", se050_get_random(&t, data, 0, &sw) == SE050_T1_ERR_ARG &&
                                                         se050_get_random(&t, data, 129, &sw) == SE050_T1_ERR_ARG &&
                                                         fake.apdus == 4);
  check("I-blocks alternate N(S): 00 40 00 40", fake.npcb_in == 4 && fake.pcb_in[0] == 0x00 &&
                                                    fake.pcb_in[1] == 0x40 && fake.pcb_in[2] == 0x00 &&
                                                    fake.pcb_in[3] == 0x40);
  check("no retries, no resends", fake.resent == 0 && fake.crc_errors_in == 0 && t.stats.bad_blocks == 0);

  start();
  fake.sw_override = 0x6985;
  check("status word 6985: SE050_ERR_SW with the word", se050_select(&t, data, sizeof(data), &len, &sw) == SE050_ERR_SW && sw == 0x6985);
  fake.sw_override = 0;
  check("after a status word error the next command works", se050_get_random(&t, data, 16, &sw) == SE050_T1_OK);

  start();
  {
    uint8_t big[255];
    memset(big, 0, sizeof(big));
    check("a command of 255 bytes: refused, chaining is not implemented",
          se050_t1_transceive(&t, big, 255, data, sizeof(data), &len) == SE050_T1_ERR_UNSUPPORTED);
    check("... and nothing was sent", fake.writes == 0);
    check("a command of 0 bytes: refused", se050_t1_transceive(&t, big, 0, data, sizeof(data), &len) == SE050_T1_ERR_ARG);
  }
}

/* ---- faults --------------------------------------------------------------- */

static int random16(void) {
  uint8_t data[16];
  uint16_t sw;
  return se050_get_random(&t, data, 16, &sw);
}

static void test_faults(void) {
  uint8_t data[300];
  size_t len;
  uint16_t sw;
  int i, r;

  start();
  fake.corrupt_out = 1;
  check("CRC error from the chip: ok after one R-block", random16() == SE050_T1_OK);
  check("... the R-block was 81 (N(R) 0, CRC error) and the chip sent again",
        fake.r_blocks_in == 1 && fake.pcb_in[1] == 0x81 && fake.resent == 1);

  start();
  random16();
  fake.corrupt_out = 1;
  r = random16();
  check("CRC error on the second exchange: the R-block names N(R) 1 (91)", r == SE050_T1_OK && fake.pcb_in[2] == 0x91);

  start();
  fake.corrupt_in = 1;
  check("CRC error at the chip: ok after sending again", random16() == SE050_T1_OK);
  check("... the I-block went twice, the same", t.stats.resent == 1 && fake.crc_errors_in == 1 && fake.i_blocks_in == 1 &&
                                                  fake.apdus == 1);

  start();
  fake.corrupt_out = 100;
  check("CRC errors that do not stop: SE050_T1_ERR_CRC", random16() == SE050_T1_ERR_CRC);
  check("... after 10 R-blocks, then S(interface soft reset), whose answers are damaged too",
        fake.r_blocks_in == SE050_T1_RETRIES && fake.pcb_in[11] == 0xCF && fake.soft_resets_in == 1 + SE050_T1_RETRIES &&
            t.need_reset);
  fake.corrupt_out = 0;
  check("... and the next call makes the soft reset first, then works",
        random16() == SE050_T1_OK && fake.pcb_in[22] == 0xCF && fake.pcb_in[23] == 0x00 && fake.apdus == 2 &&
            !t.need_reset);

  start();
  fake.corrupt_in = 100;
  check("CRC errors at the chip that do not stop: SE050_T1_ERR_CRC", random16() == SE050_T1_ERR_CRC);
  fake.corrupt_in = 0;
  check("... next call works", random16() == SE050_T1_OK);

  start();
  fake.busy_polls = 100;
  check("no acknowledge for 100 polls: ok", random16() == SE050_T1_OK);
  check("... 100 polls refused, 101 made", t.stats.nacked == 100 && t.stats.polls == 101);

  start();
  fake.wtx = 3;
  fake.wtx_mult = 5;
  check("three waiting time extensions: ok", random16() == SE050_T1_OK);
  check("... each answered with E3 and the multiplier echoed", fake.wtx_answers == 3 && fake.wtx_bad_answers == 0 &&
                                                                  t.stats.wtx == 3);
  check("... and the I-block went once", fake.i_blocks_in == 1);

  start();
  fake.wtx = 100000;
  fake.busy_polls = 20;
  check("waiting time extensions without end: SE050_T1_ERR_TIMEOUT", random16() == SE050_T1_ERR_TIMEOUT);
  check("... every request read was answered, within the deadline",
        fake.wtx_answers == t.stats.wtx && fake.wtx_answers > 32 && fake.wtx_bad_answers == 0 &&
            fake.ms <= t.budget_ms && fake.ms >= t.budget_ms - 25);

  start();
  fake.wtx = 2;
  fake.busy_polls = 300;
  check("WTX with long waits between: within 1000 ms, ok", random16() == SE050_T1_OK && fake.ms <= 1000);
  start();
  fake.wtx = 4;
  fake.busy_polls = 300;
  t.budget_ms = 1000;
  check("WTX that needs more than the deadline: SE050_T1_ERR_TIMEOUT", random16() == SE050_T1_ERR_TIMEOUT);
  check("... and the budget was kept", fake.ms <= t.budget_ms);

  start();
  fake.wrong_seq = 1;
  check("an I-block with the wrong N(S): ok after an R-block", random16() == SE050_T1_OK);
  check("... the R-block was 82 (N(R) 0, other error)", fake.pcb_in[1] == 0x82 && fake.resent == 1);
  start();
  fake.wrong_seq = 100;
  check("wrong N(S) every time: SE050_T1_ERR_PROTOCOL", random16() == SE050_T1_ERR_PROTOCOL);

  start();
  fake.truncate_out = 1;
  check("a block that ends short: ok after an R-block", random16() == SE050_T1_OK && fake.resent == 1);
  start();
  fake.bad_nad_once = true;
  check("a block with NAD 00: ok after an R-block", random16() == SE050_T1_OK && fake.resent == 1);

  start();
  fake.bad_nad_once = true;
  fake.bad_nad_crc_ok = true;
  check("a block with NAD 00 and a CRC that fits: still asked for again", random16() == SE050_T1_OK && fake.resent == 1);

  start();
  fake.long_tlv = true;
  {
    int ok = 1;
    r = se050_get_random(&t, data, 16, &sw);
    for (i = 0; i < 16; i++) ok &= data[i] == (uint8_t) (0x10 + i);
    check("TLV length as 82 00 10, as the chip sends it: the 16 bytes", r == SE050_T1_OK && ok);
    r = se050_get_version(&t, data, sizeof(data), &len, &sw);
    check("GetVersion with 82 00 07: the 7 bytes", r == SE050_T1_OK && len == 7 && !memcmp(data, fake.version, 7));
  }

  start();
  fake.oversize = true;
  r = se050_get_random(&t, data, 16, &sw);
  check("an answer longer than asked: SE050_ERR_FORMAT", r == SE050_ERR_FORMAT);
  start();
  fake.oversize = true;
  fake.chunk = 255;
  {
    static const uint8_t cmd[13] = {0x80, 0x04, 0x00, 0x49, 0x00, 0x00, 0x04, 0x41, 0x02, 0x00, 0x33, 0x00, 0x00};
    r = se050_t1_transceive(&t, cmd, 13, data, 100, &len);
    check("a block of 255 bytes into a buffer of 100: SE050_T1_ERR_OVERFLOW", r == SE050_T1_ERR_OVERFLOW);
    check("... nothing beyond the buffer was written (len 0)", len == 0);
    fake.oversize = false;
    check("... and the next call resynchronises and works", random16() == SE050_T1_OK);
  }

  start();
  fake.mute = true;
  check("a chip that never answers: SE050_T1_ERR_TIMEOUT", random16() == SE050_T1_ERR_TIMEOUT);
  check("... after one BWT, 1000 ms", fake.ms >= 990 && fake.ms <= 1000);
  t.budget_ms = 50;
  check("... with a budget of 50 ms: in 50 ms", (fake.ms = 0, random16() == SE050_T1_ERR_TIMEOUT) && fake.ms <= 50);

  start();
  fake.absent = true;
  r = random16();
  check("nothing on the bus: an error, not a hang", r == SE050_T1_ERR_BUS);
  check("... after 9 tries of the write, 1 ms apart", fake.writes == 9 && fake.ms == 8);

  start();
  fake.write_nacks = 3;
  check("writes refused three times: ok", random16() == SE050_T1_OK && t.stats.write_nacks == 3);

  /* chaining of the answer */
  start();
  fake.chunk = 8;
  {
    uint8_t out[100];
    int ok = 1;
    r = se050_get_random(&t, out, 64, &sw);
    for (i = 0; i < 64; i++) ok &= out[i] == (uint8_t) (0x10 + i);
    check("an answer in blocks of 8 (70 bytes, 9 blocks): ok", r == SE050_T1_OK && ok);
    check("... 8 R-blocks acknowledged them", fake.r_blocks_in == 8);
    check("... with N(R) alternating 90 80 90", fake.pcb_in[1] == 0x90 && fake.pcb_in[2] == 0x80 && fake.pcb_in[3] == 0x90);
    check("... and the next command is in step", random16() == SE050_T1_OK);
  }
  start();
  fake.chunk = 8;
  {
    uint8_t out[100];
    unsigned before;
    /* the first block arrives whole; then damage the next one */
    fake.busy_polls = 0;
    r = se050_get_random(&t, out, 30, &sw);
    check("chained answer: ok", r == SE050_T1_OK);
    before = fake.resent;
    fake.corrupt_out = 1;
    r = se050_get_random(&t, out, 30, &sw);
    check("chained answer with its first block damaged: ok after one resend", r == SE050_T1_OK && fake.resent == before + 1);
  }
  start();
  fake.chunk = 8;
  {
    uint8_t out[300];
    static const uint8_t cmd[13] = {0x80, 0x04, 0x00, 0x49, 0x00, 0x00, 0x04, 0x41, 0x02, 0x00, 0x40, 0x00, 0x00};
    r = se050_t1_transceive(&t, cmd, 13, out, 20, &len);
    check("chained answer larger than the buffer: SE050_T1_ERR_OVERFLOW", r == SE050_T1_ERR_OVERFLOW && len <= 20);
    check("... and the next call resynchronises and works", random16() == SE050_T1_OK);
  }
}

/* How many of the blocks the chip received had this PCB. */
static unsigned count_pcb(uint8_t pcb) {
  unsigned i, n = 0;

  for (i = 0; i < fake.npcb_in; i++) n += fake.pcb_in[i] == pcb;
  return n;
}

/* ---- found by review: what the first tests let through ------------------ */

static void test_review(void) {
  uint8_t data[300], cmd[254];
  size_t len;
  uint16_t sw;
  int r;

  /* the rule itself: the model notices a block that is not allowed */
  {
    static const uint8_t chip_reset[5] = {0x5a, 0xc6, 0x00, 0x00, 0x00};
    static const uint8_t end_session[5] = {0x5a, 0xc5, 0x00, 0x00, 0x00};
    uint8_t b[5];
    struct i2c_bus bus;

    start();
    bus = fake_se050_bus(&fake);
    memcpy(b, chip_reset, 5);
    se050_t1_crc(b, 3, b + 3);
    bus.write(bus.ctx, SE050_I2C_ADDR, b, 5);
    memcpy(b, end_session, 5);
    se050_t1_crc(b, 3, b + 3);
    bus.write(bus.ctx, SE050_I2C_ADDR, b, 5);
    check("the model counts S(chip reset) and S(end of session) as forbidden", fake.forbidden == 2);
    {
      /* DeleteAll: GetVersion's bytes with P2 2A */
      static const uint8_t del[5] = {0x80, 0x04, 0x00, 0x2A, 0x00};
      uint8_t f[10] = {0x5a, 0x00, 0x05};

      memcpy(f + 3, del, 5);
      se050_t1_crc(f, 8, f + 8);
      bus.write(bus.ctx, SE050_I2C_ADDR, f, 10);
      check("... and a command that is not one of the three", fake.forbidden == 3);
      f[1] = 0x20; /* GetVersion itself, but with the M bit */
      f[6] = 0x20;
      se050_t1_crc(f, 8, f + 8);
      bus.write(bus.ctx, SE050_I2C_ADDR, f, 10);
      f[0] = 0x00; /* a block with a wrong CRC */
      bus.write(bus.ctx, SE050_I2C_ADDR, f, 10);
      check("... an I-block with the M bit, and a block with a wrong CRC", fake.forbidden == 5);
    }
    fake.forbidden = 0; /* these were the test's own */
    fake.unknown_apdus = 0;
  }

  /* an R-block that does not plainly ask for the command again */
  start();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x90; /* no error code: an acknowledgement, N(R) 1 */
  r = random16();
  check("an R-block that acknowledges instead of an answer: SE050_T1_ERR_PROTOCOL", r == SE050_T1_ERR_PROTOCOL);
  check("... and the command was not sent again", fake.i_blocks_in == 1 && t.stats.resent == 0);
  check("... the next call resynchronises and works", random16() == SE050_T1_OK && count_pcb(0xC0) == 1);

  start();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x80; /* no error code, N(R) 0 */
  check("the same with N(R) 0: not sent again either", random16() == SE050_T1_ERR_PROTOCOL && fake.i_blocks_in == 1);

  start();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x91; /* a CRC error, but naming the next block, not this one */
  check("an R-block with an error code and the other N(R): not sent again",
        random16() == SE050_T1_ERR_PROTOCOL && fake.i_blocks_in == 1);

  start();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x81; /* a CRC error naming this block */
  check("an R-block with an error code and this block's N(R): sent again, ok",
        random16() == SE050_T1_OK && fake.i_blocks_in == 2 && t.stats.resent == 1);

  start();
  random16();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x92; /* the second command has N(S) 1 */
  check("on the second command the block to name is N(R) 1", random16() == SE050_T1_OK && t.stats.resent == 1);

  start();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x81;
  fake.r_instead_len = 1;
  check("an R-block with an information field: SE050_T1_ERR_PROTOCOL", random16() == SE050_T1_ERR_PROTOCOL &&
                                                                        fake.i_blocks_in == 1);
  start();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x83;
  check("an R-block with both error bits: SE050_T1_ERR_PROTOCOL", random16() == SE050_T1_ERR_PROTOCOL);
  start();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x85;
  check("an R-block with a reserved bit set: SE050_T1_ERR_PROTOCOL", random16() == SE050_T1_ERR_PROTOCOL);

  /* an R-block from the chip when our last block was not the command: the
   * chip has taken the command by then and names the next one */
  start();
  fake.wtx = 1;
  fake.corrupt_in_nth = 2; /* the command arrives whole, our answer to WTX damaged */
  r = random16();
  check("our answer to WTX damaged at the chip: sent again, ok in the same call",
        r == SE050_T1_OK && t.stats.resent == 1 && fake.i_blocks_in == 1 && fake.wtx_answers == 1 && fake.crc_errors_in == 1);
  check("... the chip's R-block named the next command, not this one, and that is accepted there",
        fake.pcb_in[1] == 0xE3 && fake.pcb_in[2] == 0xE3);
  check("... and the link stays in step", random16() == SE050_T1_OK && count_pcb(0xC0) == 0);
  start();
  fake.chunk = 11;
  fake.corrupt_in_nth = 2; /* our acknowledgement of the first chained block damaged */
  r = random16();
  check("our acknowledgement of a chained block damaged at the chip: sent again, ok",
        r == SE050_T1_OK && t.stats.resent == 1 && fake.i_blocks_in == 1);
  {
    struct i2c_bus bus;
    uint8_t x[2] = {0, 0};

    start();
    bus = fake_se050_bus(&fake);
    bus.write_reg(bus.ctx, SE050_I2C_ADDR, 0x10, x, 2);
    bus.read_reg(bus.ctx, SE050_I2C_ADDR, 0x10, x, 2);
    check("the model counts a register transfer as forbidden", fake.forbidden == 2);
    fake.forbidden = 0; /* the test's own */
  }

  /* an R-block with an information field in answer to an S request */
  start();
  fake.refuse_get_atr = true;
  fake.s_r_len = 1;
  check("GET ATR answered with an R-block that has an information field: SE050_T1_ERR_PROTOCOL, not sent again",
        se050_t1_get_atr(&t, data, sizeof(data), &len) == SE050_T1_ERR_PROTOCOL && fake.s_blocks_in == 1);
  start();
  fake.refuse_get_atr = true;
  check("GET ATR answered with a plain R-block: sent again until the retries are used up, then the soft reset",
        se050_t1_get_atr(&t, data, sizeof(data), &len) == SE050_T1_ERR_CRC &&
            fake.s_blocks_in == 1 + SE050_T1_RETRIES + 1 && fake.soft_resets_in == 1);

  /* a failed S exchange leaves the link to be resynchronised */
  start();
  fake.mute = true;
  check("RESYNCH with no answer fails", se050_t1_resync(&t) == SE050_T1_ERR_TIMEOUT);
  fake.mute = false;
  check("... and the next command resynchronises first", random16() == SE050_T1_OK && count_pcb(0xC0) == 2 &&
                                                         fake.pcb_in[fake.npcb_in - 2] == 0xC0);
  start();
  fake.mute = true;
  check("soft reset with no answer fails", se050_t1_soft_reset(&t, data, sizeof(data), &len) == SE050_T1_ERR_TIMEOUT);
  fake.mute = false;
  check("... and the next command resynchronises first", random16() == SE050_T1_OK && count_pcb(0xC0) == 1);
  start();
  fake.mute = true;
  check("GET ATR with no answer fails", se050_t1_get_atr(&t, data, sizeof(data), &len) == SE050_T1_ERR_TIMEOUT);
  fake.mute = false;
  check("... and the next command resynchronises first", random16() == SE050_T1_OK && count_pcb(0xC0) == 1);

  /* a resynchronisation is done once, not before every command after it */
  start();
  fake.corrupt_out = 100;
  random16();
  fake.corrupt_out = 0;
  random16();
  random16();
  random16();
  check("after used-up retries one soft reset is owed, and made once, before the next command only",
        count_pcb(0xCF) == 1 + SE050_T1_RETRIES + 1 && count_pcb(0xC0) == 0 && fake.apdus == 4);

  /* waiting time extensions */
  start();
  fake.wtx = 1;
  fake.wtx_len = 2;
  check("a WTX request with two bytes: SE050_T1_ERR_PROTOCOL, not answered",
        random16() == SE050_T1_ERR_PROTOCOL && fake.wtx_answers == 0);
  start();
  fake.wtx_on_s = 2;
  fake.wtx_mult = 7;
  check("WTX before the answer to RESYNCH: answered, ok",
        se050_t1_resync(&t) == SE050_T1_OK && fake.wtx_answers == 2 && fake.wtx_bad_answers == 0);
  check("... and before GET ATR", se050_t1_get_atr(&t, data, sizeof(data), &len) == SE050_T1_OK && len == 35 &&
                                    fake.wtx_answers == 4);

  /* the longest command that fits one block */
  start();
  fake.any_apdu = true;
  memset(cmd, 0x5c, sizeof(cmd));
  r = se050_t1_transceive(&t, cmd, 254, data, sizeof(data), &len);
  check("a command of 254 bytes goes in one block", r == SE050_T1_OK && fake.last_apdu_len == 254 &&
                                                    !memcmp(fake.last_apdu, cmd, 254) && len == 2 && data[0] == 0x6D);

  /* chained answers: an even number of blocks, and errors in several of them */
  start();
  fake.chunk = 11; /* the 20 bytes of GetRandom 16 in two blocks */
  check("an answer in two blocks: ok", random16() == SE050_T1_OK && fake.r_blocks_in == 1);
  check("... and the next two commands still fit the sequence", random16() == SE050_T1_OK && random16() == SE050_T1_OK &&
                                                                fake.i_blocks_in == 3 && count_pcb(0xC0) == 0);
  start();
  fake.chunk = 4; /* five blocks */
  fake.corrupt_each = true;
  r = random16();
  check("five chained blocks, each damaged once: ok, the errors are counted per block",
        r == SE050_T1_OK && t.stats.bad_blocks == 5 && fake.resent == 5);
  fake.corrupt_each = false;
  check("... and the sequence still fits", random16() == SE050_T1_OK && count_pcb(0xC0) == 0);

  /* an answer cut off in the middle of a chain */
  start();
  fake.chunk = 8;
  {
    uint8_t c[13];

    se050_cmd_get_random(16, c);
    r = se050_t1_transceive(&t, c, 13, data, 10, &len); /* room for the first block only */
  }
  check("an answer too large, with blocks still to come: SE050_T1_ERR_OVERFLOW", r == SE050_T1_ERR_OVERFLOW);
  fake.chunk = 0;
  check("... the next call sends RESYNCH before its command, and works",
        random16() == SE050_T1_OK && count_pcb(0xC0) == 1 && fake.midchain_i_blocks == 0);

  /* answers whose TLV does not hold what it says */
  {
    static const uint8_t lie_short[] = {0x41, 0x08, 7, 2, 0, 1, 2, 3, 4, 0x90, 0x00};       /* says 8, has 7 */
    static const uint8_t lie_81[] = {0x41, 0x81, 0x90, 0x00};                               /* 81 and nothing */
    static const uint8_t lie_82[] = {0x41, 0x82, 0x00, 0x90, 0x00};                         /* 82 and one byte */
    static const uint8_t lie_82_long[] = {0x41, 0x82, 0x00, 0x08, 7, 2, 0, 1, 2, 3, 4, 0x90, 0x00};
    static const uint8_t form_81[] = {0x41, 0x81, 0x07, 7, 2, 0, 1, 2, 3, 4, 0x90, 0x00};   /* a true 81 form */
    static const uint8_t wrong_tag[] = {0x42, 0x07, 7, 2, 0, 1, 2, 3, 4, 0x90, 0x00};
    static const uint8_t reserved_len[] = {0x41, 0x83, 0, 0, 7, 7, 2, 0, 1, 2, 3, 4, 0x90, 0x00};
    static const uint8_t len_80[] = {0x41, 0x80, 7, 2, 0, 1, 2, 3, 4, 0x90, 0x00};          /* 80: no such form */
    static const uint8_t no_sw[] = {0x90};
#define RAW(a) (fake.raw_answer = (a), fake.raw_answer_len = sizeof(a))

    start();
    RAW(lie_short);
    check("a TLV one byte longer than the answer: SE050_ERR_FORMAT",
          se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT && len == 0);
    RAW(lie_81);
    check("a length of the form 81 with nothing after it: SE050_ERR_FORMAT",
          se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT);
    RAW(lie_82);
    check("a length of the form 82 with one byte after it: SE050_ERR_FORMAT",
          se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT);
    RAW(lie_82_long);
    check("the form 82 saying one byte more than there is: SE050_ERR_FORMAT",
          se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT);
    RAW(form_81);
    check("a true length of the form 81: ok", se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK &&
                                               len == 7 && data[6] == 4);
    RAW(wrong_tag);
    check("another tag: SE050_ERR_FORMAT", se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT);
    RAW(reserved_len);
    check("a length byte of 83: SE050_ERR_FORMAT", se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT);
    RAW(len_80);
    check("a length byte of 80: SE050_ERR_FORMAT", se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT);
    {
      /* 80 with 128 bytes really after it, so that taking 80 for a length would fit */
      static uint8_t len_80_full[2 + 128 + 2] = {0x41, 0x80};
      len_80_full[130] = 0x90;
      RAW(len_80_full);
      check("a length byte of 80 with 128 bytes after it: SE050_ERR_FORMAT",
            se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT);
    }
    RAW(no_sw);
    check("an answer of one byte, no status word: SE050_ERR_FORMAT",
          se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT);
    check("... and after all of those the link is still in step", random16() == SE050_T1_OK && count_pcb(0xC0) == 0);
#undef RAW
  }
}

/* ---- the five commands that look at objects -------------------------- */

/* The headers (CLA, INS, P1, P2) this code may send, and nothing else. */
static int header_allowed(const uint8_t *c) {
  static const uint8_t ok[8][4] = {
      {0x00, 0xA4, 0x04, 0x00}, /* SELECT */
      {0x80, 0x04, 0x00, 0x20}, /* GetVersion */
      {0x80, 0x04, 0x00, 0x49}, /* GetRandom */
      {0x80, 0x02, 0x0B, 0x25}, /* ReadECCurveList */
      {0x80, 0x04, 0x00, 0x22}, /* GetFreeMemory */
      {0x80, 0x02, 0x00, 0x25}, /* ReadIDList */
      {0x80, 0x04, 0x00, 0x27}, /* CheckObjectExists */
      {0x80, 0x02, 0x00, 0x3B}, /* ReadAttributes */
  };
  int i;

  if (c[1] == 0x01 || c[1] == 0x03) return 0;                  /* WRITE, CRYPTO */
  if (c[1] == 0x04 && (c[3] == 0x28 || c[3] == 0x2A)) return 0; /* DeleteObject, DeleteAll */
  for (i = 0; i < 8; i++)
    if (!memcmp(c, ok[i], 4)) return 1;
  return 0;
}

static uint32_t lcg = 12345;
static uint32_t next_id(void) {
  lcg = lcg * 1664525u + 1013904223u;
  return lcg;
}

static void test_object_bytes(void) {
  static const uint8_t curves[5] = {0x80, 0x02, 0x0B, 0x25, 0x00};
  static const uint8_t mem[3][8] = {{0x80, 0x04, 0x00, 0x22, 0x03, 0x41, 0x01, 0x01},
                                    {0x80, 0x04, 0x00, 0x22, 0x03, 0x41, 0x01, 0x02},
                                    {0x80, 0x04, 0x00, 0x22, 0x03, 0x41, 0x01, 0x03}};
  static const uint8_t list0[16] = {0x80, 0x02, 0x00, 0x25, 0x00, 0x00, 0x07, 0x41,
                                    0x02, 0x00, 0x00, 0x42, 0x01, 0xFF, 0x00, 0x00};
  static const uint8_t list1234[16] = {0x80, 0x02, 0x00, 0x25, 0x00, 0x00, 0x07, 0x41,
                                       0x02, 0x12, 0x34, 0x42, 0x01, 0xFF, 0x00, 0x00};
  static const uint8_t exists[11] = {0x80, 0x04, 0x00, 0x27, 0x06, 0x41, 0x04, 0x57, 0x41, 0x00, 0x01};
  static const uint8_t attrs[11] = {0x80, 0x02, 0x00, 0x3B, 0x06, 0x41, 0x04, 0x7F, 0xFF, 0x02, 0x05};
  uint8_t cmd[16], c13[13];
  uint32_t ids[4], bytes;
  bool or_more;
  size_t n;
  uint16_t sw;
  unsigned i;
  int ok, headers;
  uint8_t more, result;

  check("ReadECCurveList is exactly 80 02 0B 25 00", !memcmp(se050_cmd_read_ec_curve_list, curves, 5));
  check("GetFreeMemory is exactly 80 04 00 22 03 41 01 and 01, 02, 03",
        sizeof(se050_cmd_get_free_memory) == sizeof(mem) && !memcmp(se050_cmd_get_free_memory, mem, sizeof(mem)));
  se050_cmd_read_id_list(0, cmd);
  ok = !memcmp(cmd, list0, 16);
  se050_cmd_read_id_list(0x1234, cmd);
  check("ReadIDList at offsets 0 and 1234h is exactly 80 02 00 25 00 00 07 41 02 <offset> 42 01 FF 00 00",
        ok && !memcmp(cmd, list1234, 16));
  se050_cmd_check_object_exists(0x57410001, cmd);
  check("CheckObjectExists 57410001 is exactly 80 04 00 27 06 41 04 57 41 00 01", !memcmp(cmd, exists, 11));
  check("CheckObjectExists: P2 is 27h, not 28h (DeleteObject) and not 2Ah (DeleteAll)",
        cmd[1] == 0x04 && cmd[3] == 0x27 && cmd[3] != 0x28 && cmd[3] != 0x2A);
  se050_cmd_read_attributes(0x7FFF0205, cmd);
  check("ReadAttributes 7FFF0205 is exactly 80 02 00 3B 06 41 04 7F FF 02 05", !memcmp(cmd, attrs, 11));

  /* every value of the parameters leaves the rest of the bytes alone */
  for (ok = 1, headers = 1, i = 0; i <= 0xFFFF; i++) {
    se050_cmd_read_id_list((uint16_t) i, cmd);
    ok &= !memcmp(cmd, list0, 9) && cmd[9] == (uint8_t) (i >> 8) && cmd[10] == (uint8_t) i && !memcmp(cmd + 11, list0 + 11, 5);
    headers &= header_allowed(cmd);
  }
  check("ReadIDList at all 65536 offsets: only the offset changes", ok && headers);
  {
    static const uint32_t edge[] = {0, 1, 0x27, 0x28, 0x2A, 0x7FFF0205, 0x80000000, 0xFFFFFFFF, 0x28282828, 0x2A2A2A2A};

    for (ok = 1, i = 0; i < 200000 + sizeof(edge) / sizeof(edge[0]); i++) {
      uint32_t id = i < sizeof(edge) / sizeof(edge[0]) ? edge[i] : next_id();
      uint8_t a[11];

      se050_cmd_check_object_exists(id, cmd);
      se050_cmd_read_attributes(id, a);
      ok &= !memcmp(cmd, exists, 7) && !memcmp(a, attrs, 7) && cmd[7] == (uint8_t) (id >> 24) &&
            cmd[8] == (uint8_t) (id >> 16) && cmd[9] == (uint8_t) (id >> 8) && cmd[10] == (uint8_t) id &&
            !memcmp(cmd + 7, a + 7, 4);
      headers &= header_allowed(cmd) && header_allowed(a);
    }
  }
  check("CheckObjectExists and ReadAttributes for 200010 identifiers: only the identifier changes", ok);
  for (i = 0; i <= 0xFFFF; i++) {
    se050_cmd_get_random(i, c13);
    headers &= header_allowed(c13);
  }
  headers &= header_allowed(se050_cmd_select) && header_allowed(se050_cmd_get_version) &&
             header_allowed(se050_cmd_read_ec_curve_list) && header_allowed(se050_cmd_get_free_memory[0]) &&
             header_allowed(se050_cmd_get_free_memory[1]) && header_allowed(se050_cmd_get_free_memory[2]);
  check("every command any builder or constant gives has a header from the allowed list", headers);
  {
    static const uint8_t del_obj[4] = {0x80, 0x04, 0x00, 0x28}, del_all[4] = {0x80, 0x04, 0x00, 0x2A},
                         write[4] = {0x80, 0x01, 0x01, 0x00}, crypto[4] = {0x80, 0x03, 0x0C, 0x09},
                         read_type[4] = {0x80, 0x02, 0x00, 0x26};
    check("... and that list refuses DeleteObject, DeleteAll, WRITE, CRYPTO and ReadType",
          !header_allowed(del_obj) && !header_allowed(del_all) && !header_allowed(write) && !header_allowed(crypto) &&
              !header_allowed(read_type));
  }

  /* memory types other than 1 to 3: nothing sent */
  start();
  check("GetFreeMemory of type 0, 4 and FFh: refused, nothing sent",
        se050_get_free_memory(&t, 0, &bytes, &or_more, &sw) == SE050_T1_ERR_ARG &&
            se050_get_free_memory(&t, 4, &bytes, &or_more, &sw) == SE050_T1_ERR_ARG &&
            se050_get_free_memory(&t, 0xFF, &bytes, &or_more, &sw) == SE050_T1_ERR_ARG && fake.writes == 0);

  /* the model's own rule notices near misses */
  {
    static const uint8_t bad[][12] = {
        {11, 0x80, 0x04, 0x00, 0x28, 0x06, 0x41, 0x04, 0x57, 0x41, 0x00, 0x01}, /* DeleteObject */
        {5, 0x80, 0x04, 0x00, 0x2A, 0x00},                                     /* DeleteAll */
        {11, 0x80, 0x02, 0x01, 0x26, 0x06, 0x41, 0x04, 0x57, 0x41, 0x00, 0x01}, /* ReadType, with P1 01 */
        {11, 0x80, 0x01, 0x00, 0x27, 0x06, 0x41, 0x04, 0x57, 0x41, 0x00, 0x01}, /* INS WRITE */
        {11, 0x80, 0x03, 0x00, 0x3B, 0x06, 0x41, 0x04, 0x57, 0x41, 0x00, 0x01}, /* INS CRYPTO */
        {8, 0x80, 0x04, 0x00, 0x22, 0x03, 0x41, 0x01, 0x04},                   /* memory type 04 */
        {5, 0x80, 0x02, 0x10, 0x25, 0x00},                                     /* ReadCryptoObjectList */
        {11, 0x80, 0x04, 0x00, 0x27, 0x06, 0x41, 0x04, 0x57, 0x41, 0x00, 0x01}, /* placeholder: with an Le, below */
    };
    struct i2c_bus bus;
    uint8_t f[40];
    unsigned k;

    start();
    bus = fake_se050_bus(&fake);
    for (k = 0; k < 8; k++) {
      size_t len = bad[k][0];

      f[0] = 0x5A;
      f[1] = (uint8_t) ((k & 1) << 6);
      memcpy(f + 3, bad[k] + 1, len);
      if (k == 7) f[3 + len++] = 0x00; /* CheckObjectExists with an Le added */
      f[2] = (uint8_t) len;
      se050_t1_crc(f, 3 + len, f + 3 + len);
      bus.write(bus.ctx, SE050_I2C_ADDR, f, 3 + len + 2);
    }
    {
      /* ReadIDList with a filter other than FFh */
      uint8_t c[16];

      se050_cmd_read_id_list(0, c);
      c[13] = 0x01;
      f[0] = 0x5A;
      f[1] = 0x00;
      f[2] = 16;
      memcpy(f + 3, c, 16);
      se050_t1_crc(f, 19, f + 19);
      bus.write(bus.ctx, SE050_I2C_ADDR, f, 21);
    }
    check("the model counts DeleteObject, DeleteAll, ReadType with P1 01, INS 01 and 03, memory type 04, another P1, an "
          "added Le and another filter as forbidden",
          fake.forbidden == 9);
    fake.forbidden = 0; /* the test's own */
    fake.unknown_apdus = 0;
  }

  /* the normal paths */
  start();
  {
    uint8_t data[64];
    size_t len;

    check("ReadECCurveList: ok, 17 bytes, P-256 (03h) set", se050_read_ec_curve_list(&t, data, sizeof(data), &len, &sw) == 0 &&
                                                               sw == 0x9000 && len == 17 && data[2] == 0x02 && data[0] == 0x01);
    check("... the chip got exactly 80 02 0B 25 00", fake.last_apdu_len == 5 && !memcmp(fake.last_apdu, curves, 5));
    check("ReadECCurveList into 16 bytes: SE050_T1_ERR_OVERFLOW",
          se050_read_ec_curve_list(&t, data, 16, &len, &sw) == SE050_T1_ERR_OVERFLOW && len == 0);
  }
  check("GetFreeMemory persistent: two bytes of 7FFFh read as 32768 or more",
        se050_get_free_memory(&t, 1, &bytes, &or_more, &sw) == 0 && bytes == 32768 && or_more);
  check("... the chip got exactly the command", fake.last_apdu_len == 8 && !memcmp(fake.last_apdu, mem[0], 8));
  check("GetFreeMemory of the two transient types", se050_get_free_memory(&t, 2, &bytes, &or_more, &sw) == 0 && bytes == 0x0F00 &&
                                                       !memcmp(fake.last_apdu, mem[1], 8) &&
                                                       se050_get_free_memory(&t, 3, &bytes, &or_more, &sw) == 0 && bytes == 0x0E00 &&
                                                       !memcmp(fake.last_apdu, mem[2], 8));
  fake.free_mem_4 = true;
  fake.free_mem[0] = 0x1234;
  check("GetFreeMemory answered in four bytes: taken", se050_get_free_memory(&t, 1, &bytes, &or_more, &sw) == 0 &&
                                                          bytes == 0x1234 && !or_more);
  fake.free_mem[0] = 0x7FFF;
  check("... four bytes of 00007FFFh: exactly 32767, not \"or more\"",
        se050_get_free_memory(&t, 1, &bytes, &or_more, &sw) == 0 && bytes == 0x7FFF && !or_more);
  fake.free_mem_4 = false;
  fake.free_mem[0] = 0x7FFE;
  check("... two bytes of 7FFEh: exactly 32766", se050_get_free_memory(&t, 1, &bytes, &or_more, &sw) == 0 &&
                                                    bytes == 0x7FFE && !or_more);

  check("ReadIDList: the three identifiers, no more",
        se050_read_id_list(&t, 0, ids, 4, &n, &more, &sw) == 0 && n == 3 && more == SE050_NO_MORE &&
            ids[0] == 0x7FFF0201 && ids[1] == 0x7FFF0206 && ids[2] == 0x7FFF3001);
  check("... the chip got exactly the command for offset 0", fake.last_apdu_len == 16 && !memcmp(fake.last_apdu, list0, 16));
  fake.idlist_page = 2;
  check("ReadIDList two at a time: 2 and more", se050_read_id_list(&t, 0, ids, 4, &n, &more, &sw) == 0 && n == 2 &&
                                                   more == SE050_MORE);
  check("... then from offset 2: the third and no more",
        se050_read_id_list(&t, 2, ids, 4, &n, &more, &sw) == 0 && n == 1 && more == SE050_NO_MORE && ids[0] == 0x7FFF3001 &&
            fake.last_apdu[9] == 0x00 && fake.last_apdu[10] == 0x02);
  fake.idlist_page = 0;
  check("ReadIDList with room for 2 of 3: SE050_T1_ERR_OVERFLOW", se050_read_id_list(&t, 0, ids, 2, &n, &more, &sw) ==
                                                                      SE050_T1_ERR_OVERFLOW && n == 0);

  check("CheckObjectExists of a listed object: 01", se050_check_object_exists(&t, 0x7FFF0201, &result, &sw) == 0 &&
                                                        result == SE050_RESULT_SUCCESS && sw == 0x9000);
  check("CheckObjectExists 57410001: 02, and the chip got exactly the command",
        se050_check_object_exists(&t, 0x57410001, &result, &sw) == 0 && result == SE050_RESULT_FAILURE &&
            fake.last_apdu_len == 11 && !memcmp(fake.last_apdu, exists, 11));
  {
    uint8_t a[64];
    size_t len;
    struct se050_attributes at;

    check("ReadAttributes of a listed object: 28 bytes",
          se050_read_attributes(&t, 0x7FFF0206, a, sizeof(a), &len, &sw) == 0 && len == 28 && sw == 0x9000);
    check("... the chip got exactly the command", fake.last_apdu_len == 11 && fake.last_apdu[3] == 0x3B &&
                                                      fake.last_apdu[7] == 0x7F && fake.last_apdu[10] == 0x06);
    check("... read as se050_apdu.h lays them out",
          se050_parse_attributes(a, len, &at) == 0 && at.id == 0x7FFF0206 && at.type == 0x0B && at.auth == 0x01 &&
              at.field2 == 0 && at.owner == 0 && at.field4 == 0 && at.policy_len == 9 && at.policy == a + 14 &&
              at.policy[0] == 0x08 && at.policy[6] == 0x20 && at.origin == 0x03 && at.version == 1);
    check("ReadAttributes into too small a buffer: SE050_T1_ERR_OVERFLOW",
          se050_read_attributes(&t, 0x7FFF0206, a, 27, &len, &sw) == SE050_T1_ERR_OVERFLOW);
    check("ReadAttributes of an object that is not there: the status word (6985 in this model)",
          se050_read_attributes(&t, 0x57410001, a, sizeof(a), &len, &sw) == SE050_ERR_SW && sw == 0x6985 && len == 0);
    fake.attr_tag = 0x42;
    check("ReadAttributes answered with tag 42h ([NK]): SE050_ERR_FORMAT",
          se050_read_attributes(&t, 0x7FFF0206, a, sizeof(a), &len, &sw) == SE050_ERR_FORMAT);
    {
      const uint8_t *raw = se050_last_answer(&t, &len);
      check("... and the answer is there to be shown", len == 30 && raw[0] == 0x42 && raw[1] == 28 && raw[2] == 0x7F);
    }
    fake.attr_tag = 0;
    check("attributes of 18 bytes: SE050_ERR_FORMAT", se050_parse_attributes(a, 18, &at) == SE050_ERR_FORMAT);
    check("attributes of 19 bytes: no policy, origin and version from the end",
          se050_parse_attributes(a, 19, &at) == 0 && at.policy_len == 0 && at.origin == a[14] &&
              at.version == ((uint32_t) a[15] << 24 | (uint32_t) a[16] << 16 | (uint32_t) a[17] << 8 | a[18]));
  }
  check("these went without a resynchronisation", count_pcb(0xC0) == 0);

  /* long lists: chained answers, and one too large */
  start();
  for (i = 0; i < 250; i++) fake.ids[i] = 0x10000000 + i;
  fake.nids = 250;
  {
    static uint32_t many[300];

    ok = se050_read_id_list(&t, 0, many, 300, &n, &more, &sw) == 0 && n == 250;
    for (i = 0; ok && i < 250; i++) ok &= many[i] == 0x10000000 + i;
    check("ReadIDList of 250 (1006 bytes and the status word, in 4 chained blocks): ok", ok && fake.r_blocks_in == 3);
    fake.ids[250] = 0x20000000;
    fake.ids[251] = 0x20000001;
    fake.ids[252] = 0x20000002;
    fake.ids[253] = 0x20000003;
    fake.ids[254] = 0x20000004;
    fake.nids = 255;
    se050_set_buffer(&t, answer_buf, SE050_RSP_MAX);
    check("ReadIDList of 255 (1028 bytes) into a buffer of 1024: SE050_T1_ERR_OVERFLOW",
          se050_read_id_list(&t, 0, many, 300, &n, &more, &sw) == SE050_T1_ERR_OVERFLOW);
    check("... and the next command resynchronises first and works",
          se050_check_object_exists(&t, 0x20000004, &result, &sw) == 0 && result == 1 && count_pcb(0xC0) == 1);
    se050_set_buffer(&t, answer_buf, sizeof(answer_buf));
  }

  /* answers of odd forms */
  {
    static const uint8_t no_42[] = {0x41, 0x01, 0x01, 0x90, 0x00};
    static const uint8_t more_2[] = {0x41, 0x02, 0x00, 0x01, 0x42, 0x00, 0x90, 0x00};
    static const uint8_t ids_5[] = {0x41, 0x01, 0x01, 0x42, 0x05, 1, 2, 3, 4, 5, 0x90, 0x00};
    static const uint8_t trailing[] = {0x41, 0x01, 0x01, 0x42, 0x04, 1, 2, 3, 4, 0x00, 0x90, 0x00};
    static const uint8_t swapped[] = {0x42, 0x04, 1, 2, 3, 4, 0x41, 0x01, 0x01, 0x90, 0x00};
    static const uint8_t short_42[] = {0x41, 0x01, 0x01, 0x42, 0x08, 1, 2, 3, 4, 0x90, 0x00};
    static const uint8_t more_00[] = {0x41, 0x01, 0x00, 0x42, 0x04, 1, 2, 3, 4, 0x90, 0x00};
    static const uint8_t long_form[] = {0x41, 0x82, 0x00, 0x01, 0x02, 0x42, 0x81, 0x04, 1, 2, 3, 4, 0x90, 0x00};
    static const uint8_t empty[] = {0x90, 0x00};
    static const uint8_t res_0[] = {0x41, 0x00, 0x90, 0x00};
    static const uint8_t res_2[] = {0x41, 0x02, 0x01, 0x01, 0x90, 0x00};
    static const uint8_t res_tail[] = {0x41, 0x01, 0x01, 0x41, 0x90, 0x00};
    static const uint8_t res_tag[] = {0x42, 0x01, 0x01, 0x90, 0x00};
    static const uint8_t mem_1[] = {0x41, 0x01, 0x10, 0x90, 0x00};
    static const uint8_t mem_3[] = {0x41, 0x03, 0x00, 0x10, 0x00, 0x90, 0x00};
    static const uint8_t mem_82[] = {0x41, 0x82, 0x00, 0x02, 0x10, 0x00, 0x90, 0x00};
    static const uint8_t curves_tail[] = {0x41, 0x02, 0x01, 0x02, 0x00, 0x90, 0x00};
    static const uint8_t curves_none[] = {0x41, 0x00, 0x90, 0x00};
    static const uint8_t attr_cut[] = {0x43, 0x14, 0x7F, 0xFF, 0x02, 0x06, 0x90, 0x00};
    uint8_t data[64];
    size_t len;
#define RAW(a) (fake.raw_answer = (a), fake.raw_answer_len = sizeof(a))

    start();
    RAW(no_42);
    check("ReadIDList without tag 42h: SE050_ERR_FORMAT", se050_read_id_list(&t, 0, ids, 4, &n, &more, &sw) == SE050_ERR_FORMAT);
    RAW(more_2);
    check("... with a more indicator of two bytes: SE050_ERR_FORMAT",
          se050_read_id_list(&t, 0, ids, 4, &n, &more, &sw) == SE050_ERR_FORMAT);
    RAW(ids_5);
    check("... with 5 bytes of identifiers: SE050_ERR_FORMAT",
          se050_read_id_list(&t, 0, ids, 4, &n, &more, &sw) == SE050_ERR_FORMAT && n == 0);
    RAW(trailing);
    check("... with a byte after the list: SE050_ERR_FORMAT",
          se050_read_id_list(&t, 0, ids, 4, &n, &more, &sw) == SE050_ERR_FORMAT);
    RAW(swapped);
    check("... with the tags the other way round: SE050_ERR_FORMAT",
          se050_read_id_list(&t, 0, ids, 4, &n, &more, &sw) == SE050_ERR_FORMAT);
    RAW(short_42);
    check("... with tag 42h saying 8 bytes and holding 4: SE050_ERR_FORMAT",
          se050_read_id_list(&t, 0, ids, 4, &n, &more, &sw) == SE050_ERR_FORMAT);
    RAW(more_00);
    check("... with more indicator 00: taken, and given back as 00 for the caller to judge",
          se050_read_id_list(&t, 0, ids, 4, &n, &more, &sw) == 0 && more == 0x00 && n == 1 && ids[0] == 0x01020304);
    RAW(long_form);
    check("... with lengths of the forms 82 and 81: taken",
          se050_read_id_list(&t, 0, ids, 4, &n, &more, &sw) == 0 && more == 0x02 && n == 1 && ids[0] == 0x01020304);
    RAW(empty);
    check("... with no data at all: SE050_ERR_FORMAT", se050_read_id_list(&t, 0, ids, 4, &n, &more, &sw) == SE050_ERR_FORMAT);
    RAW(res_0);
    check("CheckObjectExists with an empty result: SE050_ERR_FORMAT",
          se050_check_object_exists(&t, 1, &result, &sw) == SE050_ERR_FORMAT);
    RAW(res_2);
    check("... with a result of two bytes: SE050_ERR_FORMAT", se050_check_object_exists(&t, 1, &result, &sw) == SE050_ERR_FORMAT);
    RAW(res_tail);
    check("... with a byte after it: SE050_ERR_FORMAT", se050_check_object_exists(&t, 1, &result, &sw) == SE050_ERR_FORMAT);
    RAW(res_tag);
    check("... with tag 42h: SE050_ERR_FORMAT", se050_check_object_exists(&t, 1, &result, &sw) == SE050_ERR_FORMAT);
    RAW(empty);
    check("... with no data at all: SE050_ERR_FORMAT", se050_check_object_exists(&t, 1, &result, &sw) == SE050_ERR_FORMAT);
    RAW(mem_1);
    check("GetFreeMemory of one byte: SE050_ERR_FORMAT", se050_get_free_memory(&t, 1, &bytes, &or_more, &sw) == SE050_ERR_FORMAT);
    RAW(mem_3);
    check("GetFreeMemory of three bytes: SE050_ERR_FORMAT", se050_get_free_memory(&t, 1, &bytes, &or_more, &sw) == SE050_ERR_FORMAT);
    RAW(mem_82);
    check("GetFreeMemory with the length as 82 00 02: taken",
          se050_get_free_memory(&t, 1, &bytes, &or_more, &sw) == 0 && bytes == 0x1000);
    RAW(curves_tail);
    check("ReadECCurveList with a byte after tag 41h: SE050_ERR_FORMAT",
          se050_read_ec_curve_list(&t, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT);
    RAW(curves_none);
    check("ReadECCurveList with no curves: ok, none", se050_read_ec_curve_list(&t, data, sizeof(data), &len, &sw) == 0 && len == 0);
    RAW(attr_cut);
    check("ReadAttributes with tag 43h saying 20 bytes and holding 4: SE050_ERR_FORMAT",
          se050_read_attributes(&t, 1, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT);
    check("... and after all of those the link is still in step",
          se050_check_object_exists(&t, 0x7FFF0201, &result, &sw) == 0 && result == 1 && count_pcb(0xC0) == 0);
#undef RAW
  }
}

static unsigned idle_calls;
static uint32_t idle_last_ms, idle_max_gap;

static void idle_hook(void *ctx) {
  (void) ctx;
  if (fake.ms - idle_last_ms > idle_max_gap) idle_max_gap = fake.ms - idle_last_ms;
  idle_last_ms = fake.ms;
  idle_calls++;
}

static unsigned count_i_blocks(void) {
  unsigned i, n = 0;

  for (i = 0; i < fake.npcb_in; i++)
    if (!(fake.pcb_in[i] & 0x80)) n++;
  return n;
}

/* Makes the chip refuse the next nack_count writes once a block with PCB
 * nack_pcb has been read from it. */
static uint8_t nack_pcb;
static unsigned nack_count;

static void nack_after(void *ctx, bool to_chip, const uint8_t *frame, size_t len) {
  (void) ctx;
  if (!to_chip && len >= 2 && frame[1] == nack_pcb) fake.write_nacks = nack_count;
}

static unsigned traced_out;
static uint8_t traced_last;

static void count_out(void *ctx, bool to_chip, const uint8_t *frame, size_t len) {
  (void) ctx;
  if (to_chip && len >= 2) traced_out++, traced_last = frame[1];
}

/* trace_fail: the failed write attempts, in order */
static unsigned failed_n;
static int failed_result[8];
static uint8_t failed_frame[SE050_T1_FRAME_MAX];
static size_t failed_len;

static void record_fail(void *ctx, const uint8_t *frame, size_t len, int bus_result) {
  (void) ctx;
  if (failed_n < 8) failed_result[failed_n] = bus_result;
  failed_n++;
  memcpy(failed_frame, frame, len);
  failed_len = len;
}

/* A bus whose next fail_writes writes reach the model whole and are then
 * reported as failed, as a timeout after the last byte would be. */
static unsigned fail_writes;

static int write_then_fail(void *ctx, uint8_t addr, const uint8_t *buf, size_t len) {
  struct i2c_bus bus = fake_se050_bus(&fake);
  int r = bus.write(ctx, addr, buf, len);

  if (r == I2C_BUS_OK && fail_writes) {
    fail_writes--;
    return I2C_BUS_ERR;
  }
  return r;
}

/* The points of the review of #82. */
static void test_review_82(void) {
  uint8_t atr[64];
  size_t n;
  unsigned i_before, s_before, cf_before;
  int r;

  /* 1: the block waiting time starts when the block has been written */
  start();
  fake.write_nacks = 8;
  fake.hold_cmd_ms = 995;
  check("#82 1: the command written at the ninth attempt, the answer 995 ms later: ok (BWT after the write)",
        random16() == SE050_T1_OK && t.stats.write_nacks == 8 && fake.apdus == 1);
  start();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x81; /* the chip asks for the command again */
  fake.hold_cmd_ms = 995;
  t.trace = nack_after;
  nack_pcb = 0x81, nack_count = 8; /* the command sent again at the ninth attempt */
  check("... and the command sent again at the ninth attempt, answered 995 ms later: ok",
        random16() == SE050_T1_OK && t.stats.resent == 1 && t.stats.write_nacks == 8 && fake.apdus == 1);
  t.trace = NULL;

  /* 2: the answer to a WTX request read on the deadline gets all its write
   * attempts. budget 1: the request is read as the deadline ends. */
  start();
  fake.wtx = 1;
  t.trace = nack_after;
  nack_pcb = 0xC3, nack_count = 2;
  t.budget_ms = 1;
  r = random16();
  check("#82 2: a WTX request read at the deadline, its answer refused twice: answered at the third attempt",
        r == SE050_T1_ERR_TIMEOUT && fake.wtx_answers == 1 && t.stats.wtx == 1 && t.stats.write_nacks == 2 &&
            fake.ms <= 1 + 8);
  t.trace = NULL;

  /* 3: a soft reset of the caller's that uses up its retries stays owed */
  start();
  fake.corrupt_out = 100;
  r = se050_t1_soft_reset(&t, atr, sizeof(atr), &n);
  check("#82 3: se050_t1_soft_reset with its answer always damaged: SE050_T1_ERR_CRC, the reset owed",
        r == SE050_T1_ERR_CRC && t.need_reset && t.desync);
  fake.corrupt_out = 0;
  s_before = fake.npcb_in;
  check("... the next command makes the soft reset first, not RESYNCH, then runs",
        random16() == SE050_T1_OK && fake.pcb_in[s_before] == 0xCF && count_pcb(0xC0) == 0 && !t.need_reset &&
            fake.apdus == 1);

  /* 4: RESYNCH and GET ATR also make an owed reset first */
  start();
  fake.corrupt_out = 100;
  se050_t1_soft_reset(&t, atr, sizeof(atr), &n);
  fake.corrupt_out = 0;
  s_before = fake.npcb_in;
  cf_before = fake.soft_resets_in;
  r = se050_t1_resync(&t);
  check("#82 4: se050_t1_resync with a soft reset owed: the reset first, then RESYNCH",
        r == SE050_T1_OK && fake.npcb_in == s_before + 2 && fake.pcb_in[s_before] == 0xCF &&
            fake.pcb_in[s_before + 1] == 0xC0 && fake.soft_resets_in == cf_before + 1 && !t.need_reset && !t.desync);
  start();
  fake.corrupt_out = 100;
  se050_t1_soft_reset(&t, atr, sizeof(atr), &n);
  fake.corrupt_out = 0;
  s_before = fake.npcb_in;
  r = se050_t1_get_atr(&t, atr, sizeof(atr), &n);
  check("... se050_t1_get_atr likewise: the reset first, then GET ATR, and the ATR",
        r == SE050_T1_OK && n > 0 && fake.npcb_in == s_before + 2 && fake.pcb_in[s_before] == 0xCF &&
            fake.pcb_in[s_before + 1] == 0xC7 && !t.need_reset && !t.desync);
  start();
  fake.corrupt_out = 100;
  se050_t1_soft_reset(&t, atr, sizeof(atr), &n);
  fake.corrupt_out = 0;
  fake.mute = true;
  s_before = fake.npcb_in;
  r = se050_t1_get_atr(&t, atr, sizeof(atr), &n);
  check("... an owed reset not answered: GET ATR is not sent, the reset still owed",
        r == SE050_T1_ERR_TIMEOUT && fake.pcb_in[s_before] == 0xCF && count_pcb(0xC7) == 0 && t.need_reset);

  /* 5: a recovery that takes the last of the deadline: the command is not
   * sent. busy_polls 2 and budget 3: the answer is read at 0 ms left. */
  start();
  fake.busy_polls = 2;
  fake.corrupt_out = 11;
  t.budget_ms = 33;
  random16(); /* the retries used up with no time for the reset: it is owed */
  i_before = count_i_blocks();
  cf_before = fake.soft_resets_in;
  t.budget_ms = 3;
  r = random16();
  check("#82 5: an owed soft reset answered at the deadline: SE050_T1_ERR_TIMEOUT, the command not sent",
        r == SE050_T1_ERR_TIMEOUT && fake.soft_resets_in == cf_before + 1 && count_i_blocks() == i_before &&
            fake.apdus == 1 && !t.need_reset && !t.desync);
  check("... and the outcome is known: the command was not sent (#73)", !t.outcome_unknown);
  t.budget_ms = SE050_T1_BUDGET_MS;
  s_before = fake.s_blocks_in;
  check("... the link is in step: the next command goes without RESYNCH or reset and runs",
        random16() == SE050_T1_OK && fake.s_blocks_in == s_before && fake.apdus == 2);
  start();
  fake.hold_cmd_ms = 1500;
  random16(); /* times out: the next call resynchronises */
  fake.hold_cmd_ms = 0;
  fake.busy_polls = 2;
  i_before = count_i_blocks();
  s_before = fake.s_blocks_in;
  t.budget_ms = 3;
  r = random16();
  check("... a RESYNCH answered at the deadline: SE050_T1_ERR_TIMEOUT, the command not sent",
        r == SE050_T1_ERR_TIMEOUT && fake.s_blocks_in == s_before + 1 && count_i_blocks() == i_before &&
            !t.desync);

  /* second round: no write attempt once the deadline has passed, but for
   * the answer to a WTX request */
  start();
  fake.write_nacks = 3;
  t.budget_ms = 3;
  r = random16();
  check("#82 round 2: the command refused 3 times as a 3 ms deadline runs out: not written a fourth time",
        r == SE050_T1_ERR_TIMEOUT && fake.writes == 3 && fake.nacked_writes == 3 && fake.i_blocks_in == 0 &&
            fake.apdus == 0);
  start();
  fake.corrupt_out = 100;
  se050_t1_soft_reset(&t, atr, sizeof(atr), &n);
  fake.corrupt_out = 0;
  fake.busy_polls = 2;
  t.budget_ms = 3;
  s_before = fake.npcb_in;
  r = se050_t1_resync(&t);
  check("... an owed reset answered at the deadline: RESYNCH is not sent after it",
        r == SE050_T1_ERR_TIMEOUT && fake.npcb_in == s_before + 1 && fake.pcb_in[s_before] == 0xCF &&
            count_pcb(0xC0) == 0 && !t.need_reset);
  start();
  fake.corrupt_out = 100;
  se050_t1_soft_reset(&t, atr, sizeof(atr), &n);
  fake.corrupt_out = 0;
  fake.busy_polls = 2;
  t.budget_ms = 3;
  s_before = fake.npcb_in;
  r = se050_t1_get_atr(&t, atr, sizeof(atr), &n);
  check("... nor GET ATR", r == SE050_T1_ERR_TIMEOUT && fake.npcb_in == s_before + 1 && count_pcb(0xC7) == 0);

  /* third round: the trace shows only blocks whose writing was attempted */
  start();
  fake.corrupt_out = 100;
  se050_t1_soft_reset(&t, atr, sizeof(atr), &n);
  fake.corrupt_out = 0;
  fake.busy_polls = 2;
  t.budget_ms = 3;
  traced_out = 0, traced_last = 0;
  t.trace = count_out;
  r = se050_t1_get_atr(&t, atr, sizeof(atr), &n);
  t.trace = NULL;
  check("#82 round 3: GET ATR not attempted after a reset that took the deadline is not traced either",
        r == SE050_T1_ERR_TIMEOUT && traced_out == 1 && traced_last == 0xCF && count_pcb(0xC7) == 0);
}

static void test_um11225(void) {
  int r;

  /* 2.4.1: at most ten further attempts in succession, then S(interface
   * soft reset request) */
  start();
  fake.corrupt_out = 10;
  check("O: an answer damaged 10 times: ok at the tenth further attempt, no soft reset",
        random16() == SE050_T1_OK && fake.r_blocks_in == 10 && fake.soft_resets_in == 0 && fake.apdus == 1);
  start();
  fake.corrupt_out = 11;
  r = random16();
  check("... damaged 11 times: SE050_T1_ERR_CRC after 10 R-blocks and one S(interface soft reset)",
        r == SE050_T1_ERR_CRC && fake.r_blocks_in == 10 && fake.soft_resets_in == 1 && t.stats.soft_resets == 1 &&
            fake.pcb_in[11] == 0xCF);
  check("... the command went once and ran once, and was not sent after the reset",
        count_i_blocks() == 1 && fake.apdus == 1);
  check("... the reset was answered: numbers 0, nothing owed", !t.need_reset && !t.desync && t.ns == 0 && t.nr == 0);
  check("... the next command needs no RESYNCH and goes as I(0)",
        random16() == SE050_T1_OK && fake.npcb_in == 13 && fake.pcb_in[12] == 0x00 && count_pcb(0xC0) == 0);

  /* the chip asks for the command again: R-blocks naming it */
  start();
  fake.r_instead = 10;
  fake.r_instead_pcb = 0x81; /* N(R) 0: the command, CRC error */
  check("R-blocks naming the command 10 times: sent again each time, ok at the eleventh, run once",
        random16() == SE050_T1_OK && count_i_blocks() == 11 && fake.apdus == 1 && fake.soft_resets_in == 0);
  start();
  fake.r_instead = 11;
  fake.r_instead_pcb = 0x81;
  r = random16();
  check("... 11 times: 1 + 10 sendings, then the soft reset, and the command never ran",
        r == SE050_T1_ERR_CRC && count_i_blocks() == 11 && fake.apdus == 0 && fake.soft_resets_in == 1 &&
            fake.pcb_in[11] == 0xCF);

  /* the chip has the command: only R-blocks of ours go again, never the command */
  start();
  fake.wrong_seq = 100;
  r = random16();
  check("wrong N(S) without end: 10 R-blocks (82), the soft reset, SE050_T1_ERR_PROTOCOL; the command ran once",
        r == SE050_T1_ERR_PROTOCOL && fake.r_blocks_in == 10 && fake.pcb_in[1] == 0x82 && fake.soft_resets_in == 1 &&
            count_i_blocks() == 1 && fake.apdus == 1);
  start();
  fake.corrupt_in_nth = 2; /* our first R-block arrives damaged: the chip asks for it again */
  fake.corrupt_out = 1;
  r = random16();
  /* The model answers our R-block with its own R-block again, not with
   * its answer (what the chip does is not known; #73): only R-blocks go
   * back and forth until the retries are used up. */
  check("our R-block damaged at the chip: only R-blocks are sent again, then the soft reset; the command once",
        r == SE050_T1_ERR_CRC && count_i_blocks() == 1 && fake.apdus == 1 && fake.soft_resets_in == 1);
  start();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x91; /* names the next block: the chip claims to have the command */
  check("an R-block naming another block after the command: SE050_T1_ERR_PROTOCOL at once, nothing sent again",
        random16() == SE050_T1_ERR_PROTOCOL && count_i_blocks() == 1 && fake.soft_resets_in == 0 && t.stats.resent == 0);

  /* "in succession": a block that moves on starts the count again */
  start();
  fake.chunk = 4;
  fake.corrupt_each = true;
  {
    uint8_t out[100];
    uint16_t sw;

    r = se050_get_random(&t, out, 64, &sw);
      check("17 chained blocks each damaged once (17 errors, none two in a row): ok, no soft reset",
          r == SE050_T1_OK && t.stats.bad_blocks == 17 && fake.soft_resets_in == 0);
  }
  start();
  fake.wtx = 1;
  fake.corrupt_out = 6;      /* the WTX request damaged six times */
  fake.corrupt_answer = 6;   /* then the answer six times: 12 errors, a WTX request between */
  check("a WTX request between two runs of 6 damaged blocks starts the count again: ok, no soft reset",
        random16() == SE050_T1_OK && fake.soft_resets_in == 0 && t.stats.wtx == 1 && t.stats.bad_blocks == 12);

  /* the soft reset needs time; without it, it is owed to the next call */
  start();
  fake.busy_polls = 2;
  fake.corrupt_out = 11;
  t.budget_ms = 33;
  r = random16();
  check("retries used up as the deadline runs out: no time for the soft reset, it is owed",
        r == SE050_T1_ERR_CRC && fake.soft_resets_in == 0 && t.need_reset);
  t.budget_ms = SE050_T1_BUDGET_MS;
  check("... the next call makes it first, then the command, which runs",
        random16() == SE050_T1_OK && fake.soft_resets_in == 1 && fake.apdus == 2 && count_pcb(0xC0) == 0 && !t.need_reset);
  start();
  fake.corrupt_out = 100;
  random16();
  fake.corrupt_out = 0;
  fake.mute = true;
  check("an owed soft reset that is not answered: the next call fails, still owing it",
        random16() == SE050_T1_ERR_TIMEOUT && t.need_reset && fake.apdus == 1);

  /* G: every WTX request answered, multiplier x BWT */
  start();
  fake.wtx = 40;
  fake.wtx_mult = 9;
  check("40 waiting time extensions (more than the old cap of 32): ok", random16() == SE050_T1_OK);
  check("... all 40 answered, the multiplier echoed", fake.wtx_answers == 40 && fake.wtx_bad_answers == 0 &&
                                                          t.stats.wtx == 40 && fake.apdus == 1);
  start();
  fake.wtx = 1;
  fake.wtx_mult = 3;
  fake.hold_wtx_ms = 2500;
  check("WTX x3, the chip busy for 2500 ms after the answer: ok (3 x BWT is 3000 ms)",
        random16() == SE050_T1_OK && fake.ready_ms - fake.wtx_answer_ms[0] >= 2500);
  start();
  fake.wtx = 1;
  fake.wtx_mult = 1;
  fake.hold_wtx_ms = 1500;
  r = random16();
  check("WTX x1, busy for 1500 ms: SE050_T1_ERR_TIMEOUT one BWT after the answer",
        r == SE050_T1_ERR_TIMEOUT && fake.ms - fake.wtx_answer_ms[0] >= 999 && fake.ms - fake.wtx_answer_ms[0] <= 1001);
  start();
  fake.wtx = 1;
  fake.wtx_mult = 0;
  fake.hold_wtx_ms = 500;
  check("WTX x0: echoed as 0, given one BWT: ok", random16() == SE050_T1_OK && fake.wtx_bad_answers == 0);
  start();
  fake.hold_cmd_ms = 1500;
  check("no WTX and no answer for 1500 ms: SE050_T1_ERR_TIMEOUT after one BWT",
        random16() == SE050_T1_ERR_TIMEOUT && fake.ms >= 999 && fake.ms <= 1001);
  start();
  fake.hold_cmd_ms = 900;
  check("... for 900 ms: ok", random16() == SE050_T1_OK);

  /* a long but legitimate wait: within the deadline, idle() all along */
  start();
  idle_calls = 0, idle_last_ms = 0, idle_max_gap = 0;
  t.idle = idle_hook;
  fake.wtx = 5;
  fake.wtx_mult = 2;
  fake.hold_wtx_ms = 1500;
  r = random16();
  check("five WTX x2 of 1500 ms each (7.5 s): ok within the 10 s deadline", r == SE050_T1_OK && fake.ms >= 7500 &&
                                                                              fake.ms < SE050_T1_BUDGET_MS);
  check("... idle() called at least every 100 ms of waiting", idle_calls >= fake.ms / 100 - 1 && idle_max_gap <= 100);

  /* the deadline */
  start();
  idle_calls = 0, idle_last_ms = 0, idle_max_gap = 0;
  t.idle = idle_hook;
  fake.wtx = 100000;
  fake.hold_wtx_ms = 100;
  r = random16();
  check("WTX without end, 100 ms each: SE050_T1_ERR_TIMEOUT at the 10 s deadline",
        r == SE050_T1_ERR_TIMEOUT && fake.ms >= SE050_T1_BUDGET_MS - 2 && fake.ms <= SE050_T1_BUDGET_MS);
  check("... every request read was answered (about 100)",
        fake.wtx_answers == t.stats.wtx && fake.wtx_answers >= 95 && fake.wtx_sent - fake.wtx_answers <= 1);
  check("... idle() all along", idle_calls >= 99 && idle_max_gap <= 100);
  fake.wtx = 0;
  fake.hold_wtx_ms = 0;
  {
    unsigned s_before = fake.s_blocks_in, i_before = fake.i_blocks_in;

    check("... and the next call resynchronises and works", random16() == SE050_T1_OK &&
                                                              fake.s_blocks_in == s_before + 1 &&
                                                              fake.i_blocks_in == i_before + 1);
  }
  /* a WTX request read on the deadline's last millisecond is answered:
   * requests are read at 1, 101, 201 ms */
  start();
  fake.wtx = 100000;
  fake.hold_wtx_ms = 100;
  t.budget_ms = 201;
  check("a WTX request read as the deadline ends is still answered, then SE050_T1_ERR_TIMEOUT",
        random16() == SE050_T1_ERR_TIMEOUT && t.stats.wtx == 3 && fake.wtx_answers == 3);
  start();
  fake.wtx = 100000;
  t.budget_ms = 50;
  check("a deadline of 50 ms is kept too", random16() == SE050_T1_ERR_TIMEOUT && fake.ms <= 50);

  test_review_82();

  /* the soft reset is the only reset ever sent */
  check("no block outside the allowed set so far (no C5, C6, DF, ...)", forbidden_total + fake.forbidden == 0);
}

/* ---- outcome unknown: #73 ---------------------------------------------- */

/* GetRandom of 16 bytes, through se050_t1_transceive_once */
static int once16(void) {
  uint8_t cmd[13], rsp[64];
  size_t len;

  se050_cmd_get_random(16, cmd);
  return se050_t1_transceive_once(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len);
}

static void test_outcome(void) {
  int r;

  /* the sequence of #73: the command damaged at the chip, the chip's
   * R-block about it damaged on the way back */
  start();
  fake.corrupt_in = 1;
  fake.corrupt_out = 1;
  r = once16();
  check("#73: command and the chip's R-block both damaged: SE050_T1_ERR_UNKNOWN, cause SE050_T1_ERR_CRC",
        r == SE050_T1_ERR_UNKNOWN && t.outcome_unknown && t.cause == SE050_T1_ERR_CRC);
  check("... the command was written once and not again: the R-block naming it after one of ours is not taken as "
        "proof (se050_t1.c, P)",
        count_i_blocks() == 1 && fake.apdus == 0 && fake.soft_resets_in == 1);
  check("... se050_t1_transceive gives the cause itself, and the same flag", (start(), fake.corrupt_in = 1,
                                                                                fake.corrupt_out = 1, random16()) ==
                                                                                   SE050_T1_ERR_CRC &&
                                                                               t.outcome_unknown);
  check("... and the next call is known again", random16() == SE050_T1_OK && !t.outcome_unknown && t.cause == 0);

  /* the answer lost: the command ran, the caller cannot tell */
  start();
  fake.corrupt_out = 11;
  r = once16();
  check("an answer damaged 11 times: SE050_T1_ERR_UNKNOWN; the command ran once, and was not sent again",
        r == SE050_T1_ERR_UNKNOWN && t.cause == SE050_T1_ERR_CRC && fake.apdus == 1 && count_i_blocks() == 1);
  start();
  fake.mute = true;
  t.budget_ms = 200;
  check("no answer at all: SE050_T1_ERR_UNKNOWN, cause SE050_T1_ERR_TIMEOUT",
        once16() == SE050_T1_ERR_UNKNOWN && t.cause == SE050_T1_ERR_TIMEOUT);
  start();
  fake.wrong_seq = 100;
  check("wrong N(S) without end: SE050_T1_ERR_UNKNOWN, cause SE050_T1_ERR_PROTOCOL, ran once",
        once16() == SE050_T1_ERR_UNKNOWN && t.cause == SE050_T1_ERR_PROTOCOL && fake.apdus == 1);
  start();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x91;
  check("an R-block naming the next block: SE050_T1_ERR_UNKNOWN, cause SE050_T1_ERR_PROTOCOL",
        once16() == SE050_T1_ERR_UNKNOWN && t.cause == SE050_T1_ERR_PROTOCOL);
  start();
  fake.mute_after = 1;
  fake.chunk = 4;
  {
    uint8_t cmd[13], rsp[64];
    size_t len;

    se050_cmd_get_random(32, cmd);
    r = se050_t1_transceive_once(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len);
  }
  check("a chained answer cut off midway: SE050_T1_ERR_UNKNOWN", r == SE050_T1_ERR_UNKNOWN && fake.apdus == 1);

  /* known outcomes */
  start();
  check("success: SE050_T1_OK, outcome known", once16() == SE050_T1_OK && !t.outcome_unknown);
  start();
  fake.write_nacks = 100;
  r = once16();
  check("the command never acknowledged: SE050_T1_ERR_UNKNOWN, cause SE050_T1_ERR_BUS (the bus cannot say at "
        "which byte it was refused)",
        r == SE050_T1_ERR_UNKNOWN && t.outcome_unknown && t.cause == SE050_T1_ERR_BUS && fake.apdus == 0);
  start();
  fake.absent = true;
  t.budget_ms = 100;
  r = once16();
  check("no chip at all: a RESYNCH is not needed first, the command write fails: unknown too",
        r == SE050_T1_ERR_UNKNOWN && t.cause == SE050_T1_ERR_BUS);

  /* review of #84: an attempt reported as failed may have reached the chip,
   * so the command of se050_t1_transceive_once is not written again */
  start();
  fake.write_nacks = 1;
  r = once16();
  check("#84: once, the command's write refused once: not written again; SE050_T1_ERR_UNKNOWN, cause SE050_T1_ERR_BUS",
        r == SE050_T1_ERR_UNKNOWN && t.cause == SE050_T1_ERR_BUS && fake.writes == 1 && t.stats.write_nacks == 1 &&
            fake.apdus == 0);
  check("... and the next call resynchronises and works, the flag off again",
        once16() == SE050_T1_OK && !t.once && count_pcb(0xC0) == 1 && fake.apdus == 1);
  start();
  fake.write_nacks = 1;
  check("... se050_t1_transceive still writes it again: ok at the second attempt",
        random16() == SE050_T1_OK && fake.writes == 2 && fake.apdus == 1);
  start();
  t.desync = true;
  fake.write_nacks = 2;
  check("... once, the RESYNCH before the command is still retried: ok",
        once16() == SE050_T1_OK && t.stats.write_nacks == 2 && fake.apdus == 1);
  start();
  fake.oversize = true;
  {
    uint8_t cmd[13], rsp[20];
    size_t len;

    se050_cmd_get_random(16, cmd);
    r = se050_t1_transceive_once(&t, cmd, sizeof(cmd), rsp, sizeof(rsp), &len);
  }
  check("an answer too large: SE050_T1_ERR_OVERFLOW, not unknown (the chip answered, so it ran)",
        r == SE050_T1_ERR_OVERFLOW && !t.outcome_unknown && fake.apdus == 1);
  start();
  t.need_reset = true;
  fake.mute = true;
  t.budget_ms = 100;
  r = once16();
  check("an owed soft reset that fails: its error, not unknown, and the command not sent",
        r == SE050_T1_ERR_TIMEOUT && !t.outcome_unknown && count_i_blocks() == 0);
  start();
  t.desync = true;
  fake.mute = true;
  t.budget_ms = 100;
  r = once16();
  check("a RESYNCH that fails: its error, not unknown, the command not sent",
        r == SE050_T1_ERR_TIMEOUT && !t.outcome_unknown && count_i_blocks() == 0);
  start();
  fake.mute = true;
  t.budget_ms = 100;
  once16();
  fake.mute = false;
  {
    uint8_t rsp[4];
    size_t len;

    r = se050_t1_transceive_once(&t, NULL, 0, rsp, sizeof(rsp), &len);
  }
  check("bad arguments after an unknown outcome: SE050_T1_ERR_ARG, the flag cleared",
        r == SE050_T1_ERR_ARG && !t.outcome_unknown);
  check("strerror names it", strstr(se050_t1_strerror(SE050_T1_ERR_UNKNOWN), "outcome unknown") != NULL);
  check("no block outside the allowed set in these tests", forbidden_total + fake.forbidden == 0);
}

/* ---- AES, CMAC and Platform SCP03 ------------------------------------------ */

static int hex_eq(const uint8_t *a, const char *hex) {
  size_t i, n = strlen(hex) / 2;
  unsigned v;

  for (i = 0; i < n; i++) {
    if (sscanf(hex + 2 * i, "%2x", &v) != 1 || a[i] != v) return 0;
  }
  return 1;
}

static void test_aes(void) {
  static const uint8_t k2[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
  static const uint8_t m[64] = {
      0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
      0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
      0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
      0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10};
  /* RFC 4493 section 4: the tags of the first 0, 16, 40 and 64 bytes of m */
  static const char *const tags[4] = {"bb1d6929e95937287fa37d129b756746", "070a16b46b4d4144f79bdd9dd04a287c",
                                      "dfa66747de9ae63030ca32611497c827", "51f0bebf7e3b9d92fc49741779363cfe"};
  static const size_t lens[4] = {0, 16, 40, 64};
  struct se050_aes k;
  struct se050_cmac c;
  uint8_t key[16], pt[16], ct[16], back[16], tag[16];
  int i, ok;

  for (i = 0; i < 16; i++) {
    key[i] = (uint8_t) i;
    pt[i] = (uint8_t) (0x11 * i);
  }
  se050_aes_init(&k, key);
  se050_aes_encrypt(&k, pt, ct);
  check("AES-128: FIPS 197 C.1", hex_eq(ct, "69c4e0d86a7b0430d8cdb78070b4c55a"));
  se050_aes_decrypt(&k, ct, back);
  check("AES-128: FIPS 197 C.1, decrypted back", !memcmp(back, pt, 16));
  se050_aes_init(&k, k2);
  se050_aes_encrypt(&k, m, ct);
  check("AES-128: SP 800-38A F.1.1, first block", hex_eq(ct, "3ad77bb40d7a3660a89ecaf32466ef97"));
  se050_aes_decrypt(&k, ct, back);
  check("AES-128: SP 800-38A F.1.1, decrypted back", !memcmp(back, m, 16));
  for (ok = 1, i = 0; i < 4; i++) {
    se050_cmac_init(&c, &k);
    se050_cmac_update(&c, m, lens[i]);
    se050_cmac_final(&c, tag);
    ok &= hex_eq(tag, tags[i]);
  }
  check("AES-CMAC: RFC 4493, the four examples", ok);
  for (ok = 1, i = 0; i < 4; i++) { /* the same, given byte by byte and in uneven pieces */
    size_t j;

    se050_cmac_init(&c, &k);
    for (j = 0; j < lens[i]; j += (j % 3) + 1) se050_cmac_update(&c, m + j, (j % 3) + 1 < lens[i] - j ? (j % 3) + 1 : lens[i] - j);
    se050_cmac_final(&c, tag);
    ok &= hex_eq(tag, tags[i]);
  }
  check("AES-CMAC: RFC 4493, given in pieces", ok);
}

/* The keys and challenges of test/scp03_vectors.py; the model's keys after init. */
static void scp_keys(struct se050_scp03_keys *k) {
  int i;

  for (i = 0; i < 16; i++) {
    k->enc[i] = (uint8_t) (0x40 + i);
    k->mac[i] = (uint8_t) (0x50 + i);
  }
  k->kvn = 0x0B;
}

static const uint8_t host_challenge[8] = {1, 2, 3, 4, 5, 6, 7, 8};

static struct se050_scp03 scp;

static int scp_open(void) {
  struct se050_scp03_keys k;
  uint16_t sw;

  scp_keys(&k);
  return se050_scp03_open(&t, &scp, &k, host_challenge, &sw);
}

/* The bytes test/scp03_vectors.py computes, with Python's "cryptography",
 * apart from this code and the model. */
static void test_scp03_vectors(void) {
  static const uint8_t ext_auth[21] = {0x84, 0x82, 0x33, 0x00, 0x10, 0xb4, 0x13, 0x66, 0x99, 0x96, 0x32,
                                       0xa7, 0xe1, 0xa6, 0x96, 0xd3, 0x18, 0x56, 0xbd, 0xc6, 0x33};
  static const uint8_t get_version[13] = {0x84, 0x04, 0x00, 0x20, 0x08, 0xf4, 0xcb, 0xde, 0x55, 0x81, 0xb8, 0x05, 0x7f};
  static const uint8_t version_answer[26] = {0xfa, 0x91, 0x69, 0x92, 0xcd, 0x64, 0x7a, 0x59, 0x50,
                                             0x23, 0x39, 0xbc, 0x1f, 0xa6, 0xca, 0x3b, 0xea, 0xb3,
                                             0x14, 0x33, 0x80, 0x00, 0xfe, 0x5b, 0x90, 0x00};
  static const uint8_t get_random[33] = {0x84, 0x04, 0x00, 0x49, 0x00, 0x00, 0x18, 0xf8, 0x9c, 0xd2, 0x94,
                                         0x41, 0x64, 0x0d, 0x39, 0xc8, 0xb8, 0x11, 0xa8, 0x4a, 0x7c, 0x60,
                                         0x29, 0xb3, 0x58, 0x2e, 0x2f, 0x82, 0x36, 0x6e, 0xd8, 0x00, 0x00};
  static const uint8_t random_answer[42] = {0xf2, 0x82, 0xbd, 0x6d, 0x3f, 0x29, 0x01, 0xe0, 0xa9, 0x76, 0x37,
                                            0x19, 0xa5, 0x02, 0x12, 0x77, 0x14, 0x91, 0x13, 0x3e, 0xb7, 0xf9,
                                            0x25, 0x10, 0x54, 0x40, 0xa5, 0x27, 0x8a, 0xd2, 0x5c, 0xf0, 0x99,
                                            0x80, 0xf7, 0xba, 0x96, 0x7d, 0xdc, 0xbc, 0x90, 0x00};
  static const uint8_t init_update[13] = {0x80, 0x50, 0x0B, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8};
  uint8_t data[64];
  size_t len;
  uint16_t sw;
  int i, ok;

  start();
  check("SCP03: opens against the model", scp_open() == SE050_T1_OK && scp.open && t.scp03 == &scp);
  check("SCP03: SELECT, INITIALIZE UPDATE, EXTERNAL AUTHENTICATE: three commands", fake.apdus == 3 &&
                                                                                      fake.scp_init_updates == 1 &&
                                                                                      fake.scp_ext_auths == 1 && fake.scp_open);
  check("SCP03: the applet's version kept, and the counter rule of 4.3 and later",
        scp.version_len == 7 && !memcmp(scp.version, fake.version, 7) && scp.every_command);
  check("SCP03: key information from INITIALIZE UPDATE", scp.key_info[0] == 0x0B && scp.key_info[1] == 0x03);
  check("SCP03: EXTERNAL AUTHENTICATE as test/scp03_vectors.py has it",
        fake.last_apdu_len == 21 && !memcmp(fake.last_apdu, ext_auth, 21));
  fake.raw_answer = version_answer; /* the model's own answer replaced by the script's */
  fake.raw_answer_len = sizeof(version_answer);
  check("SCP03: GetVersion in the channel: ok", se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK &&
                                                    sw == 0x9000);
  check("SCP03: GetVersion as the script has it", fake.last_apdu_len == 13 && !memcmp(fake.last_apdu, get_version, 13));
  check("SCP03: the script's answer decrypted to the version", len == 7 && !memcmp(data, fake.version, 7));
  fake.raw_answer = random_answer;
  fake.raw_answer_len = sizeof(random_answer);
  check("SCP03: GetRandom of 16 in the channel: ok", se050_get_random(&t, data, 16, &sw) == SE050_T1_OK && sw == 0x9000);
  check("SCP03: GetRandom as the script has it (extended Lc, Le 00 00)",
        fake.last_apdu_len == 33 && !memcmp(fake.last_apdu, get_random, 33));
  for (ok = 1, i = 0; i < 16; i++) ok &= data[i] == (uint8_t) (0x10 + i);
  check("SCP03: the script's answer decrypted to the bytes", ok);
  check("SCP03: the model took both commands in the clear as they are without the channel",
        fake.scp_wrapped == 2 && fake.scp_plain_len == 13 && fake.scp_plain[0] == 0x80 && fake.scp_plain[3] == 0x49);
  check("SCP03: the model's answers would have matched the script's (the next command still verifies)",
        se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK && len == 7);
  se050_scp03_close(&t, &scp);

  start();
  fake.any_apdu = 1;
  {
    uint8_t rsp[64];

    se050_t1_transceive(&t, init_update, sizeof(init_update), rsp, sizeof(rsp), &len);
    check("SCP03: the model's card cryptogram is the script's",
          len == 31 && hex_eq(rsp + 21, "ec7baa7a71641f18") && rsp[len - 2] == 0x90);
  }
}

static void test_scp03(void) {
  uint8_t data[300];
  uint32_t ids[8], bytes;
  size_t len, n;
  uint16_t sw;
  uint8_t more, result;
  bool or_more;
  struct se050_scp03_keys k;
  unsigned before;

  /* every command of se050_apdu.h through the channel */
  start();
  check("SCP03: open", scp_open() == SE050_T1_OK);
  check("SCP03: GetVersion", se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK && len == 7 &&
                                 !memcmp(data, fake.version, 7));
  check("SCP03: GetRandom 128 (an answer chained over two blocks)",
        se050_get_random(&t, data, 128, &sw) == SE050_T1_OK && data[0] == 0x10 && data[127] == (uint8_t) (0x10 + 127));
  check("SCP03: ReadECCurveList", se050_read_ec_curve_list(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK &&
                                      len == 17 && data[2] == 0x02);
  check("SCP03: GetFreeMemory", se050_get_free_memory(&t, SE050_MEM_TRANSIENT_RESET, &bytes, &or_more, &sw) ==
                                        SE050_T1_OK &&
                                    bytes == 0x0F00 && !or_more);
  check("SCP03: ReadIDList", se050_read_id_list(&t, 0, ids, 8, &n, &more, &sw) == SE050_T1_OK && n == 3 &&
                                 ids[0] == 0x7FFF0201 && more == SE050_NO_MORE);
  check("SCP03: CheckObjectExists", se050_check_object_exists(&t, 0x7FFF0206, &result, &sw) == SE050_T1_OK &&
                                        result == SE050_RESULT_SUCCESS);
  check("SCP03: ReadAttributes", se050_read_attributes(&t, 0x7FFF0206, data, sizeof(data), &len, &sw) == SE050_T1_OK &&
                                     len == 28);
  check("SCP03: all seven went through the channel", fake.scp_wrapped == 7 && fake.scp_mac_fails == 0);
  before = fake.apdus;
  check("SCP03: SELECT refused while the channel is attached, nothing sent",
        se050_select(&t, data, sizeof(data), &len, &sw) == SE050_T1_ERR_ARG && fake.apdus == before);
  fake.sw_id = 0x7FFF0206;
  fake.sw_id_sw = 0x6A82;
  check("SCP03: an error status word comes through as SE050_ERR_SW",
        se050_check_object_exists(&t, 0x7FFF0206, &result, &sw) == SE050_ERR_SW && sw == 0x6A82);
  fake.sw_id_sw = 0;
  check("SCP03: ... and the channel stays in step: the next command verifies",
        se050_get_random(&t, data, 16, &sw) == SE050_T1_OK && scp.open);
  se050_scp03_close(&t, &scp);
  check("SCP03: closed: detached, keys wiped", t.scp03 == NULL && !scp.open);
  check("SCP03: in the clear again after close", se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK &&
                                                     fake.last_apdu[0] == 0x80);

  /* an applet before 4.3: the counter steps only with data */
  start();
  fake.version[0] = 3;
  fake.version[1] = 1;
  check("SCP03, applet 3.1: open, the older counter rule", scp_open() == SE050_T1_OK && !scp.every_command);
  check("SCP03, applet 3.1: commands with and without data, in turn",
        se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK &&
            se050_get_random(&t, data, 16, &sw) == SE050_T1_OK &&
            se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK &&
            se050_check_object_exists(&t, 1, &result, &sw) == SE050_T1_OK &&
            se050_read_ec_curve_list(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK);
  se050_scp03_close(&t, &scp);

  /* INITIALIZE UPDATE with a sequence counter: 34 bytes */
  start();
  fake.scp_seq = 1;
  check("SCP03: INITIALIZE UPDATE of 34 bytes taken", scp_open() == SE050_T1_OK && scp.open);
  se050_scp03_close(&t, &scp);

  /* the wrong keys */
  start();
  scp_keys(&k);
  k.mac[0] ^= 1;
  check("SCP03, wrong keys: SE050_ERR_SCP03_AUTH",
        se050_scp03_open(&t, &scp, &k, host_challenge, &sw) == SE050_ERR_SCP03_AUTH && !scp.open);
  check("SCP03, wrong keys: EXTERNAL AUTHENTICATE never sent", fake.scp_ext_auths == 0 && fake.apdus == 2);
  check("SCP03, wrong keys: the commands are refused, nothing in the clear",
        se050_get_random(&t, data, 16, &sw) == SE050_ERR_SCP03_CLOSED && fake.apdus == 2);
  check("SCP03, wrong keys: SELECT refused too", se050_select(&t, data, sizeof(data), &len, &sw) == SE050_T1_ERR_ARG);
  check("SCP03: opening again with the right keys works", scp_open() == SE050_T1_OK && scp.open &&
                                                              se050_get_random(&t, data, 16, &sw) == SE050_T1_OK);
  se050_scp03_close(&t, &scp);

  start();
  fake.scp_info_id = 0x02;
  check("SCP03: key information that names SCP02: SE050_ERR_FORMAT, nothing more sent",
        scp_open() == SE050_ERR_FORMAT && fake.scp_ext_auths == 0 && fake.apdus == 2 && !scp.open);
  se050_scp03_close(&t, &scp);
  start();
  fake.scp_info_kvn = 0x0C;
  check("SCP03: key information that names another key version: SE050_ERR_FORMAT",
        scp_open() == SE050_ERR_FORMAT && fake.scp_ext_auths == 0 && !scp.open);
  se050_scp03_close(&t, &scp);
  start();
  fake.scp_info_i_set = true;
  fake.scp_info_i = 0x70;
  check("#12: key information with an i parameter other than 00h: SE050_ERR_FORMAT, EXTERNAL AUTHENTICATE not sent",
        scp_open() == SE050_ERR_FORMAT && fake.scp_ext_auths == 0 && fake.apdus == 2 && !scp.open);
  check("... the byte is kept for the caller to report", scp.key_info[0] == 0x0B && scp.key_info[1] == 0x03 &&
                                                            scp.key_info[2] == 0x70);
  check("... and nothing goes out in the clear after it",
        se050_get_random(&t, data, 16, &sw) == SE050_ERR_SCP03_CLOSED && fake.apdus == 2);
  se050_scp03_close(&t, &scp);
  start();
  fake.scp_info_i_set = true;
  fake.scp_info_i = SE050_SCP03_I_SEEN;
  check("#12: the i parameter seen on a part, 00h: opens", scp_open() == SE050_T1_OK && scp.open &&
                                                             scp.key_info[2] == 0x00);
  se050_scp03_close(&t, &scp);

  start();
  fake.scp_bad_cryptogram = 1;
  check("SCP03: a card cryptogram that does not verify: SE050_ERR_SCP03_AUTH, nothing more sent",
        scp_open() == SE050_ERR_SCP03_AUTH && fake.scp_ext_auths == 0 && fake.apdus == 2);
  se050_scp03_close(&t, &scp);

  start();
  scp_keys(&k);
  k.kvn = 0x0C;
  check("SCP03: a key version the chip has not: SE050_ERR_SW 6A88",
        se050_scp03_open(&t, &scp, &k, host_challenge, &sw) == SE050_ERR_SW && sw == 0x6A88 && !scp.open);
  se050_scp03_close(&t, &scp);

  start();
  fake.scp_auth_sw = 0x6982;
  check("SCP03: EXTERNAL AUTHENTICATE refused: SE050_ERR_SW, not open", scp_open() == SE050_ERR_SW && !scp.open);
  check("SCP03: ... and the commands are refused", se050_get_random(&t, data, 16, &sw) == SE050_ERR_SCP03_CLOSED);
  se050_scp03_close(&t, &scp);

  /* answers that do not verify */
  start();
  scp_open();
  fake.scp_bad_rmac = 1;
  check("SCP03: a wrong R-MAC: SE050_ERR_SCP03_MAC", se050_get_random(&t, data, 16, &sw) == SE050_ERR_SCP03_MAC);
  check("SCP03: ... the channel closed on this side", !scp.open && t.scp03 == &scp);
  before = fake.apdus;
  check("SCP03: ... and nothing goes out after it, in the clear or not",
        se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_SCP03_CLOSED && fake.apdus == before);
  check("SCP03: ... until it is opened again", scp_open() == SE050_T1_OK &&
                                                   se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK);
  {
    static const uint8_t forged[] = {0x41, 0x02, 0x00, 0x10, 0x90, 0x00}; /* an answer in the clear */
    static const uint8_t short_mac[] = {0x01, 0x02, 0x03, 0x90, 0x00};
    static const uint8_t error_long[] = {0x01, 0x02, 0x03, 0x69, 0x82};

    fake.raw_answer = forged;
    fake.raw_answer_len = sizeof(forged);
    check("SCP03: an answer in the clear in place of the real one: SE050_ERR_SCP03_MAC",
          se050_get_random(&t, data, 2, &sw) == SE050_ERR_SCP03_MAC && !scp.open);
    scp_open();
    fake.raw_answer = short_mac;
    fake.raw_answer_len = sizeof(short_mac);
    check("SCP03: 9000 with fewer than 8 bytes before it: SE050_ERR_SCP03_MAC",
          se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_SCP03_MAC && !scp.open);
    scp_open();
    fake.raw_answer = error_long;
    fake.raw_answer_len = sizeof(error_long);
    check("SCP03: an error status word with data before it: SE050_ERR_FORMAT, closed",
          se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_FORMAT && !scp.open);
  }
  scp_open();
  fake.scp_bad_pad = 1;
  check("SCP03: bad padding under a good R-MAC: SE050_ERR_SCP03_MAC",
        se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_ERR_SCP03_MAC && !scp.open);
  fake.scp_bad_pad = 0;

  /* the transport fails in the channel */
  scp_open();
  fake.mute = 1;
  t.budget_ms = 300;
  check("SCP03: the chip goes silent: a transport error", se050_get_version(&t, data, sizeof(data), &len, &sw) ==
                                                              SE050_T1_ERR_TIMEOUT);
  check("SCP03: ... the channel closed on this side", !scp.open);
  fake_se050_power_cycle(&fake);
  t.budget_ms = SE050_T1_BUDGET_MS;
  check("SCP03: after the power comes back, the channel opens again",
        scp_open() == SE050_T1_OK && se050_get_random(&t, data, 16, &sw) == SE050_T1_OK);
  se050_scp03_close(&t, &scp);

  /* damaged blocks under the channel: T=1 repairs them, the channel does not notice */
  start();
  scp_open();
  fake.corrupt_each = 1;
  check("SCP03: every block damaged once: still ok", se050_get_random(&t, data, 128, &sw) == SE050_T1_OK &&
                                                         se050_read_id_list(&t, 0, ids, 8, &n, &more, &sw) == SE050_T1_OK);
  fake.corrupt_each = 0;
  se050_scp03_close(&t, &scp);

  /* EXTERNAL AUTHENTICATE goes out once or not at all */
  {
    static const uint8_t get_version[5] = {0x80, 0x04, 0x00, 0x20, 0x00};
    uint8_t rsp[64];
    unsigned traced_before;

    start();
    fake.r_instead = 1;
    fake.r_instead_pcb = 0x81; /* the chip asks for the command again, naming it */
    check("#11: se050_t1_transceive_once, the same: sent once, SE050_T1_ERR_UNKNOWN, cause CRC",
          se050_t1_transceive_once(&t, get_version, 5, rsp, sizeof(rsp), &len) == SE050_T1_ERR_UNKNOWN &&
              t.cause == SE050_T1_ERR_CRC && fake.i_blocks_in == 1 && fake.apdus == 0 && !t.once);
    start();
    fake.r_instead = 1;
    fake.r_instead_pcb = 0x81;
    check("... where se050_t1_transceive sends it again, as the protocol asks",
          se050_t1_transceive(&t, get_version, 5, rsp, sizeof(rsp), &len) == SE050_T1_OK && fake.i_blocks_in == 2);

    /* #11: a command that must not run twice, through the channel */
    start();
    scp_open();
    before = fake.i_blocks_in;
    fake.r_instead = 1;
    fake.r_instead_pcb = (uint8_t) (0x81 | (t.ns ? 0x10 : 0)); /* names the wrapped command */
    {
      uint8_t cmd[13];

      se050_cmd_get_random(16, cmd);
      check("#11: exchange_once in the channel, the chip asks again: one wrapped block, SE050_T1_ERR_UNKNOWN",
            se050_exchange_once(&t, cmd, sizeof(cmd), &len, &sw) == SE050_T1_ERR_UNKNOWN &&
                t.cause == SE050_T1_ERR_CRC && fake.i_blocks_in == before + 1 && fake.scp_wrapped == 0);
    }
    {
      bool was_open = scp.open;
      int r;

      before = fake.i_blocks_in;
      r = se050_get_random(&t, data, 16, &sw);
      check("... and the channel is closed on this side: nothing more is sent",
            !was_open && t.scp03 == &scp && r == SE050_ERR_SCP03_CLOSED && fake.i_blocks_in == before);
    }
    se050_scp03_close(&t, &scp);
    start();
    scp_open();
    {
      uint8_t cmd[13];
      size_t alen;
      const uint8_t *a;

      int r;

      se050_cmd_get_random(16, cmd);
      r = se050_exchange_once(&t, cmd, sizeof(cmd), &len, &sw);
      a = se050_last_answer(&t, &alen);
      check("exchange_once in the channel, no fault: the answer, through the channel",
            r == SE050_T1_OK && sw == SE050_SW_OK && fake.scp_wrapped == 1 && scp.open && alen == len &&
                len >= 2 + 16 && a[0] == 0x41);
      se050_scp03_close(&t, &scp);
      start();
      fake.r_instead = 1;
      fake.r_instead_pcb = 0x81;
      check("exchange_once in the clear, the chip asks again: sent once, SE050_T1_ERR_UNKNOWN",
            se050_exchange_once(&t, cmd, sizeof(cmd), &len, &sw) == SE050_T1_ERR_UNKNOWN &&
                t.cause == SE050_T1_ERR_CRC && fake.i_blocks_in == 1 && fake.apdus == 0);
    }

    /* the trace shows only blocks the chip acknowledged */
    start();
    fake.write_nacks = 2;
    traced_out = 0;
    t.trace = count_out;
    traced_before = traced_out;
    check("trace: a command written at the third attempt is traced once",
          random16() == SE050_T1_OK && traced_out == traced_before + 1 && t.stats.write_nacks == 2);
    t.trace = NULL;
    start();
    fake.write_nacks = 2;
    failed_n = 0;
    t.trace_fail = record_fail;
    check("#10: ... and its two refused attempts go to trace_fail, each with the block and I2C_BUS_NACK",
          random16() == SE050_T1_OK && failed_n == 2 && failed_result[0] == I2C_BUS_NACK &&
              failed_result[1] == I2C_BUS_NACK && failed_len == 3 + 13 + 2 && failed_frame[1] == 0x00 &&
              failed_frame[3] == 0x80 && failed_frame[6] == 0x49 && t.stats.write_nacks == 2);
    t.trace_fail = NULL;

    /* #10: a bus whose write takes the bytes and then reports a failure */
    start();
    {
      struct i2c_bus bus = fake_se050_bus(&fake);

      bus.write = write_then_fail;
      se050_t1_init(&t, &bus, SE050_I2C_ADDR);
    }
    fail_writes = 1;
    failed_n = 0;
    traced_out = 0;
    t.trace = count_out;
    t.trace_fail = record_fail;
    check("#10: the command's write taken but reported failed: SE050_T1_ERR_UNKNOWN, cause SE050_T1_ERR_BUS",
          once16() == SE050_T1_ERR_UNKNOWN && t.cause == SE050_T1_ERR_BUS);
    check("... the trace holds the command block, marked as failed, and stats count it as before",
          failed_n == 1 && failed_result[0] == I2C_BUS_ERR && failed_len == 3 + 13 + 2 && failed_frame[1] == 0x00 &&
              failed_frame[6] == 0x49 && traced_out == 0 && t.stats.bus_errors == 1 && fake.writes == 1);
    t.trace = NULL;
    t.trace_fail = NULL;
    fail_writes = 0;
  }

  check("SCP03: se050_strerror knows the three errors",
        strstr(se050_strerror(SE050_ERR_SCP03_AUTH), "SCP03") && strstr(se050_strerror(SE050_ERR_SCP03_MAC), "SCP03") &&
            strstr(se050_strerror(SE050_ERR_SCP03_CLOSED), "SCP03"));
}

/* ---- 0.4.0: the caller's buffer, the bus's clock, no way around the channel ---- */

static int all_zero(const uint8_t *b, size_t n) {
  size_t i;

  for (i = 0; i < n; i++)
    if (b[i]) return 0;
  return 1;
}

/* A bus with a clock: every transfer takes xfer_ms of it, every delay what
 * was asked. The transfers go on to the model. */
struct clocked {
  struct i2c_bus inner;
  uint32_t now, xfer_ms;
  unsigned transfers;
  uint32_t last_transfer_started; /* the clock when the last transfer began */
};

static int clocked_read(void *ctx, uint8_t addr, uint8_t *buf, size_t len) {
  struct clocked *c = ctx;

  c->transfers++;
  c->last_transfer_started = c->now;
  c->now += c->xfer_ms;
  return c->inner.read(c->inner.ctx, addr, buf, len);
}

static int clocked_write(void *ctx, uint8_t addr, const uint8_t *buf, size_t len) {
  struct clocked *c = ctx;

  c->transfers++;
  c->last_transfer_started = c->now;
  c->now += c->xfer_ms;
  return c->inner.write(c->inner.ctx, addr, buf, len);
}

static void clocked_delay(void *ctx, uint32_t ms) {
  struct clocked *c = ctx;

  c->now += ms;
  c->inner.delay_ms(c->inner.ctx, ms);
}

static uint32_t clocked_now(void *ctx) {
  return ((struct clocked *) ctx)->now;
}

static struct clocked clk;

/* As start(), on a bus whose transfers take xfer_ms each; with or without
 * the clock being shown to the transport. */
static void start_clocked(uint32_t xfer_ms, uint32_t from, bool with_clock) {
  struct i2c_bus bus;

  reinit();
  memset(&clk, 0, sizeof(clk));
  clk.inner = fake_se050_bus(&fake);
  clk.xfer_ms = xfer_ms;
  clk.now = from;
  memset(&bus, 0, sizeof(bus));
  bus.read = clocked_read;
  bus.write = clocked_write;
  bus.delay_ms = clocked_delay;
  if (with_clock) bus.now_ms = clocked_now;
  bus.ctx = &clk;
  se050_t1_init(&t, &bus, SE050_I2C_ADDR);
  se050_set_buffer(&t, answer_buf, sizeof(answer_buf));
}

static unsigned idles;

static void count_idle(void *ctx) {
  (void) ctx;
  idles++;
}

static const uint8_t cmd_get_version[5] = {0x80, 0x04, 0x00, 0x20, 0x00};

static void test_buffer(void) {
  uint8_t data[160], small[8], rsp[64];
  size_t len;
  uint16_t sw;
  int r, i, any;

  /* the answer buffer is the caller's */
  {
    struct i2c_bus bus;

    reinit();
    bus = fake_se050_bus(&fake);
    se050_t1_init(&t, &bus, SE050_I2C_ADDR);
    check("no answer buffer given: SE050_T1_ERR_ARG and nothing is sent",
          se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_ERR_ARG && fake.writes == 0 &&
              fake.reads == 0);
    len = 9;
    check("... and se050_last_answer has nothing: NULL and 0", se050_last_answer(&t, &len) == NULL && len == 0);
    len = 9;
    check("... as without a transport", se050_last_answer(NULL, &len) == NULL && len == 0);
    se050_forget_answer(NULL);
    se050_set_buffer(NULL, answer_buf, sizeof(answer_buf));
    se050_set_buffer(&t, answer_buf, sizeof(answer_buf));
    check("with a buffer the same command works",
          se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK && len == 7);
  }
  start();
  memset(answer_buf, 0xEE, sizeof(answer_buf));
  r = se050_get_random(&t, data, 128, &sw);
  for (any = 0, i = 0; i < 128; i++) any |= data[i];
  check("GetRandom of 128: the bytes are in the caller's array", r == SE050_T1_OK && any);
  check("... and the answer buffer is zeroed, all of it", all_zero(answer_buf, sizeof(answer_buf)));
  check("... as are the transport's block buffers",
        all_zero(t.rx, sizeof(t.rx)) && all_zero(t.last, sizeof(t.last)) && t.rx_len == 0 && t.last_len == 0);
  check("... and se050_last_answer has nothing", (se050_last_answer(&t, &len), len == 0));
  memset(answer_buf, 0xEE, sizeof(answer_buf));
  check("an answer with an error status word is zeroed too",
        se050_read_attributes(&t, 0x57410001, data, sizeof(data), &len, &sw) == SE050_ERR_SW &&
            all_zero(answer_buf, sizeof(answer_buf)));
  check("... and one that does not fit the caller's array",
        se050_get_version(&t, small, 3, &len, &sw) == SE050_T1_ERR_OVERFLOW &&
            all_zero(answer_buf, sizeof(answer_buf)));
  fake.attr_tag = 0x42;
  r = se050_read_attributes(&t, 0x7FFF0206, data, sizeof(data), &len, &sw);
  check("an answer of an unexpected form is kept for se050_last_answer",
        r == SE050_ERR_FORMAT && se050_last_answer(&t, &len) == answer_buf && len == 30 && answer_buf[0] == 0x42);
  check("... but not in the transport", all_zero(t.rx, sizeof(t.rx)) && all_zero(t.last, sizeof(t.last)));
  se050_forget_answer(&t);
  check("... until se050_forget_answer",
        all_zero(answer_buf, sizeof(answer_buf)) && (se050_last_answer(&t, &len), len == 0));
  r = se050_read_attributes(&t, 0x7FFF0206, data, sizeof(data), &len, &sw);
  fake.attr_tag = 0;
  check("... or the next command",
        r == SE050_ERR_FORMAT && se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK &&
            all_zero(answer_buf, sizeof(answer_buf)));
  {
    uint8_t tiny[24]; /* GetRandom of 16 answers 22 bytes in the clear */

    start();
    se050_set_buffer(&t, tiny, sizeof(tiny));
    check("a small buffer takes a small answer", se050_get_random(&t, data, 16, &sw) == SE050_T1_OK);
    check("... and a larger one is SE050_T1_ERR_OVERFLOW, the buffer zeroed",
          se050_get_random(&t, data, 32, &sw) == SE050_T1_ERR_OVERFLOW && all_zero(tiny, sizeof(tiny)));
    check("... after which the next command works",
          se050_get_random(&t, data, 16, &sw) == SE050_T1_OK && all_zero(tiny, sizeof(tiny)));
  }
  start();
  check("the transport's own calls leave nothing in its block buffers either: GET ATR",
        se050_t1_get_atr(&t, data, sizeof(data), &len) == SE050_T1_OK && len > 0 && all_zero(t.rx, sizeof(t.rx)) &&
            all_zero(t.last, sizeof(t.last)));
  check("... se050_t1_transceive", se050_t1_transceive(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len) == SE050_T1_OK &&
                                       len == 11 && all_zero(t.rx, sizeof(t.rx)) && all_zero(t.last, sizeof(t.last)));
  fake.mute = true;
  t.budget_ms = 20;
  check("... and a call that fails", se050_t1_transceive(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len) != SE050_T1_OK &&
                                         all_zero(t.rx, sizeof(t.rx)) && all_zero(t.last, sizeof(t.last)));
}

/* the deadline by the bus's clock */
static void test_clock(void) {
  uint8_t data[16], rsp[64];
  size_t len;
  uint16_t sw;
  uint32_t t0;
  int r;

  start_clocked(5, 0, false);
  fake.mute = true;
  t.budget_ms = 100;
  r = se050_t1_transceive(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len);
  check("no clock, transfers of 5 ms, a chip that never answers: the call takes far longer than its budget",
        r != SE050_T1_OK && clk.now > 3 * t.budget_ms && t.stats.took_ms == 0);
  start_clocked(5, 0, true);
  fake.mute = true;
  t.budget_ms = 100;
  r = se050_t1_transceive(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len);
  check("with the clock: it ends within its budget and one transfer",
        r != SE050_T1_OK && clk.now >= t.budget_ms && clk.now <= t.budget_ms + 5 && clk.last_transfer_started < 100);
  check("... and reports the time it took", t.stats.took_ms == clk.now);
  start_clocked(5, 0xFFFFFFF0u, true);
  fake.mute = true;
  t.budget_ms = 100;
  t0 = clk.now;
  r = se050_t1_transceive(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len);
  check("... the same across a wrap of the clock",
        r != SE050_T1_OK && clk.now - t0 >= 100 && clk.now - t0 <= 105 && t.stats.took_ms == clk.now - t0);
  start_clocked(5, 0, true);
  fake.hold_cmd_ms = 2000;
  t.budget_ms = 5000;
  r = se050_t1_transceive(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len);
  check("with the clock, a chip that does not answer in a block waiting time: timeout at BWT, by the clock",
        r == SE050_T1_ERR_TIMEOUT && clk.now >= SE050_T1_BWT_MS && clk.now <= SE050_T1_BWT_MS + 12);
  start_clocked(5, 0, true);
  check("with the clock, a healthy exchange works as before",
        se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK && len == 7 &&
            t.stats.took_ms == clk.now && t.stats.took_ms > t.stats.waited_ms);
  start_clocked(30, 0, true);
  fake.mute = true;
  t.budget_ms = 1000;
  idles = 0;
  t.idle = count_idle;
  r = se050_t1_transceive(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len);
  check("with the clock, idle() is called by the clock: about every 100 ms of a 1000 ms call",
        r != SE050_T1_OK && idles >= 7 && idles <= 10);
  start_clocked(5, 0, true);
  t.budget_ms = 12;
  fake.corrupt_out = 100; /* every answer damaged: the retries would go on */
  r = se050_t1_transceive(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len);
  check("with the clock, no block is written once the deadline has passed",
        r != SE050_T1_OK && clk.last_transfer_started < 12 + 5);
}

/* nothing goes around the channel */
static void test_channel(void) {
  uint8_t data[16], rsp[64];
  size_t len;
  uint16_t sw;
  unsigned writes;
  int r;

  start();
  r = scp_open();
  writes = fake.writes;
  len = 9;
  check("in an open channel se050_t1_transceive is refused: SE050_T1_ERR_ARG, nothing sent, no answer length",
        r == SE050_T1_OK && se050_t1_transceive(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len) == SE050_T1_ERR_ARG &&
            fake.writes == writes && !t.outcome_unknown && len == 0);
  check("... and se050_t1_transceive_once",
        se050_t1_transceive_once(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len) == SE050_T1_ERR_ARG &&
            fake.writes == writes && !t.outcome_unknown && !t.once);
  check("... and the channel still works",
        se050_get_version(&t, data, sizeof(data), &len, &sw) == SE050_T1_OK && len == 7 && scp.open);
  se050_scp03_fail(&scp);
  writes = fake.writes;
  check("a channel closed by a failure refuses them too",
        se050_t1_transceive(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len) == SE050_T1_ERR_ARG &&
            fake.writes == writes);
  se050_scp03_close(&t, &scp);
  check("after se050_scp03_close they send again, in the clear",
        se050_t1_transceive(&t, se050_cmd_select, sizeof(se050_cmd_select), rsp, sizeof(rsp), &len) == SE050_T1_OK &&
            se050_t1_transceive_once(&t, cmd_get_version, 5, rsp, sizeof(rsp), &len) == SE050_T1_OK && len == 11);
}


/* ---- ReadObject, ReadType, ReadSize, GetTimestamp ----------------------- */

/* start(), with one object with contents. */
static uint8_t obj_content[600];

static void start_object(void) {
  size_t i;

  start();
  for (i = 0; i < sizeof(obj_content); i++) obj_content[i] = (uint8_t) (i * 7 + 3);
  fake.ids[fake.nids++] = 0x10203040;
  fake.obj_id = 0x10203040;
  fake.obj_data = obj_content;
  fake.obj_len = 40;
}

static void test_object_reads(void) {
  static const uint8_t object[15] = {0x80, 0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x41,
                                     0x04, 0x7F, 0xFF, 0x02, 0x06, 0x00, 0x00};
  static const uint8_t type[11] = {0x80, 0x02, 0x00, 0x26, 0x06, 0x41, 0x04, 0x10, 0x20, 0x30, 0x40};
  static const uint8_t size[11] = {0x80, 0x02, 0x00, 0x07, 0x06, 0x41, 0x04, 0x10, 0x20, 0x30, 0x40};
  static const uint8_t time[5] = {0x80, 0x04, 0x00, 0x3D, 0x00};
  uint8_t cmd[15], data[700], uid[SE050_UNIQUE_ID_LEN], ts[SE050_TIMESTAMP_LEN], ty, tr;
  uint64_t sz;
  uint16_t sw;
  size_t n, i;
  int ok, r;

  /* the bytes */
  se050_cmd_read_object(SE050_ID_UNIQUE_ID, cmd);
  check("reads: ReadObject 7FFF0206 is exactly 80 02 00 00 00 00 06 41 04 7F FF 02 06 00 00", !memcmp(cmd, object, 15));
  se050_cmd_read_type(0x10203040, cmd);
  check("reads: ReadType 10203040 is exactly 80 02 00 26 06 41 04 10 20 30 40", !memcmp(cmd, type, 11));
  se050_cmd_read_size(0x10203040, cmd);
  check("reads: ReadSize 10203040 is exactly 80 02 00 07 06 41 04 10 20 30 40", !memcmp(cmd, size, 11));
  check("reads: GetTimestamp is exactly 80 04 00 3D 00", !memcmp(se050_cmd_get_timestamp, time, 5));
  for (ok = 1, i = 0; i < 100000; i++) {
    uint32_t id = i < 4 ? (uint32_t[]){0, 0x28282828, 0x2A2A2A2A, 0xFFFFFFFF}[i] : next_id();
    uint8_t a[15], b[11], c[11];

    se050_cmd_read_object(id, a);
    se050_cmd_read_type(id, b);
    se050_cmd_read_size(id, c);
    ok &= !memcmp(a, object, 9) && a[13] == 0 && a[14] == 0 && !memcmp(b, type, 7) && !memcmp(c, size, 7);
    ok &= a[9] == (uint8_t) (id >> 24) && a[10] == (uint8_t) (id >> 16) && a[11] == (uint8_t) (id >> 8) && a[12] == (uint8_t) id;
    ok &= !memcmp(a + 9, b + 7, 4) && !memcmp(a + 9, c + 7, 4);
    ok &= a[1] == 0x02 && b[1] == 0x02 && c[1] == 0x02; /* INS READ: never WRITE (01h) or CRYPTO (03h) */
  }
  check("reads: for 100000 identifiers only the identifier changes, and INS stays READ", ok);

  /* ReadObject */
  start_object();
  r = se050_read_object(&t, 0x10203040, data, sizeof(data), &n, &sw);
  check("reads: ReadObject gives the 40 bytes of the object", r == SE050_T1_OK && sw == 0x9000 && n == 40 && !memcmp(data, obj_content, 40));
  check("... with the command's bytes on the bus", fake.last_apdu_len == 15 && !memcmp(fake.last_apdu, object, 9) &&
                                                    !memcmp(fake.last_apdu + 9, "\x10\x20\x30\x40\x00\x00", 6));
  check("... and the answer buffer zeroed afterwards", all_zero(answer_buf, sizeof(answer_buf)));
  fake.long_tlv = true;
  r = se050_read_object(&t, 0x10203040, data, sizeof(data), &n, &sw);
  check("reads: ReadObject takes the length written as 82h and two bytes", r == SE050_T1_OK && n == 40 && !memcmp(data, obj_content, 40));
  fake.long_tlv = false;
  fake.obj_len = 600;
  r = se050_read_object(&t, 0x10203040, data, sizeof(data), &n, &sw);
  check("reads: ReadObject of 600 bytes, an answer chained over three blocks", r == SE050_T1_OK && n == 600 && !memcmp(data, obj_content, 600));
  r = se050_read_object(&t, 0x10203040, data, 599, &n, &sw);
  check("reads: ReadObject into too little room is an overflow, nothing copied", r == SE050_T1_ERR_OVERFLOW && n == 0);
  r = se050_read_object(&t, 0x55555555, data, sizeof(data), &n, &sw);
  check("reads: ReadObject of an object that is not there: the chip's status word", r == SE050_ERR_SW && sw == 0x6985 && n == 0);
  check("... five commands taken by the model, none forbidden", fake.object_cmds == 5 && fake.forbidden == 0);
  {
    static const uint8_t extra[] = {0x41, 0x02, 0xAA, 0xBB, 0x42, 0x01, 0x00, 0x90, 0x00};

    fake.raw_answer = extra;
    fake.raw_answer_len = sizeof(extra);
    r = se050_read_object(&t, 0x10203040, data, sizeof(data), &n, &sw);
    check("reads: ReadObject refuses an answer with more than tag 41h", r == SE050_ERR_FORMAT && n == 0);
  }

  /* the unique identifier */
  start_object();
  memset(uid, 0, sizeof(uid));
  r = se050_read_unique_id(&t, uid, &sw);
  check("reads: the unique identifier is the 18 bytes of object 7FFF0206", r == SE050_T1_OK && !memcmp(uid, fake.unique_id, 18));
  check("... read with ReadObject 7FFF0206", fake.last_apdu_len == 15 && !memcmp(fake.last_apdu, object, 15));
  fake.unique_id_len = 17;
  r = se050_read_unique_id(&t, uid, &sw);
  check("reads: a unique identifier of another length is refused", r == SE050_ERR_FORMAT);

  /* ReadType */
  start_object();
  fake.obj_type = 0x29;
  fake.obj_transient = SE050_TRANSIENT;
  r = se050_read_type(&t, 0x10203040, &ty, &tr, &sw);
  check("reads: ReadType gives the type and the transient indicator", r == SE050_T1_OK && ty == 0x29 && tr == SE050_TRANSIENT);
  check("... with the command's bytes on the bus", fake.last_apdu_len == 11 && !memcmp(fake.last_apdu, type, 11));
  fake.long_tlv = true;
  r = se050_read_type(&t, 0x7FFF0201, &ty, &tr, &sw);
  check("reads: ReadType with lengths as 82h and two bytes", r == SE050_T1_OK && ty == 0x0B && tr == SE050_PERSISTENT);
  fake.long_tlv = false;
  fake.type_no_42 = true;
  r = se050_read_type(&t, 0x10203040, &ty, &tr, &sw);
  check("reads: ReadType without tag 42h is refused", r == SE050_ERR_FORMAT && tr == 0);
  fake.type_no_42 = false;
  fake.sw_id = 0x10203040;
  fake.sw_id_sw = 0x6986;
  r = se050_read_type(&t, 0x10203040, &ty, &tr, &sw);
  check("reads: ReadType refused by the chip: its status word", r == SE050_ERR_SW && sw == 0x6986 && ty == 0 && tr == 0);

  /* ReadSize: the sources disagree on the length of the answer */
  start_object();
  fake.obj_len = 600;
  r = se050_read_size(&t, 0x10203040, &sz, &sw);
  check("reads: ReadSize answered in two bytes, as [P&T] reads it", r == SE050_T1_OK && sz == 600);
  check("... with the command's bytes on the bus", fake.last_apdu_len == 11 && !memcmp(fake.last_apdu, size, 11));
  fake.size_len = 8;
  r = se050_read_size(&t, 0x10203040, &sz, &sw);
  check("reads: ReadSize answered in eight bytes, as [NK] reads it", r == SE050_T1_OK && sz == 600);
  fake.size_len = 4;
  r = se050_read_size(&t, 0x10203040, &sz, &sw);
  check("reads: ReadSize answered in four bytes", r == SE050_T1_OK && sz == 600);
  fake.size_len = 3;
  r = se050_read_size(&t, 0x10203040, &sz, &sw);
  check("reads: ReadSize answered in three bytes is refused", r == SE050_ERR_FORMAT && sz == 0);

  /* GetTimestamp */
  start_object();
  memset(ts, 0, sizeof(ts));
  r = se050_get_timestamp(&t, ts, &sw);
  check("reads: GetTimestamp gives the 12 bytes", r == SE050_T1_OK && sw == 0x9000 && !memcmp(ts, fake.timestamp, 12));
  check("... with the command's bytes on the bus", fake.last_apdu_len == 5 && !memcmp(fake.last_apdu, time, 5) && fake.time_cmds == 1);
  fake.timestamp_len = 11;
  r = se050_get_timestamp(&t, ts, &sw);
  check("reads: a timestamp of 11 bytes is refused", r == SE050_ERR_FORMAT);

  /* no answer buffer: nothing is sent */
  start_object();
  se050_set_buffer(&t, NULL, 0);
  r = se050_get_timestamp(&t, ts, &sw);
  check("reads: without an answer buffer nothing is sent", r == SE050_T1_ERR_ARG && fake.apdus == 0);

  /* through a Platform SCP03 channel */
  start_object();
  fake.obj_len = 600;
  fake.obj_type = 0x29;
  check("reads: a channel opens", scp_open() == SE050_T1_OK);
  r = se050_get_timestamp(&t, ts, &sw);
  check("reads: GetTimestamp through the channel", r == SE050_T1_OK && !memcmp(ts, fake.timestamp, 12) &&
                                                         fake.scp_plain_len == 5 && !memcmp(fake.scp_plain, time, 5));
  r = se050_read_type(&t, 0x10203040, &ty, &tr, &sw);
  check("reads: ReadType through the channel", r == SE050_T1_OK && ty == 0x29 && tr == SE050_PERSISTENT &&
                                                     fake.scp_plain_len == 11 && !memcmp(fake.scp_plain, type, 11));
  r = se050_read_size(&t, 0x10203040, &sz, &sw);
  check("reads: ReadSize through the channel", r == SE050_T1_OK && sz == 600 && fake.scp_plain_len == 11 &&
                                                     !memcmp(fake.scp_plain, size, 11));
  r = se050_read_unique_id(&t, uid, &sw);
  check("reads: the unique identifier through the channel", r == SE050_T1_OK && !memcmp(uid, fake.unique_id, 18) &&
                                                                  fake.scp_plain_len == 15 && !memcmp(fake.scp_plain, object, 15));
  r = se050_read_object(&t, 0x10203040, data, sizeof(data), &n, &sw);
  check("reads: ReadObject of 600 bytes through the channel", r == SE050_T1_OK && n == 600 && !memcmp(data, obj_content, 600));
  check("... five commands in the channel, each MAC good, the channel still open, nothing forbidden",
        fake.scp_wrapped == 5 && fake.scp_mac_fails == 0 && scp.open && fake.forbidden == 0);
  check("... and the answer buffer zeroed afterwards", all_zero(answer_buf, sizeof(answer_buf)));
  r = se050_read_object(&t, 0x55555555, data, sizeof(data), &n, &sw);
  check("reads: an error status word in the channel leaves it open", r == SE050_ERR_SW && sw == 0x6985 && scp.open);
  fake.scp_bad_rmac = 1;
  r = se050_get_timestamp(&t, ts, &sw);
  check("reads: an answer whose MAC does not verify closes the channel", r == SE050_ERR_SCP03_MAC && !scp.open);
  r = se050_read_size(&t, 0x10203040, &sz, &sw);
  check("... and nothing more is sent", r == SE050_ERR_SCP03_CLOSED);
  se050_scp03_close(&t, &scp);
}


/* The key commands (se050_p256.h): an EC key pair on NIST P-256. The model
 * does no elliptic curve arithmetic (fake_se050.h): these tests are about
 * the bytes, the rules of a command that changes the chip, and what the
 * code does with each answer. */
#define KEY_ID 0x00C0FFEEu

/* start_object(), with the key commands on the model's list of what may be sent. */
static void start_keys(void) {
  start_object();
  fake.key_cmds = true;
}

/* start_keys(), with the command of se050_unverified.h on that list too. */
static void start_unverified(void) {
  start_keys();
  fake.unverified = true;
}

static void test_p256(void) {
  static const uint8_t gen[14] = {0x80, 0x01, 0x61, 0x00, 0x09, 0x41, 0x04, 0x00, 0xC0, 0xFF, 0xEE, 0x42, 0x01, 0x03};
  static const uint8_t sign_head[16] = {0x80, 0x03, 0x0C, 0x09, 0x2B, 0x41, 0x04, 0x00,
                                        0xC0, 0xFF, 0xEE, 0x42, 0x01, 0x21, 0x43, 0x20};
  static const uint8_t verify_head[16] = {0x80, 0x03, 0x0C, 0x0A, 0x73, 0x41, 0x04, 0x00,
                                          0xC0, 0xFF, 0xEE, 0x42, 0x01, 0x21, 0x43, 0x20};
  static const uint8_t ecdh_head[15] = {0x80, 0x03, 0x01, 0x0F, 0x00, 0x00, 0x49, 0x41,
                                        0x04, 0x00, 0xC0, 0xFF, 0xEE, 0x42, 0x41};
  static const uint8_t del[11] = {0x80, 0x04, 0x00, 0x28, 0x06, 0x41, 0x04, 0x00, 0xC0, 0xFF, 0xEE};
  static const uint32_t not_users[] = {0x00000000, 0x7C000000, 0x7D000000, 0x7FFF0201, 0x7FFF0206, 0x80000000,
                                       0xEF000000, 0xF0000100, 0xF0000101, 0xFFFFFFFF};
  uint8_t cmd[SE050_CMD_P256_VERIFY_MAX], digest[32], sig[SE050_P256_SIGNATURE_MAX], sig2[SE050_P256_SIGNATURE_MAX];
  uint8_t pub[65], pub2[65], peer[65], secret[32], secret2[32], result, ty, tr;
  size_t n, n2, i, len;
  uint16_t sw;
  unsigned writes;
  int ok, r;

  for (i = 0; i < 32; i++) digest[i] = (uint8_t) (0xD0 + i);
  peer[0] = 0x04;
  for (i = 1; i < 65; i++) peer[i] = (uint8_t) (0x11 * i);
  for (i = 0; i < 70; i++) sig[i] = (uint8_t) (0x30 + i);

  /* the bytes */
  se050_cmd_p256_generate(KEY_ID, cmd);
  check("keys: WriteECKey generating 00C0FFEE is exactly 80 01 61 00 09 41 04 00 C0 FF EE 42 01 03", !memcmp(cmd, gen, 14));
  se050_cmd_p256_sign(KEY_ID, digest, cmd);
  check("keys: ECDSASign is exactly 80 03 0C 09 2B 41 04 <id> 42 01 21 43 20 <digest>",
        !memcmp(cmd, sign_head, 16) && !memcmp(cmd + 16, digest, 32));
  n = se050_cmd_p256_verify(KEY_ID, digest, sig, 70, cmd);
  check("keys: ECDSAVerify is exactly 80 03 0C 0A 73 41 04 <id> 42 01 21 43 20 <digest> 45 46 <signature>",
        n == 120 && !memcmp(cmd, verify_head, 16) && !memcmp(cmd + 16, digest, 32) && cmd[48] == 0x45 && cmd[49] == 70 &&
            !memcmp(cmd + 50, sig, 70));
  for (ok = 1, i = SE050_P256_SIGNATURE_MIN; i <= SE050_P256_SIGNATURE_MAX; i++) {
    n = se050_cmd_p256_verify(KEY_ID, digest, sig, i, cmd);
    ok &= n == 50 + i && cmd[4] == n - 5 && cmd[49] == i && cmd[4] < 0x80;
  }
  check("keys: ECDSAVerify for every signature length: Lc and the signature's length agree", ok);
  se050_cmd_p256_ecdh(KEY_ID, peer, cmd);
  check("keys: ECDH is exactly 80 03 01 0F 00 00 49 41 04 <id> 42 41 <public key> 00 00",
        !memcmp(cmd, ecdh_head, 15) && !memcmp(cmd + 15, peer, 65) && cmd[80] == 0 && cmd[81] == 0);
  se050_cmd_delete_object(KEY_ID, cmd);
  check("keys: DeleteSecureObject 00C0FFEE is exactly 80 04 00 28 06 41 04 00 C0 FF EE", !memcmp(cmd, del, 11));
  for (ok = 1, i = 0; i < 100000; i++) {
    uint32_t id = i < 4 ? (uint32_t[]){0, 0x2A2A2A2A, 0x28282828, 0xFFFFFFFF}[i] : next_id();
    uint8_t a[14], b[11];

    se050_cmd_p256_generate(id, a);
    se050_cmd_delete_object(id, b);
    ok &= !memcmp(a, gen, 7) && !memcmp(a + 11, gen + 11, 3) && !memcmp(b, del, 7) && !memcmp(a + 7, b + 7, 4);
    ok &= b[1] == 0x04 && b[3] == 0x28 && b[3] != 0x2A; /* never DeleteAll */
  }
  check("keys: for 100000 identifiers only the identifier changes; delete stays P2 28h, never 2Ah (DeleteAll)", ok);

  /* the model lets them through only when the test says so */
  start();
  r = se050_p256_generate(&t, KEY_ID, &sw);
  check("keys: without the model's `key_cmds`, a key command counts as one that may not reach the chip",
        r == SE050_T1_OK && fake.forbidden == 1);
  fake.forbidden = 0; /* counted on purpose */

  /* only the application's identifiers */
  start_keys();
  writes = fake.writes;
  for (ok = 1, i = 0; i < sizeof(not_users) / sizeof(not_users[0]); i++) {
    ok &= se050_p256_generate(&t, not_users[i], &sw) == SE050_T1_ERR_ARG;
    ok &= se050_delete_object(&t, not_users[i], &sw) == SE050_T1_ERR_ARG;
  }
  check("keys: generate and delete refuse identifiers outside 00000001 to 7BFFFFFF, and send nothing",
        ok && fake.writes == writes);
  {
    size_t dl;

    se050_cmd_delete_object(0x7FFF0201, cmd);
    r = se050_exchange_once(&t, cmd, 11, &dl, &sw);
    check("keys: the model counts a delete of the applet's object as one that may not reach the chip",
          fake.forbidden == 1 && r == SE050_ERR_SW && fake.delete_cmds == 0);
    se050_cmd_p256_generate(0xF0000100, cmd);
    (void) se050_exchange_once(&t, cmd, 14, &dl, &sw);
    check("keys: ... and generating over an object NXP provisioned", fake.forbidden == 2 && fake.gen_cmds == 0);
    (void) se050_exchange_once(&t, (const uint8_t[]){0x80, 0x04, 0x00, 0x2A, 0x00}, 5, &dl, &sw);
    check("keys: ... and DeleteAll, which is on no list", fake.forbidden == 3 && fake.nids == 4);
    fake.forbidden = 0;    /* sent on purpose */
    fake.unknown_apdus = 0; /* and unknown to the model on purpose */
    se050_forget_answer(&t);
  }

  /* the life of a key, in the clear */
  start_keys();
  r = se050_check_object_exists(&t, KEY_ID, &result, &sw);
  check("keys: before, the object does not exist", r == SE050_T1_OK && result == SE050_RESULT_FAILURE);
  r = se050_p256_generate(&t, KEY_ID, &sw);
  check("keys: generate", r == SE050_T1_OK && sw == 0x9000 && fake.gen_cmds == 1);
  check("... with the command's bytes on the bus", fake.last_apdu_len == 14 && !memcmp(fake.last_apdu, gen, 14));
  r = se050_check_object_exists(&t, KEY_ID, &result, &sw);
  check("... the object exists", r == SE050_T1_OK && result == SE050_RESULT_SUCCESS);
  r = se050_read_type(&t, KEY_ID, &ty, &tr, &sw);
  check("... and is a persistent EC key pair", r == SE050_T1_OK && ty == 0x29 && tr == SE050_PERSISTENT);
  r = se050_p256_public_key(&t, KEY_ID, pub, &sw);
  check("keys: the public key is 65 bytes beginning with 04h", r == SE050_T1_OK && pub[0] == 0x04);
  r = se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  check("keys: sign gives a signature", r == SE050_T1_OK && n == 70 && sig[0] == 0x30 && fake.sign_cmds == 1);
  check("... with the command's bytes on the bus",
        fake.last_apdu_len == 48 && !memcmp(fake.last_apdu, sign_head, 16) && !memcmp(fake.last_apdu + 16, digest, 32));
  check("... and the answer buffer zeroed afterwards", all_zero(answer_buf, sizeof(answer_buf)));
  r = se050_p256_verify(&t, KEY_ID, digest, sig, n, &result, &sw);
  check("keys: verify says the signature is good", r == SE050_T1_OK && result == SE050_RESULT_SUCCESS && fake.verify_cmds == 1);
  check("... with the command's bytes on the bus",
        fake.last_apdu_len == 120 && !memcmp(fake.last_apdu, verify_head, 16) && !memcmp(fake.last_apdu + 50, sig, 70));
  digest[5] ^= 1;
  r = se050_p256_verify(&t, KEY_ID, digest, sig, n, &result, &sw);
  check("keys: verify over another digest says it is not", r == SE050_T1_OK && result == SE050_RESULT_FAILURE);
  digest[5] ^= 1;
  sig[40] ^= 1;
  r = se050_p256_verify(&t, KEY_ID, digest, sig, n, &result, &sw);
  check("keys: verify of a changed signature says it is not", r == SE050_T1_OK && result == SE050_RESULT_FAILURE);
  sig[40] ^= 1;
  r = se050_p256_ecdh(&t, KEY_ID, peer, secret, &sw);
  check("keys: ECDH gives 32 bytes", r == SE050_T1_OK && fake.ecdh_cmds == 1 && !all_zero(secret, 32));
  check("... with the command's bytes on the bus",
        fake.last_apdu_len == 82 && !memcmp(fake.last_apdu, ecdh_head, 15) && !memcmp(fake.last_apdu + 15, peer, 65));
  check("... and the secret zeroed in the answer buffer", all_zero(answer_buf, sizeof(answer_buf)));
  r = se050_delete_object(&t, KEY_ID, &sw);
  check("keys: delete", r == SE050_T1_OK && sw == 0x9000 && fake.delete_cmds == 1);
  check("... with the command's bytes on the bus", fake.last_apdu_len == 11 && !memcmp(fake.last_apdu, del, 11));
  r = se050_check_object_exists(&t, KEY_ID, &result, &sw);
  check("... the object is gone", r == SE050_T1_OK && result == SE050_RESULT_FAILURE && fake.nids == 4);
  r = se050_p256_sign(&t, KEY_ID, digest, sig2, sizeof(sig2), &n2, &sw);
  check("keys: sign with a key that is not there: the chip's status word", r == SE050_ERR_SW && sw == 0x6985 && n2 == 0);
  r = se050_delete_object(&t, KEY_ID, &sw);
  check("keys: delete of an object that is not there: the chip's status word", r == SE050_ERR_SW && sw == 0x6985);
  check("... nothing in all of this was outside the list of what may reach the chip", fake.forbidden == 0);
  check("... and the objects the chip came with are untouched",
        fake.ids[0] == 0x7FFF0201 && fake.ids[1] == 0x7FFF0206 && fake.ids[2] == 0x7FFF3001 && fake.ids[3] == 0x10203040);

  /* a new pair differs; another key signs differently */
  start_keys();
  se050_p256_generate(&t, KEY_ID, &sw);
  se050_p256_generate(&t, KEY_ID + 1, &sw);
  se050_p256_public_key(&t, KEY_ID, pub, &sw);
  se050_p256_public_key(&t, KEY_ID + 1, pub2, &sw);
  se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  se050_p256_sign(&t, KEY_ID + 1, digest, sig2, sizeof(sig2), &n2, &sw);
  check("keys: two pairs have different public keys and signatures", memcmp(pub, pub2, 65) && memcmp(sig, sig2, 70));
  r = se050_p256_verify(&t, KEY_ID + 1, digest, sig, n, &result, &sw);
  check("keys: one pair's signature does not verify with the other", r == SE050_T1_OK && result == SE050_RESULT_FAILURE);
  se050_p256_ecdh(&t, KEY_ID, peer, secret, &sw);
  se050_p256_ecdh(&t, KEY_ID + 1, peer, secret2, &sw);
  check("keys: and they agree on different secrets with the same other side", memcmp(secret, secret2, 32));
  r = se050_p256_generate(&t, 0x10203040, &sw);
  check("keys: generate over an object that is not a key pair: the chip's status word", r == SE050_ERR_SW && sw == 0x6986);

  /* at most once: the command is never put on the bus a second time */
  start_keys();
  fake.r_instead = 1;
  fake.r_instead_pcb = 0x81; /* the chip asks for the command again */
  r = se050_p256_generate(&t, KEY_ID, &sw);
  check("keys: generate, and the chip asks for the block again: sent once, SE050_T1_ERR_UNKNOWN",
        r == SE050_T1_ERR_UNKNOWN && t.cause == SE050_T1_ERR_CRC && fake.i_blocks_in == 1 && fake.gen_cmds == 0);
  start_keys();
  fake.corrupt_answer = 200; /* the chip ran it; its answer never arrives whole */
  r = se050_p256_generate(&t, KEY_ID, &sw);
  check("keys: generate, and the answer is lost: SE050_T1_ERR_UNKNOWN, the command sent once, and it did run",
        r == SE050_T1_ERR_UNKNOWN && fake.gen_cmds == 1 && fake.i_blocks_in == 1);
  fake.corrupt_answer = 0;
  fake.corrupt_out = 0;
  se050_t1_resync(&t);
  r = se050_check_object_exists(&t, KEY_ID, &result, &sw);
  check("... which reading the chip's state afterwards shows", r == SE050_T1_OK && result == SE050_RESULT_SUCCESS);
  start_keys();
  se050_p256_generate(&t, KEY_ID, &sw);
  fake.r_instead = 1;
  fake.r_instead_pcb = (uint8_t) (0x81 | (t.ns ? 0x10 : 0));
  writes = fake.i_blocks_in;
  r = se050_delete_object(&t, KEY_ID, &sw);
  check("keys: delete, and the chip asks again: sent once, SE050_T1_ERR_UNKNOWN",
        r == SE050_T1_ERR_UNKNOWN && fake.i_blocks_in == writes + 1 && fake.delete_cmds == 0);
  start_keys();
  se050_p256_generate(&t, KEY_ID, &sw);
  fake.r_instead = 1;
  fake.r_instead_pcb = (uint8_t) (0x81 | (t.ns ? 0x10 : 0));
  writes = fake.i_blocks_in;
  r = se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  check("keys: sign, and the chip asks again: sent once, SE050_T1_ERR_UNKNOWN, no signature",
        r == SE050_T1_ERR_UNKNOWN && fake.i_blocks_in == writes + 1 && fake.sign_cmds == 0 && n == 0);

  /* answers of another form */
  start_keys();
  fake.extra_data = true;
  r = se050_p256_generate(&t, KEY_ID, &sw);
  check("keys: generate answered with data before the status word is refused", r == SE050_ERR_FORMAT && sw == 0x9000);
  fake.extra_data = false;
  fake.pub_first = 0x03;
  r = se050_p256_public_key(&t, KEY_ID, pub, &sw);
  check("keys: a public key that does not begin with 04h is refused", r == SE050_ERR_FORMAT);
  r = se050_p256_public_key(&t, SE050_ID_UNIQUE_ID, pub, &sw);
  check("keys: an object of another length is not a public key", r == SE050_ERR_FORMAT);
  fake.sig_len = 100;
  r = se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  check("keys: a signature longer than the room for it is an overflow, nothing copied", r == SE050_T1_ERR_OVERFLOW && n == 0);
  fake.sig_len = 0;
  fake.secret_len = 31;
  memset(secret, 0, sizeof(secret));
  r = se050_p256_ecdh(&t, KEY_ID, peer, secret, &sw);
  check("keys: a shared secret of 31 bytes is refused, and not kept", r == SE050_ERR_FORMAT && all_zero(secret, 32) &&
                                                                       all_zero(answer_buf, sizeof(answer_buf)) &&
                                                                       (se050_last_answer(&t, &len), len == 0));
  fake.secret_len = 0;
  writes = fake.writes;
  peer[0] = 0x02;
  r = se050_p256_ecdh(&t, KEY_ID, peer, secret, &sw);
  peer[0] = 0x04;
  check("keys: ECDH refuses a public key that does not begin with 04h, and verify a signature of 7 or 73 bytes; nothing sent",
        r == SE050_T1_ERR_ARG && se050_p256_verify(&t, KEY_ID, digest, sig, 7, &result, &sw) == SE050_T1_ERR_ARG &&
            se050_p256_verify(&t, KEY_ID, digest, sig, 73, &result, &sw) == SE050_T1_ERR_ARG && fake.writes == writes);
  {
    static const uint8_t two[] = {0x41, 0x02, 0x01, 0x01, 0x90, 0x00};

    se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
    fake.raw_answer = two;
    fake.raw_answer_len = sizeof(two);
    r = se050_p256_verify(&t, KEY_ID, digest, sig, n, &result, &sw);
    check("keys: a verify result of two bytes is refused, and is not a good signature", r == SE050_ERR_FORMAT && result == 0);
  }

  /* through a Platform SCP03 channel */
  start_keys();
  check("keys: a channel opens", scp_open() == SE050_T1_OK);
  r = se050_p256_generate(&t, KEY_ID, &sw);
  check("keys: generate through the channel", r == SE050_T1_OK && fake.gen_cmds == 1 && fake.scp_plain_len == 14 &&
                                               !memcmp(fake.scp_plain, gen, 14));
  r = se050_p256_public_key(&t, KEY_ID, pub, &sw);
  check("keys: the public key through the channel", r == SE050_T1_OK && pub[0] == 0x04);
  r = se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  check("keys: sign through the channel", r == SE050_T1_OK && n == 70 && fake.scp_plain_len == 48 &&
                                           !memcmp(fake.scp_plain, sign_head, 16));
  r = se050_p256_verify(&t, KEY_ID, digest, sig, n, &result, &sw);
  check("keys: verify through the channel", r == SE050_T1_OK && result == SE050_RESULT_SUCCESS && fake.scp_plain_len == 120);
  r = se050_p256_ecdh(&t, KEY_ID, peer, secret, &sw);
  check("keys: ECDH through the channel", r == SE050_T1_OK && fake.scp_plain_len == 82 && !memcmp(fake.scp_plain, ecdh_head, 15));
  r = se050_delete_object(&t, KEY_ID, &sw);
  check("keys: delete through the channel", r == SE050_T1_OK && fake.delete_cmds == 1 && fake.scp_plain_len == 11 &&
                                             !memcmp(fake.scp_plain, del, 11));
  check("... six commands in the channel, each MAC good, the channel open, nothing forbidden",
        fake.scp_wrapped == 6 && fake.scp_mac_fails == 0 && scp.open && fake.forbidden == 0);
  r = se050_p256_generate(&t, KEY_ID, &sw);
  check("keys: a pair again, in the channel", r == SE050_T1_OK);
  fake.r_instead = 1;
  fake.r_instead_pcb = (uint8_t) (0x81 | (t.ns ? 0x10 : 0));
  writes = fake.i_blocks_in;
  r = se050_delete_object(&t, KEY_ID, &sw);
  check("keys: delete in the channel, and the chip asks again: sent once, SE050_T1_ERR_UNKNOWN, the channel closed",
        r == SE050_T1_ERR_UNKNOWN && fake.i_blocks_in == writes + 1 && fake.delete_cmds == 1 && !scp.open);
  r = se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  check("... and nothing more is sent, in the clear or otherwise", r == SE050_ERR_SCP03_CLOSED && fake.i_blocks_in == writes + 1);
  se050_scp03_close(&t, &scp);
}

/* ---- policies: the rules a key pair is made with ---------------------- */

/* A key that guards: key agreement, its public key read, deleted. */
static const struct se050_policy_rule policy_guard[] = {
    {SE050_USER_ANY, SE050_ALLOW_KA | SE050_ALLOW_READ | SE050_ALLOW_DELETE}};
static const uint8_t policy_guard_bytes[9] = {0x08, 0x00, 0x00, 0x00, 0x00, 0x04, 0x24, 0x00, 0x00};
static const uint8_t policy_guard_cmd[25] = {0x80, 0x01, 0x61, 0x00, 0x14, 0x11, 0x09, 0x08, 0x00, 0x00, 0x00, 0x00, 0x04,
                                             0x24, 0x00, 0x00, 0x41, 0x04, 0x00, 0xC0, 0xFF, 0xEE, 0x42, 0x01, 0x03};

/* A digest, another side's public key and a signature's worth of bytes, made up. */
static void policy_inputs(uint8_t digest[32], uint8_t peer[65], uint8_t sig[SE050_P256_SIGNATURE_MAX]) {
  for (size_t i = 0; i < 32; i++) digest[i] = (uint8_t) (0xD0 + i);
  peer[0] = 0x04;
  for (size_t i = 1; i < 65; i++) peer[i] = (uint8_t) (0x11 * i);
  for (size_t i = 0; i < 70; i++) sig[i] = (uint8_t) (0x30 + i);
}

/* The bytes of a policy set and of the command, and the sets that are refused. */
static void test_policy_bytes(void) {
  struct se050_policy_rule rules[SE050_POLICY_RULES_MAX + 1];
  uint8_t pol[SE050_POLICY_MAX + 9];
  uint8_t cmd[SE050_CMD_P256_GENERATE_POLICY_MAX + 9];
  size_t n;
  int ok;
  int r;

  /* the bytes of a policy set */
  rules[0] = (struct se050_policy_rule){SE050_USER_ANY, SE050_ALLOW_DELETE};
  r = se050_policy_encode(rules, 1, SE050_RULES_P256, pol, &n);
  check("policy: all other users may delete is 08 00000000 00040000, as [NK]'s own test has it",
        r == SE050_T1_OK && n == 9 && !memcmp(pol, ((const uint8_t[]){0x08, 0, 0, 0, 0, 0x00, 0x04, 0x00, 0x00}), 9));
  r = se050_policy_encode(policy_guard, 1, SE050_RULES_P256, pol, &n);
  check("policy: key agreement, read and delete for all other users is 08 00000000 04240000",
        r == SE050_T1_OK && n == 9 && !memcmp(pol, policy_guard_bytes, 9));
  rules[0] = (struct se050_policy_rule){0x7B000001, SE050_ALLOW_SIGN | SE050_ALLOW_VERIFY};
  rules[1] = (struct se050_policy_rule){SE050_USER_ANY, SE050_ALLOW_DELETE | SE050_ALLOW_GEN | SE050_ALLOW_WRITE};
  r = se050_policy_encode(rules, 2, SE050_RULES_P256, pol, &n);
  check("policy: two rules, in the caller's order: 08 7B000001 18000000 08 00000000 001C0000",
        r == SE050_T1_OK && n == 18 &&
            !memcmp(pol, ((const uint8_t[]){0x08, 0x7B, 0, 0, 0x01, 0x18, 0, 0, 0, 0x08, 0, 0, 0, 0, 0x00, 0x1C, 0, 0}), 18));
  check("policy: the rules with a name are exactly 1C3C0000h", SE050_RULES_P256 == 0x1C3C0000u);

  /* what is refused: nothing that could not be undone */
  rules[0] = (struct se050_policy_rule){SE050_USER_ANY, SE050_ALLOW_KA | SE050_ALLOW_SIGN};
  r = se050_policy_encode(rules, 1, SE050_RULES_P256, pol, &n);
  check("policy: a set in which all other users may not delete is refused", r == SE050_T1_ERR_ARG && n == 0);
  rules[0] = (struct se050_policy_rule){0x7B000001, SE050_ALLOW_KA | SE050_ALLOW_DELETE};
  r = se050_policy_encode(rules, 1, SE050_RULES_P256, pol, &n);
  check("policy: ... and one with no rule for all other users, even if a user may delete", r == SE050_T1_ERR_ARG);
  ok = 1;
  for (unsigned bit = 0; bit < 32; bit++) {
    uint32_t b = (uint32_t) 1 << bit;

    rules[0] = (struct se050_policy_rule){SE050_USER_ANY, SE050_ALLOW_DELETE | b};
    r = se050_policy_encode(rules, 1, 0xFFFFFFFFu, pol, &n);
    ok &= (b & 0x1C3C0000u) ? r == SE050_T1_OK : r == SE050_T1_ERR_ARG;
    rules[0] = (struct se050_policy_rule){0x7B000001, b};
    rules[1] = (struct se050_policy_rule){SE050_USER_ANY, SE050_ALLOW_DELETE};
    r = se050_policy_encode(rules, 2, 0xFFFFFFFFu, pol, &n);
    ok &= (b & 0x1C3C0000u) ? r == SE050_T1_OK : r == SE050_T1_ERR_ARG;
  }
  check("policy: of the 32 access rules only the seven named are taken, for any user, whatever the class is said to have: "
        "not FORBID_ALL, REQUIRE_SM or REQUIRE_PCR_VALUE",
        ok);
  rules[0] = (struct se050_policy_rule){SE050_USER_ANY, SE050_ALLOW_DELETE | SE050_ALLOW_SIGN};
  check("policy: a rule outside what the caller says the class has is refused",
        se050_policy_encode(rules, 1, SE050_ALLOW_DELETE | SE050_ALLOW_KA, pol, &n) == SE050_T1_ERR_ARG);
  rules[1] = (struct se050_policy_rule){SE050_USER_ANY, SE050_ALLOW_DELETE};
  ok = se050_policy_encode(rules, 2, SE050_RULES_P256, pol, &n) == SE050_T1_ERR_ARG;
  rules[0].user = 0x7B000001;
  rules[2] = (struct se050_policy_rule){0x7B000001, SE050_ALLOW_KA};
  ok &= se050_policy_encode(rules, 3, SE050_RULES_P256, pol, &n) == SE050_T1_ERR_ARG;
  check("policy: two rules for one user are refused, all other users included", ok);
  rules[0] = (struct se050_policy_rule){0x7B000001, 0};
  check("policy: a rule that allows nothing is refused", se050_policy_encode(rules, 2, SE050_RULES_P256, pol, &n) == SE050_T1_ERR_ARG);
  for (size_t i = 0; i < SE050_POLICY_RULES_MAX + 1; i++) rules[i] = (struct se050_policy_rule){(uint32_t) i, SE050_ALLOW_DELETE};
  memset(pol, 0xEE, sizeof(pol));
  check("policy: four rules are taken and fill 36 bytes, five are refused, and so are none and no list",
        se050_policy_encode(rules, 4, SE050_RULES_P256, pol, &n) == SE050_T1_OK && n == 36 && pol[36] == 0xEE &&
            se050_policy_encode(rules, 5, SE050_RULES_P256, pol, &n) == SE050_T1_ERR_ARG &&
            se050_policy_encode(rules, 0, SE050_RULES_P256, pol, &n) == SE050_T1_ERR_ARG &&
            se050_policy_encode(NULL, 1, SE050_RULES_P256, pol, &n) == SE050_T1_ERR_ARG);

  /* the bytes of the command */
  memset(cmd, 0xEE, sizeof(cmd));
  n = se050_cmd_p256_generate_policy(KEY_ID, policy_guard_bytes, 9, cmd);
  check("policy: WriteECKey with it is exactly 80 01 61 00 14 11 09 <policy set> 41 04 00 C0 FF EE 42 01 03",
        n == 25 && !memcmp(cmd, policy_guard_cmd, 25) && cmd[25] == 0xEE);
  se050_policy_encode(rules, 4, SE050_RULES_P256, pol, &n);
  n = se050_cmd_p256_generate_policy(KEY_ID, pol, 36, cmd);
  check("policy: with four rules the command is 52 bytes, Lc 2Fh, and stays in its array",
        n == 52 && n == SE050_CMD_P256_GENERATE_POLICY_MAX && cmd[4] == 0x2F && cmd[6] == 36 && cmd[43] == 0x41 && cmd[52] == 0xEE);

  memset(cmd, 0xEE, sizeof(cmd));
  check("policy: a set longer than 36 bytes, or none where one is named, gives no command and writes nothing",
        se050_cmd_p256_generate_policy(KEY_ID, pol, 37, cmd) == 0 && se050_cmd_p256_generate_policy(KEY_ID, pol, 45, cmd) == 0 &&
            se050_cmd_p256_generate_policy(KEY_ID, NULL, 9, cmd) == 0 && cmd[0] == 0xEE && cmd[52] == 0xEE);

}

/* What is not sent, by the library's rule and by the model's own. */
static void test_policy_refused(void) {
  static const uint32_t not_users[] = {0x00000000, 0x7C000000, 0x7FFF0201, 0xF0000100, 0xFFFFFFFF};
  struct se050_policy_rule rules[1];
  uint8_t cmd[SE050_CMD_P256_GENERATE_POLICY_MAX];
  size_t n;
  uint16_t sw;
  unsigned writes;
  int ok;
  int r;

  /* the model lets a good set through only when the test says so */
  start_keys();
  r = se050_p256_generate_with_policy(&t, KEY_ID, policy_guard, 1, &sw);
  check("policy: without the model's `unverified`, generating with a set counts as a command that may not reach the chip",
        r == SE050_T1_OK && fake.forbidden == 1);
  fake.forbidden = 0; /* counted on purpose */

  /* nothing is sent for a refused set or identifier */
  start_unverified();
  writes = fake.writes;
  rules[0] = (struct se050_policy_rule){SE050_USER_ANY, SE050_ALLOW_KA};
  r = se050_p256_generate_with_policy(&t, KEY_ID, rules, 1, &sw);
  ok = r == SE050_T1_ERR_ARG;
  for (size_t i = 0; i < sizeof(not_users) / sizeof(not_users[0]); i++)
    ok &= se050_p256_generate_with_policy(&t, not_users[i], policy_guard, 1, &sw) == SE050_T1_ERR_ARG;
  ok &= se050_p256_generate_with_policy(&t, KEY_ID, policy_guard, 0, &sw) == SE050_T1_ERR_ARG;
  check("policy: generating with a refused set, with no set, or outside the user range sends nothing", ok && fake.writes == writes);
  {
    /* the model's own list, written apart: the same sets may not reach a real chip */
    static const uint8_t bad[][9] = {
        {0x08, 0, 0, 0, 0, 0x04, 0x00, 0x00, 0x00},       /* all other users may not delete */
        {0x08, 0, 0, 0, 0, 0x04, 0x06, 0x00, 0x00},       /* REQUIRE_SM */
        {0x08, 0, 0, 0, 0, 0x20, 0x04, 0x00, 0x00},       /* FORBID_ALL */
        {0x08, 0, 0, 0, 0, 0x04, 0x05, 0x00, 0x00},       /* REQUIRE_PCR_VALUE */
        {0x08, 0x7B, 0, 0, 1, 0x04, 0x04, 0x00, 0x00},    /* no rule for all other users */
        {0x09, 0, 0, 0, 0, 0x04, 0x04, 0x00, 0x00},       /* a policy of another length */
    };
    size_t dl;

    ok = 1;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
      n = se050_cmd_p256_generate_policy(KEY_ID, bad[i], 9, cmd);
      (void) se050_exchange_once(&t, cmd, n, &dl, &sw);
      ok &= fake.forbidden == i + 1;
    }
    check("policy: the model counts each set this library refuses as one that may not reach the chip, and makes no key",
          ok && fake.policy_cmds == 0 && fake.gen_cmds == 0 && fake.nkeys == 0);
    fake.forbidden = 0;     /* sent on purpose */
    fake.unknown_apdus = 0; /* and unknown to the model on purpose */
    se050_forget_answer(&t);
  }

}

/* The life of a pair made with a policy set, in the clear. */
static void test_policy_life(void) {
  struct se050_policy_rule rules[2];
  struct se050_attributes attr;
  uint8_t digest[32];
  uint8_t sig[SE050_P256_SIGNATURE_MAX];
  uint8_t pub[65];
  uint8_t peer[65];
  uint8_t secret[32];
  uint8_t a[64];
  uint8_t result;
  size_t n;
  size_t len;
  uint16_t sw;
  int r;

  policy_inputs(digest, peer, sig);
  /* a key that guards: key agreement, its public key read, deleted; nothing else */
  start_unverified();
  r = se050_p256_generate_with_policy(&t, KEY_ID, policy_guard, 1, &sw);
  check("policy: a pair is generated with the set", r == SE050_T1_OK && sw == 0x9000 && fake.policy_cmds == 1 && fake.nkeys == 1);
  check("... with the command's bytes on the bus", fake.last_apdu_len == 25 && !memcmp(fake.last_apdu, policy_guard_cmd, 25));
  check("... and the answer buffer is zeroed", all_zero(answer_buf, sizeof(answer_buf)));
  r = se050_read_attributes(&t, KEY_ID, a, sizeof(a), &len, &sw);
  check("policy: the attributes then hold the set as it was sent (the model's layout)",
        r == SE050_T1_OK && se050_parse_attributes(a, len, &attr) == SE050_T1_OK && attr.id == KEY_ID && attr.type == 0x29 &&
            attr.policy_len == 9 && !memcmp(attr.policy, policy_guard_bytes, 9) && attr.origin == 0x02);
  r = se050_p256_ecdh(&t, KEY_ID, peer, secret, &sw);
  check("policy: key agreement is allowed", r == SE050_T1_OK && sw == 0x9000);
  r = se050_p256_public_key(&t, KEY_ID, pub, &sw);
  check("policy: ... and reading the public key", r == SE050_T1_OK && pub[0] == 0x04);
  n = 99;
  r = se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  check("policy: signing is not: the chip's status word, no signature", r == SE050_ERR_SW && sw == 0x6986 && n == 0);
  r = se050_p256_verify(&t, KEY_ID, digest, sig, 70, &result, &sw);
  check("policy: ... nor verifying", r == SE050_ERR_SW && sw == 0x6986 && result == 0);
  r = se050_p256_generate(&t, KEY_ID, &sw);
  check("policy: ... nor generating the pair again in place", r == SE050_ERR_SW && sw == 0x6986 && fake.key_gen[0] == 1);
  r = se050_p256_generate_with_policy(&t, KEY_ID, policy_guard, 1, &sw);
  check("policy: a policy for an object that exists is refused by the chip, and the pair stays as it was",
        r == SE050_ERR_SW && sw == 0x6985 && fake.key_gen[0] == 1 && fake.key_policy_len[0] == 9);
  r = se050_delete_object(&t, KEY_ID, &sw);
  check("policy: and the pair can be deleted", r == SE050_T1_OK && fake.nkeys == 0 && fake.nids == 4);
  check("... nothing forbidden was sent", fake.forbidden == 0);

  /* without ALLOW_READ, and a rule for a user of a session that nobody opens */
  start_unverified();
  rules[0] = (struct se050_policy_rule){0x7B000001, SE050_ALLOW_SIGN | SE050_ALLOW_READ};
  rules[1] = (struct se050_policy_rule){SE050_USER_ANY, SE050_ALLOW_DELETE};
  r = se050_p256_generate_with_policy(&t, KEY_ID, rules, 2, &sw);
  check("policy: a pair only a named user may sign with", r == SE050_T1_OK && fake.last_apdu_len == 34 && fake.last_apdu[4] == 0x1D);
  r = se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  check("policy: outside a session nobody signs with it", r == SE050_ERR_SW && sw == 0x6986);
  r = se050_p256_public_key(&t, KEY_ID, pub, &sw);
  check("policy: ... or reads its public key", r == SE050_ERR_SW && sw == 0x6986);
  r = se050_p256_ecdh(&t, KEY_ID, peer, secret, &sw);
  check("policy: ... or agrees on a secret, and none is given", r == SE050_ERR_SW && sw == 0x6986);
  r = se050_delete_object(&t, KEY_ID, &sw);
  check("policy: but anyone can delete it", r == SE050_T1_OK && fake.nkeys == 0);
  r = se050_p256_generate(&t, KEY_ID, &sw);
  if (r == SE050_T1_OK) r = se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  check("policy: a pair made anew with no set has the default: everything allowed", r == SE050_T1_OK && n == 70);

}

/* At most once, an answer of another form, and through a channel. */
static void test_policy_transport(void) {
  uint8_t digest[32];
  uint8_t sig[SE050_P256_SIGNATURE_MAX];
  uint8_t peer[65];
  size_t n;
  uint16_t sw;
  unsigned writes;
  int r;

  policy_inputs(digest, peer, sig);
  /* at most once */
  start_unverified();
  fake.r_instead = 1;
  fake.r_instead_pcb = (uint8_t) (0x81 | (t.ns ? 0x10 : 0));
  writes = fake.i_blocks_in;
  r = se050_p256_generate_with_policy(&t, KEY_ID, policy_guard, 1, &sw);
  check("policy: generate, and the chip asks again: sent once, SE050_T1_ERR_UNKNOWN",
        r == SE050_T1_ERR_UNKNOWN && fake.i_blocks_in == writes + 1 && fake.policy_cmds == 0);
  start_unverified();
  fake.extra_data = true;
  r = se050_p256_generate_with_policy(&t, KEY_ID, policy_guard, 1, &sw);
  check("policy: generate answered with data before the status word is refused", r == SE050_ERR_FORMAT && sw == 0x9000);

  /* through a Platform SCP03 channel */
  start_unverified();
  check("policy: a channel opens", scp_open() == SE050_T1_OK);
  r = se050_p256_generate_with_policy(&t, KEY_ID, policy_guard, 1, &sw);
  check("policy: generate through the channel", r == SE050_T1_OK && fake.policy_cmds == 1 && fake.scp_plain_len == 25 &&
                                                 !memcmp(fake.scp_plain, policy_guard_cmd, 25));
  r = se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  check("policy: the refusal comes through the channel as a status word, and the channel stays open",
        r == SE050_ERR_SW && sw == 0x6986 && scp.open);
  r = se050_delete_object(&t, KEY_ID, &sw);
  check("policy: delete through the channel; nothing forbidden", r == SE050_T1_OK && fake.nkeys == 0 && fake.forbidden == 0);
  se050_scp03_close(&t, &scp);
}

static void test_policies(void) {
  test_policy_bytes();
  test_policy_refused();
  test_policy_life();
  test_policy_transport();
}

/* ---- sessions opened with a UserID ------------------------------------- */

#define PIN_ID 0x00C0FFE0u
static const uint8_t pin[6] = {'1', '2', '3', '4', '5', '6'};
/* WriteUserID for PIN_ID with that value, written here by hand */
static const uint8_t pin_create_cmd[30] = {0x80, 0x41, 0x07, 0x00, 0x19, 0x11, 0x09, 0x08, 0x00, 0x00,
                                           0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x41, 0x04, 0x00, 0xC0,
                                           0xFF, 0xE0, 0x42, 0x06, '1',  '2',  '3',  '4',  '5',  '6'};
/* A key only the session's user may use; anyone may delete it. */
static const struct se050_policy_rule policy_pin[] = {{SE050_USER_ANY, SE050_ALLOW_DELETE},
                                                      {PIN_ID, SE050_ALLOW_KA | SE050_ALLOW_READ}};

static struct se050_session session;

/* The last block the model took, without the three bytes before the
 * command and the two after: the command as it was on the bus. */
static const uint8_t *sent;
static size_t sent_len;
static void keep_sent(void *ctx, bool to_chip, const uint8_t *frame, size_t len) {
  static uint8_t copy[SE050_T1_FRAME_MAX];

  (void) ctx;
  if (!to_chip || len < 5 || (frame[1] & 0x80)) return;
  memcpy(copy, frame + 3, len - 5);
  sent = copy;
  sent_len = len - 5;
}

static void start_sessions(void) {
  start_unverified();
  t.trace = keep_sent;
  sent_len = 0;
}

/* The bytes of the commands, and of a command wrapped for a session. */
static void test_session_bytes(void) {
  static const struct se050_session s = {{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7}, PIN_ID};
  uint8_t cmd[SE050_CMD_USERID_CREATE_MAX + 4];
  uint8_t in[300];
  uint8_t out[300];
  size_t n;
  int r;

  memset(cmd, 0xEE, sizeof(cmd));
  n = se050_cmd_userid_create(PIN_ID, pin, sizeof(pin), cmd);
  check("session: WriteUserID is exactly 80 41 07 00 19, 11 09 08 00000000 00040000, 41 04 00 C0 FF E0, 42 06 and the value",
        n == 30 && !memcmp(cmd, pin_create_cmd, 30) && cmd[30] == 0xEE);
  memset(in, 0x5A, 16);
  n = se050_cmd_userid_create(PIN_ID, in, 16, cmd);
  check("session: with a value of 16 bytes it is 40 bytes and stays in its array",
        n == 40 && n == SE050_CMD_USERID_CREATE_MAX && cmd[4] == 35 && cmd[23] == 16 && cmd[40] == 0xEE);
  check("session: a value of 3 or 17 bytes, or none, makes no command",
        se050_cmd_userid_create(PIN_ID, pin, 3, cmd) == 0 && se050_cmd_userid_create(PIN_ID, in, 17, cmd) == 0 &&
            se050_cmd_userid_create(PIN_ID, NULL, 6, cmd) == 0);
  se050_cmd_session_create(PIN_ID, cmd);
  check("session: CreateSession is exactly 80 04 00 1B 06 41 04 00 C0 FF E0",
        !memcmp(cmd, ((const uint8_t[]){0x80, 0x04, 0x00, 0x1B, 0x06, 0x41, 0x04, 0x00, 0xC0, 0xFF, 0xE0}), 11));

  /* ProcessSessionCmd, as [P&T] se05x_Transform writes it */
  r = se050_session_wrap(&s, ((const uint8_t[]){0x80, 0x04, 0x00, 0x1C}), 4, out, sizeof(out), &n);
  check("session: CloseSession in a session is 80 05 00 00 10, 10 08 <session>, 41 04 80 04 00 1C",
        r == SE050_T1_OK && n == 21 &&
            !memcmp(out, ((const uint8_t[]){0x80, 0x05, 0x00, 0x00, 0x10, 0x10, 0x08, 0xA0, 0xA1, 0xA2, 0xA3,
                                            0xA4, 0xA5, 0xA6, 0xA7, 0x41, 0x04, 0x80, 0x04, 0x00, 0x1C}),
                    21));
  r = se050_session_wrap(&s, ((const uint8_t[]){0x80, 0x04, 0x00, 0x20, 0x00}), 5, out, sizeof(out), &n);
  check("session: a command with no data (GetVersion, 80 04 00 20 00) goes in as its four header bytes",
        r == SE050_T1_OK && n == 21 && out[4] == 0x10 && out[16] == 0x04 && !memcmp(out + 17, "\x80\x04\x00\x20", 4));
  se050_cmd_delete_object(KEY_ID, in);
  r = se050_session_wrap(&s, in, 11, out, sizeof(out), &n);
  check("session: a command with a one-byte Lc goes in whole: Lc 17h outside, 41 0B and the command",
        r == SE050_T1_OK && n == 28 && out[4] == 0x17 && out[15] == 0x41 && out[16] == 0x0B && !memcmp(out + 17, in, 11));
  memset(in, 0x04, 82);
  se050_cmd_p256_ecdh(KEY_ID, in + 100, in);
  r = se050_session_wrap(&s, in, 82, out, sizeof(out), &n);
  check("session: a command with an extended Lc and Le 00 00 (ECDH) goes in without its Le, under an extended Lc and "
        "Le 00 00 outside",
        r == SE050_T1_OK && n == 7 + 12 + 80 + 2 && out[4] == 0x00 && out[5] == 0x00 && out[6] == 92 && out[17] == 0x41 &&
            out[18] == 80 && !memcmp(out + 19, in, 80) && out[99] == 0x00 && out[100] == 0x00);
  {
    static const uint8_t select[22] = {0x00, 0xA4, 0x04, 0x00, 0x10};
    static const uint8_t odd[7] = {0x80, 0x04, 0x00, 0x22, 0x03, 0x41, 0x01}; /* Lc says three, two follow */
    int ok = se050_session_wrap(&s, select, sizeof(select), out, sizeof(out), &n) == SE050_T1_ERR_ARG && n == 0;

    ok &= se050_session_wrap(&s, odd, sizeof(odd), out, sizeof(out), &n) == SE050_T1_ERR_ARG;
    ok &= se050_session_wrap(&s, odd, 3, out, sizeof(out), &n) == SE050_T1_ERR_ARG;
    ok &= se050_session_wrap(NULL, odd, 4, out, sizeof(out), &n) == SE050_T1_ERR_ARG;
    se050_cmd_delete_object(KEY_ID, in);
    ok &= se050_session_wrap(&s, in, 11, out, 27, &n) == SE050_T1_ERR_ARG; /* one byte short */
    in[4] = 0xF0; /* a command of 245 bytes: more than one byte of Lc outside takes */
    ok &= se050_session_wrap(&s, in, 245, out, sizeof(out), &n) == SE050_T1_ERR_ARG;
    check("session: SELECT, a command whose length does not fit its Lc, one too long, and a buffer too small are not wrapped", ok);
  }
}

/* What is refused with nothing sent, and what the model's own list holds. */
static void test_session_refused(void) {
  static const uint32_t not_users[] = {0x00000000, 0x7C000000, 0x7FFF0200, 0x7FFF0205, 0xF0000100, 0xFFFFFFFF};
  size_t dl;
  uint16_t sw;
  unsigned writes;
  int ok;
  int r;

  start_keys();
  r = se050_userid_create(&t, PIN_ID, pin, sizeof(pin), &sw);
  check("session: without the model's `unverified`, WriteUserID counts as a command that may not reach the chip",
        r == SE050_T1_OK && fake.forbidden == 1);
  fake.forbidden = 0; /* counted on purpose */

  start_sessions();
  writes = fake.writes;
  ok = 1;
  for (size_t i = 0; i < sizeof(not_users) / sizeof(not_users[0]); i++) {
    ok &= se050_userid_create(&t, not_users[i], pin, sizeof(pin), &sw) == SE050_T1_ERR_ARG;
    ok &= se050_session_open(&t, &session, not_users[i], pin, sizeof(pin), &sw) == SE050_T1_ERR_ARG;
  }
  check("session: a UserID outside the user range is not written, and no session is created with one: not with the "
        "applet's own authentication objects (7FFF0200h transport, 7FFF0205h factory reset)",
        ok && fake.writes == writes && !t.session);
  ok = se050_userid_create(&t, PIN_ID, pin, 3, &sw) == SE050_T1_ERR_ARG;
  ok &= se050_userid_create(&t, PIN_ID, answer_buf, 17, &sw) == SE050_T1_ERR_ARG;
  ok &= se050_userid_create(&t, PIN_ID, NULL, 6, &sw) == SE050_T1_ERR_ARG;
  ok &= se050_session_open(&t, &session, PIN_ID, pin, 3, &sw) == SE050_T1_ERR_ARG;
  ok &= se050_session_open(&t, &session, PIN_ID, NULL, 6, &sw) == SE050_T1_ERR_ARG;
  ok &= se050_session_open(&t, NULL, PIN_ID, pin, 6, &sw) == SE050_T1_ERR_ARG;
  ok &= se050_session_close(&t, &sw) == SE050_T1_ERR_ARG;
  se050_session_forget(&t);
  check("session: a value of the wrong length, no value, no session to fill and closing with none open send nothing",
        ok && fake.writes == writes);
  {
    /* the model's own list, written apart */
    static const uint8_t no_policy[19] = {0x80, 0x41, 0x07, 0x00, 0x0E, 0x41, 0x04, 0x00, 0xC0, 0xFF,
                                          0xE0, 0x42, 0x06, '1',  '2',  '3',  '4',  '5',  '6'};
    static const uint8_t reserved_session[11] = {0x80, 0x04, 0x00, 0x1B, 0x06, 0x41, 0x04, 0x7F, 0xFF, 0x02, 0x05};
    uint8_t c[40];

    (void) se050_exchange_once(&t, no_policy, sizeof(no_policy), &dl, &sw);
    ok = fake.forbidden == 1;
    memcpy(c, pin_create_cmd, 30);
    c[13] = 0x00; /* the policy without ALLOW_DELETE: READ alone */
    c[12] = 0x20;
    (void) se050_exchange_once(&t, c, 30, &dl, &sw);
    ok &= fake.forbidden == 2;
    memcpy(c, pin_create_cmd, 16); /* a maximum of attempts, tag 12h, after the policy */
    memcpy(c + 16, "\x12\x02\x00\x03", 4);
    memcpy(c + 20, pin_create_cmd + 16, 14);
    c[4] = 0x1D;
    (void) se050_exchange_once(&t, c, 34, &dl, &sw);
    ok &= fake.forbidden == 3;
    (void) se050_exchange_once(&t, reserved_session, sizeof(reserved_session), &dl, &sw);
    ok &= fake.forbidden == 4;
    check("session: the model counts a UserID with no policy, one nobody may delete, one with a maximum of attempts, and a "
          "session with the factory reset object as commands that may not reach the chip, and writes nothing",
          ok && fake.nuserids == 0 && fake.userid_cmds == 0 && fake.session_create_cmds == 0);
    fake.forbidden = 0;     /* sent on purpose */
    fake.unknown_apdus = 0; /* and unknown to the model on purpose */
    se050_forget_answer(&t);
  }
}

/* A UserID and a key only its session may use; outside a session the key is refused. */
static void session_life_objects(void) {
  uint8_t peer[65];
  uint8_t secret[32];
  uint8_t pub[65];
  uint8_t attr[64];
  uint8_t scratch[SE050_P256_SIGNATURE_MAX];
  struct se050_attributes a;
  size_t n;
  uint16_t sw;
  int r;

  policy_inputs(secret, peer, scratch);
  start_sessions();
  r = se050_userid_create(&t, PIN_ID, pin, sizeof(pin), &sw);
  check("session: WriteUserID: the model holds the UserID, and the bytes on the bus were the ones above",
        r == SE050_T1_OK && sw == 0x9000 && fake.nuserids == 1 && fake.userid_cmds == 1 && sent_len == 30 &&
            !memcmp(sent, pin_create_cmd, 30));
  check("session: the value is not left in the answer buffer or in the transport's last block",
        all_zero(answer_buf, sizeof(answer_buf)) && all_zero(t.last, sizeof(t.last)) && t.last_len == 0);
  r = se050_read_attributes(&t, PIN_ID, attr, sizeof(attr), &n, &sw);
  check("session: its attributes, as the model has them: type 0Ch, an authentication object, the policy as sent",
        r == SE050_T1_OK && se050_parse_attributes(attr, n, &a) == SE050_T1_OK && a.type == 0x0C && a.auth == 0x02 &&
            a.policy_len == 9 && !memcmp(a.policy, pin_create_cmd + 7, 9));
  r = se050_userid_create(&t, PIN_ID, pin, sizeof(pin), &sw);
  check("session: WriteUserID over it is refused by the model (6985) and changes nothing", r == SE050_ERR_SW && sw == 0x6985 &&
                                                                                          fake.nuserids == 1);
  r = se050_p256_generate_with_policy(&t, KEY_ID, policy_pin, 2, &sw);
  check("session: a key pair whose set names the UserID: all other users delete, the UserID agrees and reads",
        r == SE050_T1_OK && fake.nkeys == 1);

  /* outside a session */
  r = se050_p256_ecdh(&t, KEY_ID, peer, secret, &sw);
  check("session: outside a session, ECDH with that key is refused (6986)", r == SE050_ERR_SW && sw == 0x6986);
  r = se050_p256_public_key(&t, KEY_ID, pub, &sw);
  check("session: ... and so is reading its public key", r == SE050_ERR_SW && sw == 0x6986);
}

/* A wrong value, the right one, and what is refused while a session is attached. */
static void session_life_open(void) {
  uint8_t attr[64];
  struct se050_session second;
  size_t n;
  uint16_t sw;
  unsigned writes;
  int r;

  /* a wrong value */
  r = se050_session_open(&t, &session, PIN_ID, (const uint8_t *) "123457", 6, &sw);
  check("session: a wrong value: SE050_ERR_SW with 6985, no session attached, the session zeroed",
        r == SE050_ERR_SW && sw == 0x6985 && !t.session && all_zero((const uint8_t *) &session, sizeof(session)) &&
            fake.session_create_cmds == 1 && fake.session_verify_cmds == 1);
  check("session: ... and the value tried is not left in the transport's last block", all_zero(t.last, sizeof(t.last)));

  /* the right one */
  r = se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  check("session: the right value opens a session: attached, with the identifier the model gave",
        r == SE050_T1_OK && sw == 0x9000 && t.session == &session && session.user == PIN_ID &&
            !memcmp(session.id, fake.sessions[1].id, 8) && fake.sessions[1].state == 2);
  check("session: VerifySessionUserID went in the session: 80 05 00 00 19, 10 08 <session>, 41 0D, 80 04 00 2C 08 41 06 "
        "and the value",
        sent_len == 30 && !memcmp(sent, "\x80\x05\x00\x00\x19\x10\x08", 7) && !memcmp(sent + 7, session.id, 8) &&
            !memcmp(sent + 15, "\x41\x0D\x80\x04\x00\x2C\x08\x41\x06", 9) && !memcmp(sent + 24, pin, 6));
  writes = fake.writes;
  check("session: with one attached, another is not opened, a UserID is not written and SELECT is not sent",
        se050_session_open(&t, &second, PIN_ID, pin, sizeof(pin), &sw) == SE050_T1_ERR_ARG &&
            se050_userid_create(&t, PIN_ID + 1, pin, sizeof(pin), &sw) == SE050_T1_ERR_ARG &&
            se050_select(&t, attr, sizeof(attr), &n, &sw) == SE050_T1_ERR_ARG && fake.writes == writes);
  check("session: ... and a Platform SCP03 channel is not opened: nothing is sent, the session stays, no channel is attached",
        scp_open() == SE050_T1_ERR_ARG && fake.writes == writes && t.session == &session && !t.scp03);
}

/* The key in the session, and closing. */
static void session_life_use(void) {
  uint8_t digest[32];
  uint8_t peer[65];
  uint8_t sig[SE050_P256_SIGNATURE_MAX];
  uint8_t secret[32];
  uint8_t pub[65];
  uint8_t exists;
  size_t n;
  uint16_t sw;
  int r;

  policy_inputs(digest, peer, sig);
  /* in the session */
  r = se050_p256_ecdh(&t, KEY_ID, peer, secret, &sw);
  check("session: in the session, ECDH works, and went as ProcessSessionCmd with an extended Lc",
        r == SE050_T1_OK && fake.ecdh_cmds == 2 && fake.session_run == 1 && sent_len == 101 && sent[1] == 0x05 && sent[4] == 0x00);
  r = se050_p256_public_key(&t, KEY_ID, pub, &sw);
  check("session: ... and the public key can be read", r == SE050_T1_OK && pub[0] == 0x04);
  r = se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  check("session: signing, which the UserID's rule does not have, is refused (6986)", r == SE050_ERR_SW && sw == 0x6986);
  r = se050_delete_object(&t, KEY_ID, &sw);
  check("session: deleting is refused in the session: the UserID's own rule overrides the one for all other users",
        r == SE050_ERR_SW && sw == 0x6986 && fake.nkeys == 1);
  r = se050_check_object_exists(&t, KEY_ID, &exists, &sw);
  check("session: a command that only reads goes in the session too", r == SE050_T1_OK && exists == SE050_RESULT_SUCCESS &&
                                                                       fake.session_run == 5);
  {
    uint8_t rnd[8];

    r = se050_get_random(&t, rnd, sizeof(rnd), &sw);
    check("session: ... and GetRandom, with its extended Lc", r == SE050_T1_OK && fake.session_run == 6);
  }

  /* closing */
  r = se050_session_close(&t, &sw);
  check("session: CloseSession: sent in the session, the model's session gone, nothing attached, the session zeroed",
        r == SE050_T1_OK && fake.session_close_cmds == 1 && fake.sessions[1].state == 0 && !t.session &&
            all_zero((const uint8_t *) &session, sizeof(session)) && sent_len == 21);
  r = se050_p256_ecdh(&t, KEY_ID, peer, secret, &sw);
  check("session: after it, ECDH is refused again", r == SE050_ERR_SW && sw == 0x6986);
}

/* The chip's two places, selecting again, and taking everything away. */
static void session_life_places(void) {
  uint8_t attr[64];
  size_t n;
  uint16_t sw;
  int r;

  /* the session created by the wrong value is still in the model: one more fits, a third does not */
  r = se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  check("session: the model keeps a session that was created and not opened: the second place opens", r == SE050_T1_OK);
  se050_session_forget(&t);
  check("session: forgetting detaches and zeroes, and sends nothing", !t.session && all_zero((const uint8_t *) &session, sizeof(session)));
  r = se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  check("session: with both places taken CreateSession is refused by the model, and nothing is attached",
        r == SE050_ERR_SW && sw == 0x6985 && !t.session);
  r = se050_select(&t, attr, sizeof(attr), &n, &sw);
  check("session: selecting the applet again ends the model's sessions", r == SE050_T1_OK && fake.sessions[0].state == 0 &&
                                                                          fake.sessions[1].state == 0);
  r = se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  check("session: ... and one opens again", r == SE050_T1_OK && t.session == &session);

  /* everything can be taken away again, from outside a session */
  r = se050_session_close(&t, &sw);
  r |= se050_delete_object(&t, KEY_ID, &sw);
  check("session: the key is deleted outside the session, by the rule for all other users", r == SE050_T1_OK && fake.nkeys == 0);
  r = se050_delete_object(&t, PIN_ID, &sw);
  check("session: ... and so is the UserID: the model holds what it held before",
        r == SE050_T1_OK && fake.nuserids == 0 && fake.nids == 4);
  r = se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  check("session: with the UserID gone, CreateSession is refused", r == SE050_ERR_SW && !t.session);
  check("session: nothing in all this was outside the list of what may reach the chip", fake.forbidden == 0 && fake.unknown_apdus == 0);
}

/* The UserID deleted in its own session. */
static void session_life_own_delete(void) {
  uint8_t exists;
  uint16_t sw;
  int r;

  /* the UserID deleted in its own session: the session ends */
  start_sessions();
  r = se050_userid_create(&t, PIN_ID, pin, sizeof(pin), &sw);
  r |= se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  r |= se050_delete_object(&t, PIN_ID, &sw);
  check("session: the UserID deleted in its own session: allowed by its policy, and the model's session is gone",
        r == SE050_T1_OK && fake.nuserids == 0 && fake.sessions[0].state == 0);
  r = se050_check_object_exists(&t, PIN_ID, &exists, &sw);
  check("session: ... this side does not know: the next command is refused, until the session is forgotten",
        r == SE050_ERR_SW && sw == 0x6985);
  se050_session_forget(&t);
  r = se050_check_object_exists(&t, PIN_ID, &exists, &sw);
  check("session: ... and then the chip says the UserID is not there", r == SE050_T1_OK && exists == SE050_RESULT_FAILURE &&
                                                                        fake.forbidden == 0);
}

/* A UserID, a key only its session may use, and the session from open to close. */
static void test_session_life(void) {
  session_life_objects();
  session_life_open();
  session_life_use();
  session_life_places();
  session_life_own_delete();
}

/* At most once, answers of another form, and through Platform SCP03. */
static void test_session_transport(void) {
  uint8_t peer[65];
  uint8_t digest[32];
  uint8_t sig[SE050_P256_SIGNATURE_MAX];
  uint8_t secret[32];
  uint16_t sw;
  unsigned writes;
  int r;

  policy_inputs(digest, peer, sig);
  start_sessions();
  fake.r_instead = 1;
  fake.r_instead_pcb = (uint8_t) (0x81 | (t.ns ? 0x10 : 0));
  writes = fake.i_blocks_in;
  r = se050_userid_create(&t, PIN_ID, pin, sizeof(pin), &sw);
  check("session: WriteUserID, and the chip asks again: sent once, SE050_T1_ERR_UNKNOWN",
        r == SE050_T1_ERR_UNKNOWN && fake.i_blocks_in == writes + 1 && fake.userid_cmds == 0);

  start_sessions();
  (void) se050_userid_create(&t, PIN_ID, pin, sizeof(pin), &sw);
  fake.r_instead = 1;
  fake.r_instead_pcb = (uint8_t) (0x81 | (t.ns ? 0x10 : 0));
  writes = fake.i_blocks_in;
  r = se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  check("session: CreateSession, and the chip asks again: sent once, SE050_T1_ERR_UNKNOWN, nothing attached",
        r == SE050_T1_ERR_UNKNOWN && fake.i_blocks_in == writes + 1 && !t.session);

  start_sessions();
  (void) se050_userid_create(&t, PIN_ID, pin, sizeof(pin), &sw);
  fake.mute_before = fake.apdus + 2; /* CreateSession is taken, VerifySessionUserID is lost */
  r = se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  check("session: VerifySessionUserID lost on its way: SE050_T1_ERR_UNKNOWN, nothing attached, the session zeroed",
        r == SE050_T1_ERR_UNKNOWN && !t.session && all_zero((const uint8_t *) &session, sizeof(session)) &&
            fake.session_create_cmds == 1 && fake.session_verify_cmds == 0);

  start_sessions();
  (void) se050_userid_create(&t, PIN_ID, pin, sizeof(pin), &sw);
  fake.session_id_len = 7;
  r = se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  check("session: a session identifier of seven bytes is refused, and nothing is sent in a session",
        r == SE050_ERR_FORMAT && !t.session && fake.session_cmds == 0);
  se050_forget_answer(&t);
  fake.session_id_len = 0;
  fake.session_extra_data = true;
  r = se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  check("session: VerifySessionUserID answered with data before the status word is refused, and nothing is attached",
        r == SE050_ERR_FORMAT && sw == 0x9000 && !t.session);
  se050_forget_answer(&t);

  start_sessions();
  (void) se050_userid_create(&t, PIN_ID, pin, sizeof(pin), &sw);
  (void) se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  fake.mute_before = fake.apdus + 1;
  r = se050_session_close(&t, &sw);
  check("session: CloseSession lost on its way: SE050_T1_ERR_UNKNOWN, and the session is detached all the same",
        r == SE050_T1_ERR_UNKNOWN && !t.session && fake.sessions[0].state == 2);

  /* through a Platform SCP03 channel: the session inside it */
  start_sessions();
  check("session: a channel opens", scp_open() == SE050_T1_OK);
  r = se050_userid_create(&t, PIN_ID, pin, sizeof(pin), &sw);
  check("session: WriteUserID through the channel: the value is not on the bus in the clear",
        r == SE050_T1_OK && fake.scp_plain_len == 30 && !memcmp(fake.scp_plain, pin_create_cmd, 30) && sent[0] == 0x84);
  r = se050_p256_generate_with_policy(&t, KEY_ID, policy_pin, 2, &sw);
  r |= se050_session_open(&t, &session, PIN_ID, pin, sizeof(pin), &sw);
  check("session: a session opens inside the channel", r == SE050_T1_OK && t.session == &session && fake.sessions[0].state == 2 &&
                                                        fake.scp_plain[1] == 0x05);
  r = se050_p256_ecdh(&t, KEY_ID, peer, secret, &sw);
  check("session: ECDH in the session in the channel", r == SE050_T1_OK && fake.session_run == 1);
  r = se050_p256_sign(&t, KEY_ID, digest, sig, sizeof(sig), &(size_t){0}, &sw);
  check("session: a refusal comes through both as a status word; the channel and the session stay",
        r == SE050_ERR_SW && sw == 0x6986 && scp.open && t.session == &session);
  r = se050_session_close(&t, &sw);
  r |= se050_delete_object(&t, KEY_ID, &sw);
  r |= se050_delete_object(&t, PIN_ID, &sw);
  check("session: closed and both objects deleted through the channel; nothing forbidden",
        r == SE050_T1_OK && fake.nkeys == 0 && fake.nuserids == 0 && fake.forbidden == 0 && fake.unknown_apdus == 0);
  se050_scp03_close(&t, &scp);
}

static void test_sessions(void) {
  test_session_bytes();
  test_session_refused();
  test_session_life();
  test_session_transport();
}

int main(void) {
  test_crc();
  test_init();
  test_s_blocks();
  test_commands();
  test_faults();
  test_um11225();
  test_outcome();
  test_review();
  test_object_bytes();
  test_aes();
  test_scp03_vectors();
  test_scp03();
  test_buffer();
  test_clock();
  test_channel();
  test_object_reads();
  test_p256();
  test_policies();
  test_sessions();
  reinit();
  if (forbidden_total) printf("     the last block that was not allowed had PCB %02x\n", forbidden_last);
  check("in all of the tests, no block outside the allowed list was written to the chip", forbidden_total == 0);
  check("... and the model was sent no command it does not know", unknown_total == 0);
  printf("%d checks, %d failures\n", checks, failures);
  return failures != 0;
}
