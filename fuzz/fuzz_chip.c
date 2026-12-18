/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Fuzzing: the chip (or whatever sits on the bus in its place) answers
 * every read with bytes taken from the fuzzer's input, and every command
 * of se050_apdu.h is run against it. Whatever comes back, the library must
 * not read or write out of bounds, hang or crash. Also feeds the input to
 * se050_parse_attributes directly.
 *
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -Isrc \
 *     -o build/fuzz_chip fuzz/fuzz_chip.c src/se050_t1.c src/se050_apdu.c
 *   build/fuzz_chip -max_total_time=60
 */
#include <stdint.h>
#include <string.h>

#include "se050_apdu.h"

struct feed {
  const uint8_t *p;
  size_t left;
  uint32_t ms;
};

static int rd(void *ctx, uint8_t addr, uint8_t *buf, size_t len) {
  struct feed *f = ctx;
  (void) addr;
  if (f->left == 0) return I2C_BUS_NACK; /* input used up: a silent chip */
  uint8_t ctl = *f->p++;
  f->left--;
  if (ctl == 0) return I2C_BUS_NACK;
  if (ctl == 1) return I2C_BUS_ERR;
  for (size_t i = 0; i < len; i++) {
    buf[i] = f->left ? *f->p++ : 0xFF;
    if (f->left) f->left--;
  }
  return I2C_BUS_OK;
}

static int wr(void *ctx, uint8_t addr, const uint8_t *buf, size_t len) {
  (void) ctx; (void) addr; (void) buf; (void) len;
  return I2C_BUS_OK;
}

static int rreg(void *ctx, uint8_t addr, uint8_t reg, uint8_t *buf, size_t len) {
  (void) reg;
  return rd(ctx, addr, buf, len);
}

static int wreg(void *ctx, uint8_t addr, uint8_t reg, const uint8_t *buf, size_t len) {
  (void) reg;
  return wr(ctx, addr, buf, len);
}

static void delay(void *ctx, uint32_t ms) {
  ((struct feed *) ctx)->ms += ms;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct feed f = {data, size, 0};
  struct i2c_bus bus = {.read_reg = rreg, .write_reg = wreg, .read = rd, .write = wr, .delay_ms = delay, .ctx = &f};
  struct se050_t1 t;
  struct se050_attributes a;
  uint8_t buf[64], res;
  uint32_t ids[16], bytes;
  size_t len, n;
  uint16_t sw;
  uint8_t more;
  bool or_more;

  se050_parse_attributes(data, size, &a);

  se050_t1_init(&t, &bus, SE050_I2C_ADDR);
  t.budget_ms = 50; /* keep each call short; the deadline is counted in delays */
  se050_select(&t, buf, sizeof(buf), &len, &sw);
  se050_get_version(&t, buf, sizeof(buf), &len, &sw);
  se050_get_random(&t, buf, 16, &sw);
  se050_read_ec_curve_list(&t, buf, sizeof(buf), &len, &sw);
  se050_get_free_memory(&t, SE050_MEM_PERSISTENT, &bytes, &or_more, &sw);
  se050_read_id_list(&t, 0, ids, 16, &n, &more, &sw);
  se050_check_object_exists(&t, 0x7FFF0201, &res, &sw);
  se050_read_attributes(&t, 0x7FFF0201, buf, sizeof(buf), &len, &sw);
  se050_t1_get_atr(&t, buf, sizeof(buf), &len);
  return 0;
}
