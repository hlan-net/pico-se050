/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Fuzzing: the chip (or whatever sits on the bus in its place) answers
 * every read with bytes taken from the fuzzer's input, and every command
 * of se050_apdu.h and se050_p256.h, and a session of se050_unverified.h,
 * is run against it. Whatever comes back,
 * the library must not read or write out of bounds, hang or crash. Then the same through a
 * Platform SCP03 opening and, should it get that far, the channel. Also
 * feeds the input to se050_parse_attributes and to se050_scp03_unwrap
 * directly.
 *
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -Isrc -DSE050_UNVERIFIED \
 *     -o build/fuzz_chip fuzz/fuzz_chip.c src/se050_t1.c src/se050_apdu.c src/se050_aes.c src/se050_scp03.c \
 *     src/se050_p256.c src/se050_unverified.c
 *   build/fuzz_chip -max_total_time=60
 */
#include <stdint.h>
#include <string.h>

#include "se050_apdu.h"
#include "se050_p256.h"
#include "se050_scp03.h"
#ifdef SE050_UNVERIFIED
#include "se050_unverified.h"
#endif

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

/* a clock on which every delay is its length and every transfer free */
static uint32_t now(void *ctx) {
  return ((struct feed *) ctx)->ms;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct feed f = {data, size, 0};
  struct i2c_bus bus = {.read_reg = rreg, .write_reg = wreg, .read = rd, .write = wr, .delay_ms = delay, .ctx = &f};
  if (size && (data[0] & 1)) bus.now_ms = now; /* half of the inputs run with the bus's clock */
  struct se050_t1 t;
  struct se050_attributes a;
  uint8_t buf[64], res, answer[SE050_BUFFER_SIZE];
  uint32_t ids[16], bytes;
  size_t len, n;
  uint16_t sw;
  uint8_t more;
  bool or_more;

  se050_parse_attributes(data, size, &a);

  se050_t1_init(&t, &bus, SE050_I2C_ADDR);
  se050_set_buffer(&t, answer, sizeof(answer));
  t.budget_ms = 50; /* keep each call short; the deadline is counted in delays */
  se050_select(&t, buf, sizeof(buf), &len, &sw);
  se050_get_version(&t, buf, sizeof(buf), &len, &sw);
  se050_get_random(&t, buf, 16, &sw);
  se050_read_ec_curve_list(&t, buf, sizeof(buf), &len, &sw);
  se050_get_free_memory(&t, SE050_MEM_PERSISTENT, &bytes, &or_more, &sw);
  se050_read_id_list(&t, 0, ids, 16, &n, &more, &sw);
  se050_check_object_exists(&t, 0x7FFF0201, &res, &sw);
  se050_read_attributes(&t, 0x7FFF0201, buf, sizeof(buf), &len, &sw);
  {
    uint8_t big[SE050_RSP_MAX], uid[SE050_UNIQUE_ID_LEN], ts[SE050_TIMESTAMP_LEN], tr;
    uint64_t size64;

    se050_read_object(&t, 0x7FFF0201, big, sizeof(big), &len, &sw);
    se050_read_object(&t, 0x7FFF0201, buf, 3, &len, &sw);
    se050_read_unique_id(&t, uid, &sw);
    se050_read_type(&t, 0x7FFF0201, &res, &tr, &sw);
    se050_read_size(&t, 0x7FFF0201, &size64, &sw);
    se050_get_timestamp(&t, ts, &sw);
  }
  {
    /* the key commands: whatever is on the bus here is the fuzzer, not a chip */
    static const uint8_t digest[SE050_P256_DIGEST_LEN] = {1, 2, 3};
    uint8_t sig[SE050_P256_SIGNATURE_MAX], pub[SE050_P256_PUBLIC_LEN] = {0x04, 9, 9}, secret[SE050_P256_SECRET_LEN];
    static const struct se050_policy_rule rules[] = {
        {SE050_USER_ANY, SE050_ALLOW_KA | SE050_ALLOW_READ | SE050_ALLOW_DELETE}};

    se050_p256_generate(&t, 0x00C0FFEE, &sw);
    se050_p256_generate_with_policy(&t, 0x00C0FFEE, rules, 1, &sw);
    se050_p256_public_key(&t, 0x00C0FFEE, sig, &sw);
    se050_p256_sign(&t, 0x00C0FFEE, digest, sig, sizeof(sig), &len, &sw);
    se050_p256_verify(&t, 0x00C0FFEE, digest, sig, sizeof(sig), &res, &sw);
    se050_p256_ecdh(&t, 0x00C0FFEE, pub, secret, &sw);
    se050_delete_object(&t, 0x00C0FFEE, &sw);
  }
#ifdef SE050_UNVERIFIED
  {
    /* a session: the answer to CreateSession is the fuzzer's, and so are
     * the answers to the commands sent in it, if it gets that far */
    static const uint8_t pin[6] = {'1', '2', '3', '4', '5', '6'};
    static const struct se050_policy_rule rules[] = {{SE050_USER_ANY, SE050_ALLOW_DELETE}, {0x00C0FFE0, SE050_ALLOW_KA}};
    struct se050_session s;
    uint8_t pub[SE050_P256_PUBLIC_LEN] = {0x04, 9, 9};
    uint8_t secret[SE050_P256_SECRET_LEN];

    se050_userid_create(&t, 0x00C0FFE0, pin, sizeof(pin), &sw);
    se050_p256_generate_with_policy(&t, 0x00C0FFEE, rules, 2, &sw);
    se050_session_open(&t, &s, 0x00C0FFE0, pin, sizeof(pin), &sw);
    se050_p256_ecdh(&t, 0x00C0FFEE, pub, secret, &sw);
    se050_get_random(&t, buf, 16, &sw);
    se050_read_object(&t, 0x00C0FFEE, buf, sizeof(buf), &len, &sw);
    se050_session_close(&t, &sw);
    se050_session_forget(&t);
  }
#endif
  se050_t1_get_atr(&t, buf, sizeof(buf), &len);

  {
    static const uint8_t hc[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    struct se050_scp03_keys k;
    struct se050_scp03 s;
    uint8_t ans[SE050_RSP_MAX + SE050_SCP03_OVERHEAD];

    memset(&k, 0x5A, sizeof(k));
    se050_scp03_open(&t, &s, &k, hc, &sw);
    se050_get_version(&t, buf, sizeof(buf), &len, &sw);
    se050_get_random(&t, buf, 16, &sw);
    se050_read_id_list(&t, 0, ids, 16, &n, &more, &sw);
    se050_read_object(&t, 0x7FFF0201, buf, sizeof(buf), &len, &sw);
    se050_read_type(&t, 0x7FFF0201, &res, &more, &sw);
    {
      static const uint8_t digest[SE050_P256_DIGEST_LEN] = {4, 5, 6};

      se050_p256_sign(&t, 0x00C0FFEE, digest, buf, sizeof(buf), &len, &sw);
    }
    se050_scp03_close(&t, &s);

    /* an answer in the channel, straight from the input */
    memset(&s, 0, sizeof(s));
    se050_aes_init(&s.s_enc, k.enc);
    se050_aes_init(&s.s_mac, k.mac);
    se050_aes_init(&s.s_rmac, k.mac);
    s.open = true;
    len = size < sizeof(ans) ? size : sizeof(ans);
    memcpy(ans, data, len);
    se050_scp03_unwrap(&s, ans, &len);
  }
  return 0;
}
