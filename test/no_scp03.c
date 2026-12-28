/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The library built without Platform SCP03 (SE050_NO_SCP03): it links with
 * se050_t1.c, se050_apdu.c and se050_p256.c alone. "make test" builds and
 * runs it.
 */
#include <stdio.h>

#include "se050_apdu.h"
#include "se050_p256.h"

static int nack(void *ctx, uint8_t addr, uint8_t *buf, size_t len) {
  (void) ctx, (void) addr, (void) buf, (void) len;
  return I2C_BUS_NACK;
}

static int nack_w(void *ctx, uint8_t addr, const uint8_t *buf, size_t len) {
  (void) ctx, (void) addr, (void) buf, (void) len;
  return I2C_BUS_NACK;
}

static void delay(void *ctx, uint32_t ms) {
  (void) ctx, (void) ms;
}

int main(void) {
  struct i2c_bus bus = {.read = nack, .write = nack_w, .delay_ms = delay};
  struct se050_t1 t;
  uint8_t buf[16], answer[SE050_RSP_MAX];
  uint16_t sw;
  int r;

  se050_t1_init(&t, &bus, SE050_I2C_ADDR);
  se050_set_buffer(&t, answer, sizeof(answer));
  t.budget_ms = 5;
  r = se050_get_random(&t, buf, sizeof(buf), &sw);
  printf("without SCP03: GetRandom with no chip: %s\n", se050_strerror(r));
  if (se050_delete_object(&t, 0, &sw) != SE050_T1_ERR_ARG) return 1; /* se050_p256.c links too */
  return r == SE050_T1_ERR_BUS || r == SE050_T1_ERR_TIMEOUT ? 0 : 1;
}
