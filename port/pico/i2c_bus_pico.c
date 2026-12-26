/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See i2c_bus_pico.h.
 */
#include "i2c_bus_pico.h"

#include <string.h>

#include "hardware/gpio.h"
#include "pico/error.h"
#include "pico/time.h"

#define REG_WRITE_MAX 32

static uint32_t timeout_us(size_t len) {
  return 2000u + 200u * (uint32_t) len;
}

static int result(int r, size_t len) {
  if (r == (int) len) return I2C_BUS_OK;
  if (r == PICO_ERROR_GENERIC || r >= 0) return I2C_BUS_NACK; /* r >= 0: a data byte was refused */
  return I2C_BUS_ERR;
}

static i2c_inst_t *inst(void *ctx) {
  return ((const struct i2c_bus_pico *) ctx)->i2c;
}

static int pico_read(void *ctx, uint8_t addr, uint8_t *buf, size_t len) {
  return result(i2c_read_timeout_us(inst(ctx), addr, buf, len, false, timeout_us(len)), len);
}

static int pico_write(void *ctx, uint8_t addr, const uint8_t *buf, size_t len) {
  return result(i2c_write_timeout_us(inst(ctx), addr, buf, len, false, timeout_us(len)), len);
}

static int pico_read_reg(void *ctx, uint8_t addr, uint8_t reg, uint8_t *buf, size_t len) {
  if (i2c_write_timeout_us(inst(ctx), addr, &reg, 1, true, timeout_us(1)) != 1) return I2C_BUS_ERR;
  return i2c_read_timeout_us(inst(ctx), addr, buf, len, false, timeout_us(len)) == (int) len ? I2C_BUS_OK
                                                                                            : I2C_BUS_ERR;
}

static int pico_write_reg(void *ctx, uint8_t addr, uint8_t reg, const uint8_t *buf, size_t len) {
  uint8_t b[1 + REG_WRITE_MAX];

  if (len > REG_WRITE_MAX) return I2C_BUS_ERR;
  b[0] = reg;
  memcpy(b + 1, buf, len);
  return i2c_write_timeout_us(inst(ctx), addr, b, len + 1, false, timeout_us(len + 1)) == (int) len + 1
             ? I2C_BUS_OK
             : I2C_BUS_ERR;
}

static void pico_delay(void *ctx, uint32_t ms) {
  (void) ctx;
  sleep_ms(ms);
}

static uint32_t pico_now(void *ctx) {
  (void) ctx;
  return to_ms_since_boot(get_absolute_time());
}

void i2c_bus_pico_init(struct i2c_bus *bus, const struct i2c_bus_pico *cfg) {
  i2c_init(cfg->i2c, cfg->hz ? cfg->hz : I2C_BUS_PICO_HZ);
  gpio_set_function(cfg->sda, GPIO_FUNC_I2C);
  gpio_set_function(cfg->scl, GPIO_FUNC_I2C);
  if (cfg->pull_up) {
    gpio_pull_up(cfg->sda);
    gpio_pull_up(cfg->scl);
  }
  memset(bus, 0, sizeof(*bus));
  bus->read_reg = pico_read_reg;
  bus->write_reg = pico_write_reg;
  bus->read = pico_read;
  bus->write = pico_write;
  bus->delay_ms = pico_delay;
  bus->now_ms = pico_now;
  bus->ctx = (void *) cfg;
}
