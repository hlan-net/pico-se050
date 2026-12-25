/* SPDX-License-Identifier: Apache-2.0 */
/*
 * An I2C bus, as a driver for a part on it sees it.
 *
 * Drivers (se050_t1.c) call only this, never a vendor SDK, so that they
 * build and are tested on the development machine against a model of the
 * part (test/fake_se050.c). The application supplies the implementation for
 * its microcontroller: four function pointers, a delay, optionally a clock,
 * and a context.
 *
 * read_reg and write_reg address a register of the part: a START, the 7-bit
 * address, the register number, then the data, and a STOP. The part is
 * expected to move to the next register after each byte, so len > 1 covers
 * consecutive registers.
 *
 * read and write are plain transfers with no register: a START, the address,
 * the bytes, a STOP. A part that is not organised in registers (the SE050,
 * whose protocol sends whole frames) needs them. They are optional; a driver
 * that needs them refuses a bus without them.
 *
 * An implementation that finds the bus stuck (for example a part that needs
 * the interface re-initialised with a STOP followed by a START after a
 * change of supply) recovers inside these functions or returns an error;
 * the drivers do not know about bus states.
 */
#ifndef I2C_BUS_H
#define I2C_BUS_H

#include <stddef.h>
#include <stdint.h>

enum {
  I2C_BUS_OK = 0,
  I2C_BUS_ERR = -1, /* no acknowledge, timeout, arbitration lost: any failure */
  /* Only from read and write, and only where the implementation can tell:
   * the part did not acknowledge (its address, or for a write possibly a
   * data byte). An implementation that cannot tell returns I2C_BUS_ERR. */
  I2C_BUS_NACK = -2,
};

struct i2c_bus {
  /* Read len bytes starting at register reg of the part at addr (7 bits).
   * I2C_BUS_OK only if all bytes were read. Required. */
  int (*read_reg)(void *ctx, uint8_t addr, uint8_t reg, uint8_t *buf, size_t len);
  /* Write len bytes starting at register reg. I2C_BUS_OK only if every byte
   * was acknowledged. Required. */
  int (*write_reg)(void *ctx, uint8_t addr, uint8_t reg, const uint8_t *buf, size_t len);
  /* Read len bytes from the part at addr, with no register. May be NULL. */
  int (*read)(void *ctx, uint8_t addr, uint8_t *buf, size_t len);
  /* Write len bytes to the part at addr, with no register. May be NULL. */
  int (*write)(void *ctx, uint8_t addr, const uint8_t *buf, size_t len);
  /* Wait at least ms milliseconds. May be NULL: a driver that has to wait
   * then only polls. */
  void (*delay_ms)(void *ctx, uint32_t ms);
  /* The time now, in milliseconds, from a clock that only runs forward
   * (since boot, say) and does run while a transfer or delay is under
   * way; it may wrap around at 2^32. May be NULL. With it a
   * driver that bounds its calls counts the time the transfers themselves
   * take; without it, only the delays it asked for. */
  uint32_t (*now_ms)(void *ctx);
  void *ctx;
};

#endif
