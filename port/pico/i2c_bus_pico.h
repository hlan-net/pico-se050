/* SPDX-License-Identifier: Apache-2.0 */
/*
 * i2c_bus.h on the RP2040 and RP2350 with the Pico SDK.
 *
 * Every transfer has a timeout that grows with its length (2 ms and
 * 0.2 ms a byte), so no call can hang on a line held low. A plain read or
 * write that is not acknowledged returns I2C_BUS_NACK. The SDK reports a
 * refused address as PICO_ERROR_GENERIC and a refused data byte of a write
 * as a count of bytes short of the length; both are I2C_BUS_NACK here, so a
 * write is counted as acknowledged only if every byte went. The SDK also
 * gives PICO_ERROR_GENERIC for a lost arbitration and for an abort it does
 * not know, which therefore come out as I2C_BUS_NACK too. After a timeout
 * the SDK leaves the controller in the middle of the transfer; nothing
 * here recovers from that but the next call of i2c_bus_pico_init.
 *
 * now_ms is the time since boot, so a driver's deadline counts the
 * transfers themselves (i2c_bus.h).
 *
 * read_reg and write_reg (at most 32 bytes) are there because i2c_bus.h
 * requires them; the SE050 driver does not use them.
 *
 * The SE050 runs its I2C at up to 1 MHz (Fast-mode Plus); 100 kHz is the
 * rate this port has been run at on a part.
 */
#ifndef I2C_BUS_PICO_H
#define I2C_BUS_PICO_H

#include <stdbool.h>

#include "hardware/i2c.h"
#include "i2c_bus.h"

#define I2C_BUS_PICO_HZ (100 * 1000)

struct i2c_bus_pico {
  i2c_inst_t *i2c; /* i2c0 or i2c1 */
  unsigned sda;    /* GPIO numbers; they must belong to that controller */
  unsigned scl;
  unsigned hz;     /* 0: I2C_BUS_PICO_HZ */
  bool pull_up;    /* switch on the pins' own pull-ups as well */
};

/* Set up the controller and its pins, and fill bus. cfg must outlive bus:
 * it is the bus's context. Calling it again re-initialises the controller. */
void i2c_bus_pico_init(struct i2c_bus *bus, const struct i2c_bus_pico *cfg);

#endif
