/* SPDX-License-Identifier: Apache-2.0 */
/*
 * i2c_bus.h on Linux, over the kernel's i2c-dev interface (/dev/i2c-N):
 * a Raspberry Pi or any other board whose I2C controller Linux drives.
 *
 * Every transfer is one I2C_RDWR ioctl, which carries the part's address
 * itself: nothing is kept between calls but the file descriptor, and
 * read_reg is one transfer with a repeated START. The descriptor is not
 * bound to an address (no I2C_SLAVE), so the kernel does not stop two
 * programs from talking to the same part; running two at once on an
 * SE050 mixes their blocks.
 *
 * Errors. The kernel reports a failed transfer as an errno, and which one
 * a refused address or data byte gives depends on the controller's
 * driver: ENXIO where the driver follows the kernel's fault codes
 * (Documentation/i2c/fault-codes.rst), EREMOTEIO on the Raspberry Pi's
 * i2c-bcm2835 among others. Both are I2C_BUS_NACK from read and write
 * here; some drivers use EREMOTEIO for other failures as well, which
 * therefore come out as I2C_BUS_NACK too. Everything else (ETIMEDOUT,
 * EAGAIN for a lost arbitration, EIO, ...) is I2C_BUS_ERR. The errno of
 * the last failed transfer stays in last_errno, for a report; a transfer
 * refused here for its length (none, or more than a message holds) is
 * EINVAL there.
 *
 * Time. A transfer is bounded by the adapter's timeout, which is the
 * driver's choice (one second on most) and applies to every user of the
 * adapter; this port does not change it (I2C_TIMEOUT), nor the adapter's
 * count of retries after a lost arbitration (I2C_RETRIES; 0 on the
 * Raspberry Pi's driver), for the same reason. On a bus with a second
 * controller, an adapter whose retries are not 0 may put a block on the
 * bus again by itself.
 *
 * The bus speed is set by the system (on a Raspberry Pi the device tree
 * parameter i2c_arm_baudrate, 100 kHz unless changed), not from here.
 *
 * Not run on a part yet: built and tested on the development machine
 * with the ioctl replaced by the model of the chip (test/test_linux.c).
 */
#ifndef I2C_BUS_LINUX_H
#define I2C_BUS_LINUX_H

#include "i2c_bus.h"

struct i2c_bus_linux {
  int fd;         /* the open device; -1 when closed */
  int last_errno; /* errno of the last transfer that failed; 0 if none has */
};

/* Open dev (for example "/dev/i2c-1") and fill bus. l must outlive bus: it
 * is the bus's context. I2C_BUS_OK, or I2C_BUS_ERR with errno set: as
 * open left it, or ENOTSUP if dev is not an I2C adapter that makes plain
 * transfers (I2C_FUNC_I2C; an SMBus-only adapter cannot carry the SE050's
 * blocks). Nothing is sent on the bus. */
int i2c_bus_linux_open(struct i2c_bus *bus, struct i2c_bus_linux *l, const char *dev);

/* Close the device. bus must not be used afterwards. */
void i2c_bus_linux_close(struct i2c_bus_linux *l);

#endif
