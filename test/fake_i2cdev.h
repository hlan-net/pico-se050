/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The kernel's end of i2c-dev, for tests of port/linux without an I2C
 * adapter. A program linked with this file and -Wl,--wrap=ioctl has its
 * ioctl calls arrive here: I2C_FUNCS is answered from funcs, and the
 * I2C_RDWR transfers to SE050_I2C_ADDR are handed to the model of the
 * chip (fake_se050.c); other addresses do not acknowledge. The device the
 * port opens can then be any file, /dev/null for one. Linux only.
 *
 * Compiled with FAKE_I2CDEV_STANDALONE, it sets itself up before main and
 * checks the model when the program ends: that is how "make test-linux"
 * runs examples/linux_info, unchanged, against the model, and sees that
 * it wrote no block outside the list of those that may reach a real part
 * (exit status 3 if it did). With FAKE_I2CDEV_ABSENT in the environment
 * no chip answers; with FAKE_I2CDEV_SW the commands about object 7FFF0206h
 * get status word 6986.
 */
#ifndef FAKE_I2CDEV_H
#define FAKE_I2CDEV_H

#include <stdbool.h>
#include <stdint.h>

#include <linux/i2c.h>

#include "fake_se050.h"

struct fake_i2cdev {
  /* behaviour the test chooses */
  bool real;           /* pass every ioctl to the kernel */
  unsigned long funcs; /* the answer to I2C_FUNCS; I2C_FUNC_I2C after init */
  int nack_errno;      /* the errno of a transfer that is not acknowledged; EREMOTEIO after init */
  int fail_errno;      /* if not 0: the next transfer fails with it, and the model is not reached */
  unsigned eintr;      /* the next n I2C_RDWR calls are interrupted before the transfer (EINTR) */
  uint8_t reg_data[4]; /* what a read of a register (two messages) returns */

  /* what happened */
  unsigned transfers;  /* I2C_RDWR calls that were not interrupted */
  unsigned nmsgs;      /* messages of the last one, and the first two of them */
  struct i2c_msg seen[2];
  uint8_t seen_buf[2][64]; /* the bytes of those that write */

  struct fake_se050 chip;
};

extern struct fake_i2cdev fake_i2cdev;

void fake_i2cdev_init(void);

#endif
