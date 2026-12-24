/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See fake_i2cdev.h.
 */
#include "fake_i2cdev.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <linux/i2c-dev.h>

#define CHIP_ADDR 0x48 /* written again, not taken from se050_t1.h */

struct fake_i2cdev fake_i2cdev;
static struct i2c_bus chip_bus;

void fake_i2cdev_init(void) {
  struct fake_i2cdev *k = &fake_i2cdev;

  memset(k, 0, sizeof(*k));
  k->funcs = I2C_FUNC_I2C;
  k->nack_errno = EREMOTEIO;
  memcpy(k->reg_data, "\xA1\xA2\xA3\xA4", 4);
  fake_se050_init(&k->chip);
  chip_bus = fake_se050_bus(&k->chip);
}

int __real_ioctl(int fd, unsigned long req, ...);
int __wrap_ioctl(int fd, unsigned long req, ...);

int __wrap_ioctl(int fd, unsigned long req, ...) {
  struct fake_i2cdev *k = &fake_i2cdev;
  struct i2c_rdwr_ioctl_data *d;
  struct i2c_msg *m;
  va_list ap;
  void *arg;
  int r;

  va_start(ap, req);
  arg = va_arg(ap, void *);
  va_end(ap);
  if (k->real) return __real_ioctl(fd, req, arg);
  if (req == I2C_FUNCS) {
    *(unsigned long *) arg = k->funcs;
    return 0;
  }
  if (req != I2C_RDWR) {
    errno = ENOTTY;
    return -1;
  }
  if (k->eintr) {
    k->eintr--;
    errno = EINTR;
    return -1;
  }
  d = arg;
  m = d->msgs;
  k->transfers++;
  k->nmsgs = d->nmsgs;
  for (unsigned i = 0; i < d->nmsgs && i < 2; i++) {
    k->seen[i] = m[i];
    if (!(m[i].flags & I2C_M_RD)) memcpy(k->seen_buf[i], m[i].buf, m[i].len < 64 ? m[i].len : 64);
  }
  if (k->fail_errno) {
    errno = k->fail_errno;
    k->fail_errno = 0;
    return -1;
  }
  if (d->nmsgs == 2) { /* a read of a register: not the SE050 */
    memcpy(m[1].buf, k->reg_data, m[1].len < 4 ? m[1].len : 4);
    return 2;
  }
  if (d->nmsgs != 1 || m[0].addr != CHIP_ADDR) {
    errno = k->nack_errno;
    return -1;
  }
  r = m[0].flags & I2C_M_RD ? chip_bus.read(chip_bus.ctx, CHIP_ADDR, m[0].buf, m[0].len)
                            : chip_bus.write(chip_bus.ctx, CHIP_ADDR, m[0].buf, m[0].len);
  if (r == I2C_BUS_OK) return 1;
  errno = r == I2C_BUS_NACK ? k->nack_errno : EIO;
  return -1;
}

#ifdef FAKE_I2CDEV_STANDALONE
static void report(void) {
  const struct fake_se050 *f = &fake_i2cdev.chip;

  fflush(stdout);
  fprintf(stderr, "model: %u commands, %u it does not know, %u blocks outside the allowed list\n", f->apdus,
          f->unknown_apdus, f->forbidden);
  if (f->forbidden || f->unknown_apdus) _Exit(3);
}

__attribute__((constructor)) static void standalone(void) {
  fake_i2cdev_init();
  fake_i2cdev.chip.busy_polls = 2;
  if (getenv("FAKE_I2CDEV_ABSENT")) fake_i2cdev.chip.absent = true;
  if (getenv("FAKE_I2CDEV_SW")) fake_i2cdev.chip.sw_id = 0x7FFF0206, fake_i2cdev.chip.sw_id_sw = 0x6986;
  atexit(report);
}
#endif
