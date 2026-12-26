/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See i2c_bus_linux.h.
 */
#define _POSIX_C_SOURCE 200809L

#include "i2c_bus_linux.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include <linux/i2c-dev.h>
#include <linux/i2c.h>

#define REG_WRITE_MAX 32
#define MSG_MAX 0xFFFFu /* i2c_msg.len is 16 bits */

/* One I2C_RDWR of n messages. A signal that interrupts the ioctl before
 * the transfer started (EINTR) is the one case where asking again cannot
 * put anything on the bus twice. */
static int transfer(struct i2c_bus_linux *l, struct i2c_msg *msgs, unsigned n, int nack) {
  struct i2c_rdwr_ioctl_data d = {.msgs = msgs, .nmsgs = n};
  int r;

  if (l->fd < 0) {
    l->last_errno = EBADF;
    return I2C_BUS_ERR;
  }
  do {
    r = ioctl(l->fd, I2C_RDWR, &d);
  } while (r < 0 && errno == EINTR);
  if (r == (int) n) return I2C_BUS_OK;
  l->last_errno = r < 0 ? errno : EIO;
  if (r < 0 && (errno == ENXIO || errno == EREMOTEIO)) return nack;
  return I2C_BUS_ERR;
}

/* A length the port does not take: refused before the kernel, as EINVAL. */
static int refuse(struct i2c_bus_linux *l) {
  l->last_errno = EINVAL;
  return I2C_BUS_ERR;
}

static int linux_read(void *ctx, uint8_t addr, uint8_t *buf, size_t len) {
  struct i2c_msg m = {.addr = addr, .flags = I2C_M_RD, .len = (__u16) len, .buf = buf};

  if (len == 0 || len > MSG_MAX) return refuse(ctx);
  return transfer(ctx, &m, 1, I2C_BUS_NACK);
}

static int linux_write(void *ctx, uint8_t addr, const uint8_t *buf, size_t len) {
  /* The kernel only reads the buffer of a message without I2C_M_RD. */
  struct i2c_msg m = {.addr = addr, .flags = 0, .len = (__u16) len, .buf = (__u8 *) (uintptr_t) buf};

  if (len == 0 || len > MSG_MAX) return refuse(ctx);
  return transfer(ctx, &m, 1, I2C_BUS_NACK);
}

static int linux_read_reg(void *ctx, uint8_t addr, uint8_t reg, uint8_t *buf, size_t len) {
  struct i2c_msg m[2] = {
      {.addr = addr, .flags = 0, .len = 1, .buf = &reg},
      {.addr = addr, .flags = I2C_M_RD, .len = (__u16) len, .buf = buf},
  };

  if (len == 0 || len > MSG_MAX) return refuse(ctx);
  return transfer(ctx, m, 2, I2C_BUS_ERR);
}

static int linux_write_reg(void *ctx, uint8_t addr, uint8_t reg, const uint8_t *buf, size_t len) {
  uint8_t b[1 + REG_WRITE_MAX];
  struct i2c_msg m = {.addr = addr, .flags = 0, .len = (__u16) (len + 1), .buf = b};

  if (len > REG_WRITE_MAX) return refuse(ctx);
  b[0] = reg;
  if (len > 0) memcpy(b + 1, buf, len);
  return transfer(ctx, &m, 1, I2C_BUS_ERR);
}

/* Sleeps the whole time, through signals. */
static void linux_delay(void *ctx, uint32_t ms) {
  struct timespec ts = {.tv_sec = (time_t) (ms / 1000u), .tv_nsec = (long) (ms % 1000u) * 1000000L};

  (void) ctx;
  while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {
  }
}

/* CLOCK_MONOTONIC in milliseconds, wrapping at 2^32: the transport counts
 * its deadline by it, the transfers' own time included (i2c_bus.h). */
static uint32_t linux_now(void *ctx) {
  struct timespec ts;

  (void) ctx;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint32_t) ((uint64_t) ts.tv_sec * 1000u + (uint64_t) ts.tv_nsec / 1000000u);
}

int i2c_bus_linux_open(struct i2c_bus *bus, struct i2c_bus_linux *l, const char *dev) {
  unsigned long funcs = 0;
  int e;

  memset(bus, 0, sizeof(*bus));
  l->last_errno = 0;
  l->fd = open(dev, O_RDWR | O_CLOEXEC);
  if (l->fd < 0) return I2C_BUS_ERR;
  if (ioctl(l->fd, I2C_FUNCS, &funcs) < 0) {
    /* Not an I2C adapter at all: a file or another kind of device. */
    e = errno == ENOTTY || errno == EINVAL ? ENOTSUP : errno;
  } else {
    e = funcs & I2C_FUNC_I2C ? 0 : ENOTSUP;
  }
  if (e) {
    close(l->fd);
    l->fd = -1;
    errno = e;
    return I2C_BUS_ERR;
  }
  bus->read_reg = linux_read_reg;
  bus->write_reg = linux_write_reg;
  bus->read = linux_read;
  bus->write = linux_write;
  bus->delay_ms = linux_delay;
  bus->now_ms = linux_now;
  bus->ctx = l;
  return I2C_BUS_OK;
}

void i2c_bus_linux_close(struct i2c_bus_linux *l) {
  if (l->fd >= 0) close(l->fd);
  l->fd = -1;
}
