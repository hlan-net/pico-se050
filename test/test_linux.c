/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Tests for the Linux bus (port/linux/i2c_bus_linux.c) without an I2C
 * adapter: the test is linked with -Wl,--wrap=ioctl, so that the port's
 * ioctl calls arrive here, and the I2C_RDWR transfers are handed to the
 * model of the chip (fake_se050.c). The device the port opens is
 * /dev/null. Run with "make test-linux"; Linux only.
 *
 * This shows that the port builds the transfers it intends and reads the
 * kernel's results as i2c_bus_linux.h says, not that a kernel driver
 * behaves that way.
 */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <linux/i2c-dev.h>
#include <linux/i2c.h>

#include "i2c_bus_linux.h"
#include "se050_apdu.h"
#include "fake_i2cdev.h"

static int failures, checks;

static void check(const char *what, int ok) {
  checks++;
  if (!ok) failures++;
  printf("%-4s %s\n", ok ? "ok" : "FAIL", what);
}

#define fake fake_i2cdev.chip
#define K fake_i2cdev

static uint32_t now_ms(void) {
  struct timespec ts;

  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint32_t) (ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

int main(void) {
  struct i2c_bus_linux l;
  struct i2c_bus bus;
  struct se050_t1 t;
  static uint8_t answer[SE050_BUFFER_SIZE];
  uint8_t buf[64], big[40] = {0};
  uint32_t ids[8], t0;
  size_t len, n;
  uint8_t more;
  uint16_t sw;
  int r;

  fake_i2cdev_init();

  /* ---- opening ------------------------------------------------------- */
  errno = 0;
  r = i2c_bus_linux_open(&bus, &l, "/nonexistent/i2c-9");
  check("open: a device that does not exist is an error, errno as open left it",
        r == I2C_BUS_ERR && errno == ENOENT && l.fd == -1 && bus.read == NULL);

  K.real = true;
  errno = 0;
  r = i2c_bus_linux_open(&bus, &l, "/dev/null");
  check("open: a device that is not an I2C adapter is refused with ENOTSUP",
        r == I2C_BUS_ERR && errno == ENOTSUP && l.fd == -1 && bus.read == NULL);
  K.real = false;

  K.funcs = I2C_FUNC_SMBUS_BYTE | I2C_FUNC_SMBUS_BYTE_DATA;
  errno = 0;
  r = i2c_bus_linux_open(&bus, &l, "/dev/null");
  check("open: an adapter without plain transfers (SMBus only) is refused with ENOTSUP",
        r == I2C_BUS_ERR && errno == ENOTSUP && l.fd == -1);
  K.funcs = I2C_FUNC_I2C | I2C_FUNC_SMBUS_BYTE;

  r = i2c_bus_linux_open(&bus, &l, "/dev/null");
  check("open: an I2C adapter is taken, all six functions set, nothing sent",
        r == I2C_BUS_OK && l.fd >= 0 && l.last_errno == 0 && bus.read && bus.write && bus.read_reg && bus.write_reg &&
            bus.delay_ms && bus.now_ms && bus.ctx == &l && K.transfers == 0);
  check("the transport takes the bus", se050_t1_init(&t, &bus, SE050_I2C_ADDR) == SE050_T1_OK);
  se050_set_buffer(&t, answer, sizeof(answer));

  /* ---- the commands, through the port, against the model ------------- */
  fake.busy_polls = 3;
  r = se050_select(&t, buf, sizeof(buf), &len, &sw);
  check("SELECT through the port: answered 9000 with the model's version",
        r == SE050_T1_OK && sw == SE050_SW_OK && len == 7 && memcmp(buf, fake.version, 7) == 0);
  check("... one message per transfer, the address in the message",
        K.nmsgs == 1 && K.seen[0].addr == SE050_I2C_ADDR && (K.seen[0].flags & I2C_M_RD));
  check("... reads the chip refused while busy (EREMOTEIO, as the Raspberry Pi's driver) are plain no-acknowledges",
        t.stats.nacked == 3 && t.stats.bus_errors == 0 && fake.nacked_reads == 3 && l.last_errno == EREMOTEIO);

  K.nack_errno = ENXIO;
  r = se050_get_random(&t, buf, 16, &sw);
  check("GetRandom, with ENXIO for a refused read: the same", r == SE050_T1_OK && sw == SE050_SW_OK &&
                                                                buf[0] == 0x10 && buf[15] == 0x1F && t.stats.nacked == 3 &&
                                                                t.stats.bus_errors == 0);

  fake.busy_polls = 0;
  fake.chunk = 5;
  r = se050_read_id_list(&t, 0, ids, 8, &n, &more, &sw);
  check("ReadIDList, the answer chained in blocks of 5 bytes",
        r == SE050_T1_OK && sw == SE050_SW_OK && n == 3 && ids[0] == 0x7FFF0201 && ids[2] == 0x7FFF3001 &&
            more == SE050_NO_MORE);
  fake.chunk = 0;

  fake.write_nacks = 2;
  r = se050_get_version(&t, buf, sizeof(buf), &len, &sw);
  check("GetVersion, two writes refused first: tried again, not a bus error",
        r == SE050_T1_OK && sw == SE050_SW_OK && len == 7 && t.stats.write_nacks == 2 && t.stats.bus_errors == 0);

  /* ---- errors -------------------------------------------------------- */
  K.eintr = 2;
  K.transfers = 0;
  fake.writes = 0;
  r = bus.write(bus.ctx, 0x20, big, 3);
  check("a write to an address nobody has is I2C_BUS_NACK, and an interrupted ioctl (EINTR) is asked again",
        r == I2C_BUS_NACK && K.transfers == 1 && K.eintr == 0 && fake.writes == 0 && l.last_errno == ENXIO);

  K.fail_errno = ETIMEDOUT;
  r = bus.read(bus.ctx, SE050_I2C_ADDR, buf, 3);
  check("a transfer that times out is I2C_BUS_ERR, its errno kept", r == I2C_BUS_ERR && l.last_errno == ETIMEDOUT);
  K.fail_errno = EAGAIN;
  K.transfers = 0;
  r = bus.write(bus.ctx, SE050_I2C_ADDR, big, 3);
  check("a lost arbitration (EAGAIN) is I2C_BUS_ERR and is not tried again here",
        r == I2C_BUS_ERR && l.last_errno == EAGAIN && K.transfers == 1);

  K.transfers = 0;
  check("a transfer of no bytes, or of more than a message holds, is refused before the kernel",
        bus.read(bus.ctx, SE050_I2C_ADDR, buf, 0) == I2C_BUS_ERR && bus.write(bus.ctx, SE050_I2C_ADDR, big, 0) == I2C_BUS_ERR &&
            bus.read(bus.ctx, SE050_I2C_ADDR, buf, 0x10000) == I2C_BUS_ERR &&
            bus.write(bus.ctx, SE050_I2C_ADDR, big, 0x10000) == I2C_BUS_ERR && K.transfers == 0);
  check("... and leaves EINVAL as the last error, not an older one", l.last_errno == EINVAL);

  /* ---- registers ----------------------------------------------------- */
  memset(buf, 0, sizeof(buf));
  r = bus.read_reg(bus.ctx, 0x20, 0x07, buf, 4);
  check("read_reg: one transfer of two messages, the register written, then the read after a repeated START",
        r == I2C_BUS_OK && K.nmsgs == 2 && K.seen[0].addr == 0x20 && K.seen[0].flags == 0 && K.seen[0].len == 1 &&
            K.seen_buf[0][0] == 0x07 && K.seen[1].addr == 0x20 && K.seen[1].flags == I2C_M_RD && K.seen[1].len == 4 &&
            memcmp(buf, K.reg_data, 4) == 0);
  K.fail_errno = EREMOTEIO;
  check("read_reg: a failure is I2C_BUS_ERR, whatever the errno", bus.read_reg(bus.ctx, 0x20, 0x07, buf, 4) == I2C_BUS_ERR);

  big[0] = 0x55;
  big[31] = 0x66;
  K.fail_errno = EIO; /* the model is not a part with registers: only the message is looked at */
  r = bus.write_reg(bus.ctx, 0x20, 0x09, big, 32);
  check("write_reg: one message, the register and then the data",
        r == I2C_BUS_ERR && K.nmsgs == 1 && K.seen[0].addr == 0x20 && K.seen[0].flags == 0 && K.seen[0].len == 33 &&
            K.seen_buf[0][0] == 0x09 && K.seen_buf[0][1] == 0x55 && K.seen_buf[0][32] == 0x66);
  K.transfers = 0;
  l.last_errno = 0;
  check("write_reg: more than 32 bytes is refused before the kernel, as EINVAL",
        bus.write_reg(bus.ctx, 0x20, 0x09, big, 33) == I2C_BUS_ERR && K.transfers == 0 && l.last_errno == EINVAL);
  K.fail_errno = EIO;
  r = bus.write_reg(bus.ctx, 0x20, 0x09, NULL, 0);
  check("write_reg: no data and no buffer is the register alone", r == I2C_BUS_ERR && K.seen[0].len == 1 &&
                                                                      K.seen_buf[0][0] == 0x09);

  /* ---- delay and close ----------------------------------------------- */
  t0 = now_ms();
  bus.delay_ms(bus.ctx, 30);
  check("delay_ms waits at least the time asked", now_ms() - t0 >= 30);

  i2c_bus_linux_close(&l);
  K.transfers = 0;
  check("after close: the descriptor is gone and a transfer is I2C_BUS_ERR, nothing sent",
        l.fd == -1 && bus.read(bus.ctx, SE050_I2C_ADDR, buf, 3) == I2C_BUS_ERR && K.transfers == 0);
  i2c_bus_linux_close(&l);

  check("no block outside the allowed list was written to the model", fake.forbidden == 0 && fake.unknown_apdus == 0);
  printf("%d checks, %d failures\n", checks, failures);
  return failures != 0;
}
