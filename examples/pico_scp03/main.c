/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Opens a Platform SCP03 channel to an SE050 on I2C1 and reads through it:
 * the applet's version, free persistent memory and 16 random bytes. For
 * trying the channel on a part; see docs/se050.md, "Platform SCP03".
 *
 * The keys below are the defaults NXP publishes for the SE050E (OEF ID
 * A921h): they protect nothing, anyone can look them up. They are here
 * only to see that the channel works with a new part. If the part has
 * other keys, se050_scp03_open fails with SE050_ERR_SCP03_AUTH before it
 * sends EXTERNAL AUTHENTICATE, so a wrong key set is never presented to
 * the chip.
 *
 * What it sends: SELECT, INITIALIZE UPDATE and EXTERNAL AUTHENTICATE, then
 * GetVersion, GetFreeMemory and GetRandom in the channel. None of them
 * writes anything to the chip; the channel ends when the power goes.
 *
 * It opens the channel once per power-up, after the serial port is
 * opened, and never again: after any failure it stops until the next
 * power cycle, so that a chip that may count failed authentications is
 * not given a second one by a loop.
 *
 * ENA_PIN: if the board gates the chip's supply or reset by a GPIO, set
 * it to that pin; it is driven high and the chip given ENA_SETTLE_MS.
 * -1 leaves ENA alone (the OM-SE050ARD-E's jumper holds it high).
 */
#include <stdio.h>

#include "pico/rand.h"
#include "pico/stdio_usb.h"
#include "pico/stdlib.h"

#include "i2c_bus_pico.h"
#include "se050_apdu.h"
#include "se050_scp03.h"

static const struct i2c_bus_pico cfg = {.i2c = i2c1, .sda = 2, .scl = 3, .pull_up = true};

#ifndef ENA_PIN
#define ENA_PIN -1
#endif
#define ENA_SETTLE_MS 10 /* 10 ms was always enough on the part (docs/se050.md) */

/* The SE050E's default Platform SCP03 keys, as NXP's Plug & Trust
 * middleware has them (github.com/NXP/plug-and-trust, commit 7102413e,
 * sss/ex/inc/ex_sss_tp_scp03_keys.h, SSS_PFSCP_ENABLE_SE050E_0001A921);
 * also in NXP's AN12436. Seen to open the channel on an SE050E2 on
 * 2026-12-19 (docs/se050.md, "Platform SCP03"). */
static const struct se050_scp03_keys keys = {
    .enc = {0xD2, 0xDB, 0x63, 0xE7, 0xA0, 0xA5, 0xAE, 0xD7, 0x2A, 0x64, 0x60, 0xC4, 0xDF, 0xDC, 0xAF, 0x64},
    .mac = {0x73, 0x8D, 0x5B, 0x79, 0x8E, 0xD2, 0x41, 0xB0, 0xB2, 0x47, 0x68, 0x51, 0x4B, 0xFB, 0xA9, 0x5B},
    .kvn = SE050_SCP03_KVN_DEFAULT,
};

static void show(const char *what, const uint8_t *b, size_t n) {
  printf("%s:", what);
  for (size_t i = 0; i < n; i++) printf(" %02x", b[i]);
  printf("\n");
}

static void trace(void *ctx, bool to_chip, const uint8_t *frame, size_t len) {
  (void) ctx;
  show(to_chip ? "  >" : "  <", frame, len);
}

static void trace_fail(void *ctx, const uint8_t *frame, size_t len, int bus_result) {
  (void) ctx;
  printf("  > (write failed, %d)", bus_result);
  show("", frame, len);
}

static void halt(const char *why) {
  printf("%s; stopped until the next power cycle\n", why);
  for (;;) sleep_ms(1000);
}

int main(void) {
  struct i2c_bus bus;
  struct se050_t1 t;
  struct se050_scp03 scp;
  static uint8_t answer[SE050_BUFFER_SIZE]; /* the library's answer buffer: ours, zeroed after every command */
  uint8_t buf[32], hc[8];
  size_t len;
  uint16_t sw;
  uint32_t bytes;
  bool or_more;
  int r;

  stdio_init_all();
  while (!stdio_usb_connected()) sleep_ms(100); /* run once, when someone is watching */
  sleep_ms(500);
#if ENA_PIN >= 0
  gpio_init(ENA_PIN);
  gpio_set_dir(ENA_PIN, GPIO_OUT);
  gpio_put(ENA_PIN, 1);
  sleep_ms(ENA_SETTLE_MS);
#endif
  i2c_bus_pico_init(&bus, &cfg);
  se050_t1_init(&t, &bus, SE050_I2C_ADDR);
  se050_set_buffer(&t, answer, sizeof(answer));

  uint64_t rnd = get_rand_64();
  for (int i = 0; i < 8; i++) hc[i] = (uint8_t) (rnd >> (8 * i));
  t.trace = trace; /* the blocks of the opening, for the record */
  t.trace_fail = trace_fail; /* ... and the write attempts the bus reports as failed */
  r = se050_scp03_open(&t, &scp, &keys, hc, &sw);
  t.trace = NULL;
  t.trace_fail = NULL;
  printf("SCP03 open: %d (%s), SW %04x\n", r, se050_strerror(r), sw);
  if (scp.version_len) show("applet version (in the clear)", scp.version, scp.version_len);
  show("key information", scp.key_info, sizeof(scp.key_info));
  if (r != SE050_T1_OK) halt("the channel did not open");

  r = se050_get_version(&t, buf, sizeof(buf), &len, &sw);
  printf("GetVersion in the channel: %d (%s), SW %04x\n", r, se050_strerror(r), sw);
  if (r == SE050_T1_OK) show("applet version (in the channel)", buf, len);
  r = se050_get_free_memory(&t, SE050_MEM_PERSISTENT, &bytes, &or_more, &sw);
  printf("GetFreeMemory in the channel: %d (%s), SW %04x\n", r, se050_strerror(r), sw);
  if (r == SE050_T1_OK) printf("free persistent memory: %lu%s bytes\n", (unsigned long) bytes, or_more ? " (or more)" : "");
  r = se050_get_random(&t, buf, 16, &sw);
  printf("GetRandom in the channel: %d (%s), SW %04x\n", r, se050_strerror(r), sw);
  if (r == SE050_T1_OK) show("random", buf, 16);
  se050_scp03_close(&t, &scp);
  halt("done");
}
