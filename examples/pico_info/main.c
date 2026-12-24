/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Reads, and only reads, from an SE050 on I2C1: the IoT applet's version,
 * its free persistent memory and 16 random bytes. Change the pins in cfg
 * for your board. The chip's ENA pin (if wired) must be high.
 */
#include <stdio.h>

#include "pico/stdlib.h"

#include "i2c_bus_pico.h"
#include "se050_apdu.h"

static const struct i2c_bus_pico cfg = {.i2c = i2c1, .sda = 2, .scl = 3, .pull_up = true};

static void show(const char *what, const uint8_t *b, size_t n) {
  printf("%s:", what);
  for (size_t i = 0; i < n; i++) printf(" %02x", b[i]);
  printf("\n");
}

int main(void) {
  struct i2c_bus bus;
  struct se050_t1 t;
  static uint8_t answer[SE050_BUFFER_SIZE]; /* the library's answer buffer: ours, zeroed after every command */
  uint8_t buf[32];
  size_t len;
  uint16_t sw;
  uint32_t bytes;
  bool or_more;
  int r;

  stdio_init_all();
  sleep_ms(2000); /* time to open the serial port */
  i2c_bus_pico_init(&bus, &cfg);
  se050_t1_init(&t, &bus, SE050_I2C_ADDR);
  se050_set_buffer(&t, answer, sizeof(answer));

  for (;;) {
    r = se050_select(&t, buf, sizeof(buf), &len, &sw);
    printf("SELECT: %d, SW %04x\n", r, sw);
    if (r == SE050_T1_OK && sw == 0x9000) {
      show("applet version", buf, len);
      if (se050_get_free_memory(&t, SE050_MEM_PERSISTENT, &bytes, &or_more, &sw) == SE050_T1_OK && sw == 0x9000)
        printf("free persistent memory: %lu%s bytes\n", (unsigned long) bytes, or_more ? " (or more)" : "");
      if (se050_get_random(&t, buf, 16, &sw) == SE050_T1_OK && sw == 0x9000) show("random", buf, 16);
    }
    sleep_ms(5000);
  }
}
