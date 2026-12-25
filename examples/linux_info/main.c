/* SPDX-License-Identifier: Apache-2.0 */
/*
 * se050_info: reads, and only reads, from an SE050 on a Linux I2C bus
 * (a Raspberry Pi's /dev/i2c-1, for example) with all eight commands of
 * se050_apdu.h, in the clear: SELECT, GetVersion, GetFreeMemory,
 * GetRandom, ReadECCurveList, ReadIDList, and CheckObjectExists and
 * ReadAttributes for every object listed.
 *
 *   se050_info [-t] [device [address]]
 *
 * device is /dev/i2c-1 and address 0x48 unless given; -t prints every
 * block written and read. The user needs read and write access to the
 * device (on Raspberry Pi OS: membership of the group i2c).
 *
 * Nothing here creates, changes or deletes anything on the chip, opens a
 * session or authenticates. It runs once and stops at the first failure
 * of the transport; a status word other than 9000 is printed and the
 * next command tried. Exit status: 0 if every command was answered with
 * 9000, 1 if not, 2 if the device could not be opened or the arguments
 * were wrong.
 *
 * The I2C bus is not protected here: see README.md.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "i2c_bus_linux.h"
#include "se050_apdu.h"

#define IDS_PER_CALL (SE050_RSP_MAX / 4) /* more identifiers than one answer can hold */
#define IDS_MAX 1024 /* stop listing here, whatever the chip says */

static int failed; /* commands not answered with 9000 */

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
  printf("  write failed (%s)", bus_result == I2C_BUS_NACK ? "not acknowledged" : "bus error");
  show("", frame, len);
}

/* True if the command was answered with 9000. A failure of the transport
 * ends the program: after one, nothing more is sent. */
static bool ok(const struct i2c_bus_linux *l, const char *what, int r, uint16_t sw) {
  if (r == SE050_T1_OK && sw == SE050_SW_OK) return true;
  failed++;
  if (r == SE050_ERR_SW || (r == SE050_T1_OK && sw != SE050_SW_OK)) {
    printf("%s: status word %04x\n", what, sw);
    return false;
  }
  printf("%s: %s", what, se050_strerror(r));
  if (r == SE050_ERR_FORMAT || r == SE050_T1_ERR_OVERFLOW) { /* the chip answered */
    printf("\n");
    return false;
  }
  if (l->last_errno) printf(" (last bus error: %s)", strerror(l->last_errno));
  printf("\nstopping: nothing more is sent after a failure of the transport\n");
  exit(1);
}

static void objects(struct se050_t1 *t, const struct i2c_bus_linux *l) {
  uint32_t ids[IDS_PER_CALL];
  uint8_t attr[256];
  char what[48];
  struct se050_attributes a;
  size_t n, len, total = 0;
  uint8_t more = SE050_MORE, result;
  uint16_t sw;
  int r;

  while (more == SE050_MORE && total < IDS_MAX) {
    r = se050_read_id_list(t, (uint16_t) total, ids, IDS_PER_CALL, &n, &more, &sw);
    if (!ok(l, "ReadIDList", r, sw)) return;
    if (n == 0) break;
    for (size_t i = 0; i < n; i++) {
      snprintf(what, sizeof(what), "object %08lx, CheckObjectExists", (unsigned long) ids[i]);
      r = se050_check_object_exists(t, ids[i], &result, &sw);
      if (!ok(l, what, r, sw)) continue;
      snprintf(what, sizeof(what), "object %08lx, ReadAttributes", (unsigned long) ids[i]);
      r = se050_read_attributes(t, ids[i], attr, sizeof(attr), &len, &sw);
      if (!ok(l, what, r, sw)) continue;
      printf("object %08lx: %s", (unsigned long) ids[i],
             result == SE050_RESULT_SUCCESS ? "exists" : "reported as not existing");
      if (se050_parse_attributes(attr, len, &a) == SE050_T1_OK)
        printf(", type %02x, origin %02x, policy %lu bytes", a.type, a.origin, (unsigned long) a.policy_len);
      show(", attributes", attr, len);
    }
    total += n;
  }
  printf("objects listed: %lu%s\n", (unsigned long) total, more == SE050_MORE ? " (more remain)" : "");
}

int main(int argc, char **argv) {
  static const struct {
    uint8_t type;
    const char *name;
  } mem[] = {
      {SE050_MEM_PERSISTENT, "persistent"},
      {SE050_MEM_TRANSIENT_RESET, "transient (reset)"},
      {SE050_MEM_TRANSIENT_DESELECT, "transient (deselect)"},
  };
  const char *dev = "/dev/i2c-1";
  unsigned long addr = SE050_I2C_ADDR;
  bool tracing = false;
  struct i2c_bus_linux l;
  struct i2c_bus bus;
  struct se050_t1 t;
  static uint8_t answer[SE050_BUFFER_SIZE]; /* the library's answer buffer: ours, zeroed after every command */
  uint8_t buf[64];
  size_t len;
  uint16_t sw;
  uint32_t bytes;
  bool or_more;
  char *end;
  int r, arg = 1;

  if (arg < argc && strcmp(argv[arg], "-t") == 0) {
    tracing = true;
    arg++;
  }
  if (arg < argc && argv[arg][0] != '-') dev = argv[arg++];
  if (arg < argc) {
    addr = strtoul(argv[arg], &end, 0);
    if (*argv[arg] == '\0' || *end != '\0' || addr < 0x08 || addr > 0x77) arg = argc + 1;
    arg++;
  }
  if (arg != argc) {
    fprintf(stderr, "usage: %s [-t] [device [address]]\n  device   default /dev/i2c-1\n"
                    "  address  7 bits, 0x08 to 0x77, default 0x48\n  -t       print every block\n",
            argv[0]);
    return 2;
  }

  if (i2c_bus_linux_open(&bus, &l, dev) != I2C_BUS_OK) {
    fprintf(stderr, "%s: %s\n", dev, errno == ENOTSUP ? "not an I2C adapter that makes plain transfers" : strerror(errno));
    return 2;
  }
  se050_t1_init(&t, &bus, (uint8_t) addr);
  se050_set_buffer(&t, answer, sizeof(answer));
  if (tracing) {
    t.trace = trace;
    t.trace_fail = trace_fail;
  }
  printf("pico-se050 %s, %s, address 0x%02lx\n", PICO_SE050_VERSION_STRING, dev, addr);

  r = se050_select(&t, buf, sizeof(buf), &len, &sw);
  if (!ok(&l, "SELECT", r, sw)) {
    /* Without the applet selected the other commands mean nothing. */
    i2c_bus_linux_close(&l);
    return 1;
  }
  show("SELECT, applet version", buf, len);

  r = se050_get_version(&t, buf, sizeof(buf), &len, &sw);
  if (ok(&l, "GetVersion", r, sw)) show("GetVersion", buf, len);

  for (size_t i = 0; i < sizeof(mem) / sizeof(mem[0]); i++) {
    r = se050_get_free_memory(&t, mem[i].type, &bytes, &or_more, &sw);
    if (ok(&l, "GetFreeMemory", r, sw))
      printf("free memory, %s: %lu%s bytes\n", mem[i].name, (unsigned long) bytes, or_more ? " (or more)" : "");
  }

  r = se050_get_random(&t, buf, 16, &sw);
  if (ok(&l, "GetRandom", r, sw)) show("random", buf, 16);

  r = se050_read_ec_curve_list(&t, buf, sizeof(buf), &len, &sw);
  if (ok(&l, "ReadECCurveList", r, sw)) show("EC curves, from 01h (01 not set, 02 set)", buf, len);

  objects(&t, &l);

  i2c_bus_linux_close(&l);
  return failed ? 1 : 0;
}
