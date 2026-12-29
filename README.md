# pico-se050

A small C driver for the NXP EdgeLock SE050 secure element: the T=1 over
I2C transport (UM11225), the reading commands of the IoT applet 7.2, and
an EC key pair on NIST P-256. No heap, no vendor SDK, no RTOS: the
application hands it an I2C bus as four function pointers, and it runs on
any microcontroller.
For the Raspberry Pi RP2040 and RP2350 that bus comes ready-made
(`port/pico`), for the Pico SDK, and for Linux over `/dev/i2c-N`
(`port/linux`), for a Raspberry Pi or any other board Linux runs on.

It comes with a model of the chip's end of the protocol
(`test/fake_se050.c`) that runs on the development machine, with faults
switched on one at a time: damaged blocks, lost acknowledges, waiting time
extensions, a chip that goes silent mid-command. The tests check every
command byte for byte against it.

**Status:** the transport and the commands below have run on an
SE050E2 (OM-SE050ARD-E board); generating a key pair with a policy set
has run there with one set only. The model is written from the same sources
as the code, so the tests show that the code does what it intends, not
that the chip agrees; `docs/se050.md` says, point by point, what has been
seen on a part and what has not.

## What is here

| File | What |
|---|---|
| `src/i2c_bus.h` | The bus the driver talks through. You implement it. |
| `src/se050_t1.h`, `.c` | T=1 over I2C: framing, CRC, sequence numbers, chained answers, R-blocks, RESYNCH, GET ATR, soft reset, waiting time extensions, a bounded deadline per call, and telling a failure that leaves a command's fate unknown from one that does not. |
| `src/se050_version.h` | The version of the library, as macros. |
| `src/se050_apdu.h`, `.c` | SELECT of the IoT applet, GetVersion, GetRandom, ReadECCurveList, GetFreeMemory, ReadIDList, CheckObjectExists, ReadAttributes, ReadObject (and the chip's unique identifier), ReadType, ReadSize, GetTimestamp. **All of them only read.** |
| `src/se050_p256.h`, `.c` | An EC key pair on NIST P-256: generate, with or without a policy set (the rules for the key's use), public key, sign, verify, ECDH, and delete an object. Generating with a policy set has run on an SE050E2 with one set only. **These change the chip or use a key on it.** |
| `src/se050_unverified.h`, `.c` | The place for **unverified** commands, tested against the model only and not run on a part. Left out of the build unless `SE050_UNVERIFIED` is defined (CMake `PICO_SE050_UNVERIFIED=ON`). There is none now. |
| `src/se050_scp03.h`, `.c` | Platform SCP03: a channel to the chip that is encrypted and authenticated both ways, which the commands above then go through. Run once on an SE050E2. Optional: `PICO_SE050_SCP03=OFF` (CMake) or `SE050_NO_SCP03` leaves it out. |
| `src/se050_aes.h`, `.c` | AES-128 and AES-CMAC for SCP03, without a lookup that depends on a secret. |
| `port/pico/i2c_bus_pico.h`, `.c` | The bus on an RP2040 or RP2350 with the Pico SDK: either controller, any pins, every transfer with a timeout. |
| `port/linux/i2c_bus_linux.h`, `.c` | The bus on Linux, over the kernel's i2c-dev (`/dev/i2c-N`). Tested against the model; **not run on a part yet**. |
| `examples/linux_info` | `se050_info`, a command-line program that runs eight read-only commands once on a Linux I2C bus and prints the answers. |
| `examples/pico_verify` | Runs ReadObject, ReadType, ReadSize and GetTimestamp on a part and prints a report for the "Ran on a part" issue form. Reads only by default; with `-DVERIFY_KEYS=ON` it generates, uses and deletes a key pair, with `-DVERIFY_POLICY=ON` one with a policy set, and with `-DVERIFY_SESSION=ON` it writes a UserID (a PIN), opens a session with it and tries a key pair that only the session may use (that image alone is built with `PICO_SE050_UNVERIFIED`); all three change the chip, and delete what they made. `-DVERIFY_CLEANUP=ON` deletes what a run that stopped early left. |
| `test/fake_se050.h`, `.c` | The model of the chip. It also checks every block written to it against the list of blocks that may reach a real part. |
| `docs/se050.md` | The chip, the protocol and every command, with the source of each byte. |
| `docs/status.md` | Every function that reaches the chip, and whether it is verified (run on a part) or unverified (the model only). |

Not here (yet): keys other than EC P-256, a policy that does not leave
the object deletable by anyone, sessions other than those opened with a
UserID (which are unverified: `docs/se050.md`, "Sessions"), changing the
SCP03 keys (PUT KEY), commands longer than one block (254 bytes). New commands join
unverified, tested against the model only and left out of the default
build, until they have run on a part: see `docs/status.md` and `CONTRIBUTING.md`.

**The I2C bus is not protected** unless a Platform SCP03 channel is open.
Without it, anyone with access to the bus between the microcontroller and
the SE050 can read and change what passes over it: do not use GetRandom's
output as key material, or rely on any answer, where the bus itself is
not trusted. The channel (`se050_scp03.h`) protects commands and answers
with the chip's platform keys; it protects nothing with the default keys
NXP publishes. **In the channel only answers with status word 9000 are
authenticated**: an error status word comes in the clear, may have been
put there by someone on the bus, and says neither that the chip refused
the command nor that it did not run it. See `docs/se050.md`, "Platform
SCP03".

**The SCP03 keys in the example are public, and changing them is not
supported yet.** `examples/pico_scp03` opens the channel with the default
Platform SCP03 keys that NXP publishes for the SE050E (AN12436, OEF ID
A921h). Anyone can look them up, so a channel opened with them protects
nothing against someone on the bus: it only shows that the channel works
with a part. Replacing a chip's keys with your own (PUT KEY) is not in
this library yet (see [ROADMAP.md](ROADMAP.md)); a part keeps NXP's
default keys unless they are changed some other way.

## Roadmap

See [ROADMAP.md](ROADMAP.md). What changed in each version is in
[CHANGELOG.md](CHANGELOG.md), and how a version is released in
[RELEASING.md](RELEASING.md).

## Using it

With the Pico SDK:

```cmake
add_subdirectory(lib/pico-se050)
target_link_libraries(app PRIVATE pico_se050 pico_se050_i2c)
```

```c
#include "i2c_bus_pico.h"

static const struct i2c_bus_pico cfg = {.i2c = i2c1, .sda = 2, .scl = 3, .pull_up = true};
struct i2c_bus bus;
i2c_bus_pico_init(&bus, &cfg);
```

On Linux (a Raspberry Pi with the SE050 on its I2C pins, for example),
link `pico_se050_i2c_linux` as well, or compile `port/linux/i2c_bus_linux.c`
into your build:

```c
#include "i2c_bus_linux.h"

struct i2c_bus_linux dev;
struct i2c_bus bus;
if (i2c_bus_linux_open(&bus, &dev, "/dev/i2c-1") != I2C_BUS_OK) { /* errno says why */ }
```

`make linux` builds `build/se050_info`, which reads from a part with
eight commands, once, and changes nothing on it:

    build/se050_info                      # /dev/i2c-1, address 0x48
    build/se050_info -t /dev/i2c-1 0x48   # and print every block

It needs the I2C interface switched on (`raspi-config` on Raspberry Pi
OS) and access to the device (group `i2c`). It talks to the chip in the
clear; see above for what that means.

With another toolchain, link `pico_se050` alone and give it your own bus:

(or compile the files `src/*.c` into your build with `src/` on the
include path; `se050_unverified.c` adds nothing unless
`SE050_UNVERIFIED` is defined):

```c
#include "se050_apdu.h"

/* your I2C, for your microcontroller */
static int my_read_reg(void *ctx, uint8_t addr, uint8_t reg, uint8_t *buf, size_t len);
static int my_write_reg(void *ctx, uint8_t addr, uint8_t reg, const uint8_t *buf, size_t len);
static int my_read(void *ctx, uint8_t addr, uint8_t *buf, size_t len);
static int my_write(void *ctx, uint8_t addr, const uint8_t *buf, size_t len);
static void my_delay(void *ctx, uint32_t ms);
static uint32_t my_now(void *ctx); /* optional: milliseconds since boot */

struct i2c_bus bus = {.read_reg = my_read_reg, .write_reg = my_write_reg,
                      .read = my_read, .write = my_write, .delay_ms = my_delay,
                      .now_ms = my_now};
struct se050_t1 t;
static uint8_t answer[SE050_BUFFER_SIZE]; /* the answer buffer is yours */
uint8_t ver[16];
size_t len;
uint16_t sw;

se050_t1_init(&t, &bus, SE050_I2C_ADDR);
se050_set_buffer(&t, answer, sizeof(answer));
if (se050_select(&t, ver, sizeof(ver), &len, &sw) == SE050_T1_OK && sw == 0x9000) {
  /* ver holds the applet's VersionInfo */
}
```

Through a Platform SCP03 channel, with the application's own keys and 8
random bytes of its own for the host challenge:

```c
#include "se050_scp03.h"

struct se050_scp03 scp;
if (se050_scp03_open(&t, &scp, &keys, host_challenge, &sw) == SE050_T1_OK) {
  /* se050_get_random and the others now go through the channel */
}
se050_scp03_close(&t, &scp);
```

`examples/pico_scp03` does this on a Pico with the SE050E's published
default keys, to try the channel on a part: once per power-up, and not
again after a failure. Those keys protect nothing (see above).

Set `t.idle` to feed a watchdog during long waits. Every call is bounded by
`t.budget_ms`: by the bus's clock, transfers included, if the bus has
`now_ms` (the Pico and Linux ports do), and otherwise counted in the delays between
polls only, so that the transfers' own time comes on top.

The library keeps no state of its own: everything is in `struct se050_t1`
and the answer buffer you give it, both zeroed of the last exchange before
a call returns (an answer of an unexpected form is kept for
`se050_last_answer` until the next command). Calls on one chip are not
reentrant. While a Platform SCP03 channel is attached, `se050_t1_transceive`
and `se050_t1_transceive_once` are refused, so nothing goes around it.

## Tests

    make test

builds and runs the tests twice, plainly and with
`-fsanitize=address,undefined`. A C11 compiler is all it needs.

    make test-linux

on Linux tests `port/linux` and `se050_info` the same way: their calls to
the kernel are redirected to the model (`test/fake_i2cdev.h`), so no I2C
adapter is needed.

Test names that carry an issue number (#73, #80, #82, #84) refer to issues
of whoami-usb, the project the driver was taken out of, where the case was
found. That project is not public, and the numbers are not issues of this
repository.

## Not affiliated

pico-se050 is an independent project. It is not made, endorsed or supported
by NXP Semiconductors or Raspberry Pi Ltd. EdgeLock and SE050 are
trademarks of NXP; Raspberry Pi and Pico are trademarks of Raspberry Pi Ltd.

## Licence

Apache License 2.0, see `LICENSE` and `NOTICE`.

No code from NXP's Plug & Trust middleware or from other implementations
was copied; they were read, together with NXP's documents, as references
for the protocol's facts, and each fact cites its source in the code.
