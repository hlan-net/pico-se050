/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Runs ReadObject, ReadType, ReadSize and GetTimestamp (se050_apdu.h) and,
 * on request, the key commands (se050_p256.h) on an SE050 on I2C1 and
 * prints a report on USB serial, for the "Ran on a part" issue form. A run
 * of this verified them on an SE050E2 (docs/status.md); a run on another
 * part adds that part. With VERIFY_POLICY it runs the command of
 * se050_unverified.h, which a run of this verified on an SE050E2 too, with
 * the one policy set below.
 *
 * By default it only reads: GetTimestamp, the unique identifier, and
 * ReadType, ReadSize and ReadObject of the first objects ReadIDList
 * names. Nothing is written to the chip.
 *
 * Built with -DVERIFY_KEYS=ON it also CHANGES THE CHIP: it generates an
 * EC key pair on NIST P-256 as object VERIFY_KEY_ID (7B5E0500h, in the
 * range left to the application), reads its public key, signs a fixed
 * digest, verifies the signature, runs ECDH against the curve's base
 * point, and deletes the pair again. It checks first that the object does
 * not exist and touches nothing if it does. Every command that changes
 * the chip is sent at most once; if the fate of one is not known, the run
 * stops and says so, and the next run's first lines say what the chip
 * holds. Generating and deleting use up write cycles of the chip's flash:
 * do not run it in a loop. If a run stops between generating and
 * deleting, the pair stays on the chip and later runs will not touch it;
 * an image built with -DVERIFY_CLEANUP=ON deletes object VERIFY_KEY_ID
 * (and VERIFY_PIN_ID, below), and nothing else, if it is there.
 *
 * Built with -DVERIFY_POLICY=ON it CHANGES THE CHIP too, in the same way
 * and under the same identifier: it generates a pair WITH A POLICY SET
 * (all other users may agree on a key, read the public key and delete the
 * pair; nothing else), prints the object's attributes, reads the public
 * key, runs ECDH, tries to sign, which the set does not allow and an
 * SE050E2 refused with 6986, and deletes the pair. The set is one the library
 * takes only because it leaves the pair deletable. This image alone is
 * built with SE050_UNVERIFIED. Run the image with
 * VERIFY_KEYS first: this one builds on the commands that one shows.
 *
 * Built with -DVERIFY_SESSION=ON it CHANGES THE CHIP in one more way, and
 * runs commands NO PART HAS ANSWERED YET (se050_unverified.h, "Sessions"):
 * it writes a UserID (a PIN; the value "pico-pin", which guards nothing)
 * as object VERIFY_PIN_ID (7B5E0501h) with the policy "all other users may
 * delete", generates a pair as VERIFY_KEY_ID whose policy set lets all
 * other users delete it and only the UserID agree on a key and read the
 * public key, tries ECDH outside a session, which must be refused, opens
 * a session with the UserID, reads the public key, runs ECDH, tries to
 * sign and to delete in it, closes the session, and deletes the pair and
 * the UserID from outside a session. It touches nothing if either object
 * exists. Neither object can end up undeletable by what the library
 * sends: both are written with "all other users may delete", the UserID
 * has no maximum of attempts, and a session is gone with the power. If a
 * run stops early, power the board off and on and run an image built with
 * -DVERIFY_CLEANUP=ON, which deletes the two objects and nothing else.
 * Run the images with VERIFY_KEYS and VERIFY_POLICY first.
 *
 * The report leaves out what names the part (the unique identifier, the
 * contents of the objects NXP provisioned) unless built with
 * -DVERIFY_SHOW_IDENTITY=ON. The public key and signature of the pair
 * generated here are printed: the pair is deleted at the end. To check
 * the signature off the chip, with Python's "cryptography":
 *
 *   from cryptography.hazmat.primitives.asymmetric import ec, utils
 *   from cryptography.hazmat.primitives import hashes
 *   pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex("04..."))
 *   pub.verify(bytes.fromhex("30..."), bytes.fromhex("e7a59c..."), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
 *
 * Everything goes in the clear, with no Platform SCP03 channel: the bus
 * must be trusted, and the key made here is for the test only.
 *
 * It runs once per power-up, after the serial port is opened, and never
 * again until the next power cycle.
 *
 * ENA_PIN: as in examples/pico_scp03.
 */
#include <stdio.h>

#include "pico/stdio_usb.h"
#include "pico/stdlib.h"

#include "i2c_bus_pico.h"
#include "se050_apdu.h"
#include "verify_run.h"

static const struct i2c_bus_pico cfg = {.i2c = i2c1, .sda = 2, .scl = 3, .pull_up = true};

#ifndef ENA_PIN
#define ENA_PIN -1
#endif
#define ENA_SETTLE_MS 10 /* 10 ms was always enough on the part (docs/se050.md) */

#ifndef VERIFY_STEPS
#define VERIFY_STEPS VERIFY_READS
#endif

int main(void) {
  struct i2c_bus bus;
  struct se050_t1 t;
  static uint8_t answer[SE050_BUFFER_SIZE];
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

  r = verify_run(&t, VERIFY_STEPS, printf);
  printf("%s; stopped until the next power cycle\n", r ? "the run stopped early" : "done");
  for (;;) sleep_ms(1000);
}
