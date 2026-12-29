/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The run of examples/pico_verify (verify_run.c) against the model: that
 * it sends nothing outside the list of what may reach the chip, leaves
 * the chip as it found it, and stops where it says it does. The model
 * does no elliptic curve arithmetic, so what the report says about the
 * signature and the shared secret is the model's, not a chip's.
 *
 *   make test-verify
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "fake_se050.h"
#include "se050_apdu.h"
#include "verify_run.h"

static char report[32768];
static size_t report_len;
static int failures, checks;

#if defined(__GNUC__)
static int collect(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#endif

static int collect(const char *fmt, ...) {
  va_list ap;
  int n;

  va_start(ap, fmt);
  n = vsnprintf(report + report_len, sizeof(report) - report_len, fmt, ap);
  va_end(ap);
  if (n > 0) report_len += (size_t) n < sizeof(report) - report_len ? (size_t) n : sizeof(report) - report_len - 1;
  return n;
}

static void check(const char *what, int ok) {
  checks++;
  if (!ok) failures++;
  printf("%-4s %s\n", ok ? "ok" : "FAIL", what);
}

static struct fake_se050 fake;
static struct se050_t1 t;
static uint8_t answer[SE050_BUFFER_SIZE];
static uint8_t content[300];

static void start(void) {
  struct i2c_bus bus;

  fake_se050_init(&fake);
  fake.long_tlv = true; /* as the part writes lengths */
  memset(content, 0xAB, sizeof(content));
  fake.ids[fake.nids++] = 0xF0000101;
  fake.obj_id = 0xF0000101;
  fake.obj_data = content;
  fake.obj_len = sizeof(content);
  bus = fake_se050_bus(&fake);
  se050_t1_init(&t, &bus, SE050_I2C_ADDR);
  se050_set_buffer(&t, answer, sizeof(answer));
  report_len = 0;
  report[0] = 0;
}

/* start(), with the key commands on the model's list of what may be sent. */
static void start_keys(void) {
  start();
  fake.key_cmds = true;
}

#ifdef SE050_UNVERIFIED
/* start_keys(), with the command of se050_unverified.h on that list too. */
static void start_unverified(void) {
  start_keys();
  fake.unverified = true;
}
#endif

static int has(const char *s) {
  return strstr(report, s) != NULL;
}

#ifdef SE050_UNVERIFIED
/* The run with a policy set. */
static void policy_runs(void) {
  int r;

  /* with a policy set */
  start_unverified();
  r = verify_run(&t, VERIFY_POLICY, collect);
  check("policy: the run goes to the end", r == 0 && has("ran to the end"));
  check("policy: one pair generated with a set, used and deleted",
        fake.policy_cmds == 1 && fake.gen_cmds == 0 && fake.ecdh_cmds == 1 && fake.delete_cmds == 1);
  check("policy: signing was tried once and refused, and the report says so",
        fake.sign_cmds == 1 && has("SW 6986") && has("refused, as expected") && !has("THE CHIP SIGNED"));
  check("policy: the report has the set, the command and the attributes' policy bytes",
        has("policy set (all other users: key agreement, read, delete): 08 00 00 00 00 04 24 00 00") &&
            has("command: 80 01 61 00 14 11 09 08 00 00 00 00 04 24 00 00 41 04 7b 5e 05 00 42 01 03") &&
            has("policy bytes (9): 08 00 00 00 00 04 24 00 00"));
  check("policy: the chip holds what it held before", fake.nids == 4 && fake.nkeys == 0);
  check("policy: nothing outside the list of what may reach the chip", fake.forbidden == 0 && fake.unknown_apdus == 0);
  fputs(report, stdout);

  start_unverified();
  r = verify_run(&t, VERIFY_READS | VERIFY_KEYS | VERIFY_POLICY, collect);
  check("keys and policy in one run: both pairs made and deleted, one after the other",
        r == 0 && fake.gen_cmds == 1 && fake.policy_cmds == 1 && fake.delete_cmds == 2 && fake.nkeys == 0 && fake.forbidden == 0);

  start_unverified();
  fake.ids[fake.nids++] = VERIFY_KEY_ID;
  r = verify_run(&t, VERIFY_POLICY, collect);
  check("policy: an object under the identifier already: nothing generated, nothing deleted",
        r != 0 && fake.policy_cmds == 0 && fake.delete_cmds == 0 && fake.nids == 5 && has("there already"));

  start_unverified();
  fake.mute_before = 3; /* SELECT and CheckObjectExists go first: the third command is generate */
  r = verify_run(&t, VERIFY_POLICY, collect);
  check("policy: generate is lost on its way: the run stops, sent once, nothing else",
        r != 0 && fake.policy_cmds == 0 && fake.delete_cmds == 0 && has("may or may not have run") && has("not sent again") &&
            fake.forbidden == 0);
}

/* The run with a session. */
static void session_runs(void) {
  int r;

  /* with a session */
  start_unverified();
  r = verify_run(&t, VERIFY_SESSION, collect);
  check("session: the run goes to the end", r == 0 && has("ran to the end"));
  check("session: one UserID written, one pair generated with a set, one session opened and closed",
        fake.userid_cmds == 1 && fake.policy_cmds == 1 && fake.session_create_cmds == 1 && fake.session_verify_cmds == 1 &&
            fake.session_close_cmds == 1);
  check("session: ECDH refused before and after the session, and done once in it",
        fake.ecdh_cmds == 3 && has("outside a session: ECDH (only the UserID's rule allows it): -") &&
            has("after the session: ECDH: -") && !has("THE CHIP AGREED") && !has("THE CHIP SIGNED"));
  check("session: deleting was refused in the session and done outside it, for both objects",
        fake.delete_cmds == 3 && has("refused, as expected") && !has("held in the session too") && !has("STILL ON THE CHIP"));
  check("session: the report has the UserID's command, its attributes and the pair's policy set",
        has("80 41 07 00 1b 11 09 08 00 00 00 00 00 04 00 00 41 04 7b 5e 05 01 42 08 70 69 63 6f 2d 70 69 6e") &&
            has("type 0c, authentication indicator 02") &&
            has("delete; the UserID: key agreement, read): 08 00 00 00 00 00 04 00 00 08 7b 5e 05 01 04 20 00 00"));
  check("session: the chip holds what it held before, and no session", fake.nids == 4 && fake.nkeys == 0 && fake.nuserids == 0 &&
                                                                        fake.sessions[0].state == 0);
  check("session: nothing outside the list of what may reach the chip", fake.forbidden == 0 && fake.unknown_apdus == 0);
  fputs(report, stdout);

  start_unverified();
  fake.ids[fake.nids++] = VERIFY_PIN_ID;
  r = verify_run(&t, VERIFY_SESSION, collect);
  check("session: an object under the UserID's identifier already: nothing written, nothing deleted",
        r != 0 && fake.userid_cmds == 0 && fake.policy_cmds == 0 && fake.delete_cmds == 0 && fake.nids == 5 && has("there already"));

  start_unverified();
  fake.mute_before = 5; /* SELECT, two CheckObjectExists and GetFreeMemory go first: the fifth command is WriteUserID */
  r = verify_run(&t, VERIFY_SESSION, collect);
  check("session: WriteUserID is lost on its way: the run stops, sent once, nothing else",
        r != 0 && fake.userid_cmds == 0 && fake.policy_cmds == 0 && has("may or may not have run") && has("not sent again") &&
            fake.forbidden == 0);

  start_unverified();
  fake.nkeys = FAKE_SE050_KEYS; /* no room for the pair: the UserID is deleted again */
  r = verify_run(&t, VERIFY_SESSION, collect);
  check("session: the pair is refused: no session is opened, the UserID is deleted, the run says it did not go as meant",
        r != 0 && fake.userid_cmds == 1 && fake.session_create_cmds == 0 && fake.nuserids == 0 && fake.nids == 4 &&
            fake.forbidden == 0);

  start_unverified();
  fake.session_id_len = 7; /* CreateSession's answer has another form: the run stops, and cleanup takes both away */
  r = verify_run(&t, VERIFY_SESSION, collect);
  check("session: the session does not open and the run stops with both objects on the chip",
        r != 0 && fake.nuserids == 1 && fake.nkeys == 1 && has("VERIFY_CLEANUP"));
  fake_se050_power_cycle(&fake);
  {
    struct i2c_bus bus = fake_se050_bus(&fake);

    se050_t1_init(&t, &bus, SE050_I2C_ADDR);
    se050_set_buffer(&t, answer, sizeof(answer));
  }
  r = verify_run(&t, VERIFY_CLEANUP, collect);
  check("cleanup: after a power cycle the pair and the UserID left behind are deleted, and nothing else",
        r == 0 && fake.nuserids == 0 && fake.nkeys == 0 && fake.nids == 4 && fake.forbidden == 0);
}
#endif

int main(void) {
  int r;

  /* reads only: the default image */
  start();
  r = verify_run(&t, VERIFY_READS, collect);
  check("reads: the run goes to the end", r == 0 && has("ran to the end"));
  check("reads: nothing outside the list of what may reach the chip, nothing unknown to the model",
        fake.forbidden == 0 && fake.unknown_apdus == 0);
  check("reads: no command that changes the chip was sent",
        fake.gen_cmds == 0 && fake.delete_cmds == 0 && fake.sign_cmds == 0 && fake.ecdh_cmds == 0 && fake.nids == 4);
  check("reads: every object listed was asked for its type, size and contents",
        fake.type_cmds == 4 && fake.size_cmds == 4 && fake.object_cmds == 5 && fake.time_cmds == 1);
  check("reads: the unique identifier and the contents are not in the report",
        has("18 bytes, not shown") && !has("c0 c1 c2 c3") && !has("ab ab ab"));
  fputs(report, stdout);

  start();
  r = verify_run(&t, VERIFY_READS | VERIFY_SHOW_IDENTITY, collect);
  check("reads, with the identity: they are in the report", r == 0 && has("c0 c1 c2 c3") && has("ab ab ab"));

  /* with the keys */
  start_keys();
  r = verify_run(&t, VERIFY_READS | VERIFY_KEYS, collect);
  check("keys: the run goes to the end", r == 0 && has("ran to the end"));
  check("keys: one pair generated, used and deleted", fake.gen_cmds == 1 && fake.sign_cmds == 1 && fake.verify_cmds == 2 &&
                                                       fake.ecdh_cmds == 1 && fake.delete_cmds == 1);
  check("keys: the chip holds what it held before", fake.nids == 4 && fake.nkeys == 0);
  check("keys: nothing outside the list of what may reach the chip", fake.forbidden == 0 && fake.unknown_apdus == 0);
  check("keys: the report has the verify results as the model gave them",
        has("result 01 (expected 01, good)") && has("result 02 (expected 02, not good)"));
  check("keys: the model's secret is not the public key's X, and the report says so", has("NOT the public key's X"));
  fputs(report, stdout);

#ifdef SE050_UNVERIFIED
  policy_runs();
  session_runs();
#endif

  /* the object is there already: nothing is touched */
  start_keys();
  fake.ids[fake.nids++] = VERIFY_KEY_ID;
  r = verify_run(&t, VERIFY_KEYS, collect);
  check("keys: an object under the identifier already: nothing generated, nothing deleted",
        r != 0 && fake.gen_cmds == 0 && fake.delete_cmds == 0 && fake.nids == 5 && has("there already"));

  /* ... until an image built to clean up deletes it, and only it */
  r = verify_run(&t, VERIFY_CLEANUP, collect);
  check("cleanup: the object left behind is deleted, and nothing else", r == 0 && fake.delete_cmds == 1 && fake.nids == 4 &&
                                                                         fake.forbidden == 0);
  report_len = 0;
  r = verify_run(&t, VERIFY_CLEANUP, collect);
  check("cleanup: with nothing left behind, nothing is deleted", r == 0 && fake.delete_cmds == 1 && has("nothing to delete"));

  /* the fate of generate is not known: no second try, nothing else sent */
  start_keys();
  fake.mute_before = 4; /* SELECT, CheckObjectExists and GetFreeMemory go first: the fourth command is generate */
  r = verify_run(&t, VERIFY_KEYS, collect);
  check("keys: generate is lost on its way: the run stops, and generate was sent once",
        r != 0 && fake.gen_cmds == 0 && fake.delete_cmds == 0 && has("may or may not have run") && has("not sent again"));
  check("... with nothing outside the list", fake.forbidden == 0);

  /* generate is refused */
  start_keys();
  fake.nkeys = FAKE_SE050_KEYS; /* the model has no room for another pair: 6A84 */
  r = verify_run(&t, VERIFY_KEYS, collect);
  check("keys: generate refused by the chip: reported, nothing deleted, the object not there",
        r == 0 && fake.gen_cmds == 1 && fake.delete_cmds == 0 && has("SW 6a84") && has("after the refusal"));

  printf("%d checks, %d failures\n", checks, failures);
  return failures != 0;
}
