/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See verify_run.h and main.c.
 */
#include "verify_run.h"

#include <stdbool.h>
#include <string.h>

#include "se050_apdu.h"
#include "se050_p256.h"
#ifdef SE050_UNVERIFIED
#include "se050_unverified.h"
#endif
#include "se050_version.h"

static verify_print out;

/* Zero what was printed or compared, through a volatile pointer: a plain
 * memset of memory that is not read again may be removed by the compiler. */
static void forget(void *p, size_t n) {
  volatile uint8_t *v = p;

  while (n--) *v++ = 0;
}

static void hex(const uint8_t *b, size_t n) {
  for (size_t i = 0; i < n; i++) out(" %02x", b[i]);
}

/* One line per command: its name, the result, the status word and the
 * time the call took by the bus's clock (0 without one). True if the
 * chip answered with 9000 and the answer had the expected form. */
static bool line(const struct se050_t1 *t, const char *what, int r, uint16_t sw) {
  out("%s: %d (%s), SW %04x, %lu ms", what, r, se050_strerror(r), sw, (unsigned long) t->stats.took_ms);
  if (t->stats.wtx) out(", %u WTX", t->stats.wtx);
  if (t->stats.resent || t->stats.bad_blocks) out(", %u resent, %u bad blocks", t->stats.resent, t->stats.bad_blocks);
  return r == SE050_T1_OK;
}

/* The transport failed, or the answer had another form: the run ends.
 * A status word other than 9000 is an answer, and the run goes on. */
static bool fatal(const struct se050_t1 *t, int r) {
  size_t n;
  const uint8_t *a;

  if (r == SE050_T1_OK || r == SE050_ERR_SW) return false;
  if (r == SE050_ERR_FORMAT) {
    a = se050_last_answer(t, &n);
    out("  the answer as it came (%u bytes):", (unsigned) n);
    hex(a, n > 96 ? 96 : n);
    out("\n");
  }
  if (r == SE050_T1_ERR_UNKNOWN) out("  the command may or may not have run (cause %d, %s)\n", t->cause, se050_t1_strerror(t->cause));
  return true;
}

static int reads(struct se050_t1 *t, unsigned steps) {
  static uint8_t data[SE050_RSP_MAX];
  uint8_t ts[SE050_TIMESTAMP_LEN], uid[SE050_UNIQUE_ID_LEN], type, transient, more;
  uint32_t ids[24];
  uint64_t size;
  size_t n, len;
  uint16_t sw;
  bool show = (steps & VERIFY_SHOW_IDENTITY) != 0;
  int r;

  out("\n[reads] the commands that only read\n");
  r = se050_get_timestamp(t, ts, &sw);
  if (line(t, "GetTimestamp", r, sw)) {
    out(":");
    hex(ts, sizeof(ts));
  }
  out("\n");
  if (fatal(t, r)) return -1;

  r = se050_read_unique_id(t, uid, &sw);
  if (line(t, "ReadObject 7fff0206 (unique identifier)", r, sw)) {
    out(": 18 bytes");
    if (show) {
      out(":");
      hex(uid, sizeof(uid));
    } else {
      out(", not shown");
    }
  }
  forget(uid, sizeof(uid));
  out("\n");
  if (fatal(t, r)) return -1;

  r = se050_read_id_list(t, 0, ids, sizeof(ids) / sizeof(ids[0]), &n, &more, &sw);
  line(t, "ReadIDList (to choose the objects)", r, sw);
  out(": %u objects, more %02x\n", (unsigned) n, more);
  if (r == SE050_T1_ERR_OVERFLOW) n = 0; /* more than this run takes: go on without the list */
  else if (fatal(t, r)) return -1;

  for (size_t i = 0; i < n; i++) {
    out("object %08lx\n", (unsigned long) ids[i]);
    r = se050_read_type(t, ids[i], &type, &transient, &sw);
    if (line(t, "  ReadType", r, sw)) out(": type %02x, transient indicator %02x", type, transient);
    out("\n");
    if (fatal(t, r)) return -1;
    r = se050_read_size(t, ids[i], &size, &sw);
    if (line(t, "  ReadSize", r, sw)) out(": %llu", (unsigned long long) size);
    out("\n");
    if (fatal(t, r)) return -1;
    r = se050_read_object(t, ids[i], data, sizeof(data), &len, &sw);
    if (line(t, "  ReadObject", r, sw)) {
      out(": %u bytes", (unsigned) len);
      if (show) {
        out(":");
        hex(data, len);
      } else if (len) {
        out(", first byte %02x, the rest not shown", data[0]);
      }
    }
    out("\n");
    forget(data, sizeof(data));
    if (r == SE050_T1_ERR_OVERFLOW) continue; /* an object larger than SE050_RSP_MAX: the chip answered */
    if (fatal(t, r)) return -1;
  }
  return 0;
}

/* What the chip holds under an identifier now. */
static int state_of(struct se050_t1 *t, uint32_t id, const char *when, uint8_t *exists) {
  uint16_t sw;
  int r = se050_check_object_exists(t, id, exists, &sw);

  line(t, when, r, sw);
  out(": result %02x (%s)\n", *exists,
      *exists == SE050_RESULT_SUCCESS ? "exists" : *exists == SE050_RESULT_FAILURE ? "does not exist" : "?");
  return fatal(t, r) || r != SE050_T1_OK ? -1 : 0;
}

/* ... under the key's. */
static int state(struct se050_t1 *t, const char *when, uint8_t *exists) {
  return state_of(t, VERIFY_KEY_ID, when, exists);
}

static void memory(struct se050_t1 *t, const char *when) {
  uint32_t bytes;
  bool or_more;
  uint16_t sw;
  int r = se050_get_free_memory(t, SE050_MEM_PERSISTENT, &bytes, &or_more, &sw);

  line(t, when, r, sw);
  out(": %lu%s bytes\n", (unsigned long) bytes, or_more ? " or more" : "");
}

/* The base point G of NIST P-256 as the other side's public key (SEC 2,
 * 2.4.2): the shared secret with G is the X coordinate of the pair's own
 * public key, which the run can then compare. */
static const uint8_t base_point[SE050_P256_PUBLIC_LEN] = {
    0x04, 0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
    0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96, 0x4F,
    0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16, 0x2B, 0xCE,
    0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5};
/* SHA-256 of the 17 bytes "pico-se050 verify" (no newline) */
static const uint8_t digest[SE050_P256_DIGEST_LEN] = {
    0xE7, 0xA5, 0x9C, 0xB6, 0xA5, 0x84, 0x0A, 0x45, 0x3E, 0xB1, 0x38, 0xA9, 0x12, 0x7A, 0xE4, 0x7C,
    0xA4, 0xC2, 0xE2, 0x32, 0xC4, 0x40, 0x96, 0x9B, 0x93, 0xAA, 0x16, 0x48, 0x90, 0x5D, 0xF2, 0xCE};

static int keys(struct se050_t1 *t) {
  uint8_t pub[SE050_P256_PUBLIC_LEN], sig[SE050_P256_SIGNATURE_MAX], secret[SE050_P256_SECRET_LEN], other[SE050_P256_DIGEST_LEN];
  uint8_t exists, result, type, transient;
  bool have_pub = false;
  size_t n = 0;
  uint16_t sw;
  int r, ret = 0;

  out("\n[keys] a key pair on NIST P-256 as object %08lx: THIS CHANGES THE CHIP\n", (unsigned long) VERIFY_KEY_ID);
  if (state(t, "CheckObjectExists before", &exists)) return -1;
  if (exists != SE050_RESULT_FAILURE) {
    out("the object is there already, or the chip did not say: nothing is generated and nothing deleted\n");
    out("if an earlier run of this example left it, build with -DVERIFY_CLEANUP=ON to delete it\n");
    return -1;
  }
  memory(t, "GetFreeMemory before");

  r = se050_p256_generate(t, VERIFY_KEY_ID, &sw);
  line(t, "WriteECKey (generate)", r, sw);
  out("\n");
  if (fatal(t, r)) {
    /* sent at most once; whether the pair is there is for the next power-up to ask */
    out("not sent again. Run once more after a power cycle: the first lines then say whether the object exists\n");
    return -1;
  }
  if (r != SE050_T1_OK) {
    if (state(t, "CheckObjectExists after the refusal", &exists)) return -1;
    return exists == SE050_RESULT_FAILURE ? 0 : -1;
  }

  /* From here the pair exists, and the run ends by deleting it unless the
   * transport fails. */
  if (state(t, "CheckObjectExists after generating", &exists)) return -1;
  memory(t, "GetFreeMemory with the pair");
  r = se050_read_type(t, VERIFY_KEY_ID, &type, &transient, &sw);
  if (line(t, "ReadType", r, sw)) out(": type %02x, transient indicator %02x", type, transient);
  out("\n");
  if (fatal(t, r)) return -1;

  r = se050_p256_public_key(t, VERIFY_KEY_ID, pub, &sw);
  if (line(t, "ReadObject (public key)", r, sw)) {
    have_pub = true;
    out(":");
    hex(pub, sizeof(pub));
  }
  out("\n");
  if (fatal(t, r) && r != SE050_ERR_FORMAT) return -1;

  out("digest:");
  hex(digest, sizeof(digest));
  out("\n");
  r = se050_p256_sign(t, VERIFY_KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  if (line(t, "ECDSASign", r, sw)) {
    out(": %u bytes:", (unsigned) n);
    hex(sig, n);
  }
  out("\n");
  if (fatal(t, r) && r != SE050_ERR_FORMAT) return -1;

  if (r == SE050_T1_OK && n >= SE050_P256_SIGNATURE_MIN) {
    r = se050_p256_verify(t, VERIFY_KEY_ID, digest, sig, n, &result, &sw);
    if (line(t, "ECDSAVerify of that signature", r, sw)) out(": result %02x (expected 01, good)", result);
    out("\n");
    if (fatal(t, r) && r != SE050_ERR_FORMAT) return -1;
    memcpy(other, digest, sizeof(other));
    other[0] ^= 0x01;
    r = se050_p256_verify(t, VERIFY_KEY_ID, other, sig, n, &result, &sw);
    if (line(t, "ECDSAVerify over another digest", r, sw)) out(": result %02x (expected 02, not good)", result);
    out("\n");
    if (fatal(t, r) && r != SE050_ERR_FORMAT) return -1;
  }

  r = se050_p256_ecdh(t, VERIFY_KEY_ID, base_point, secret, &sw);
  if (line(t, "ECDH with the base point", r, sw)) {
    /* the secret with G is public (the key's own X), so it can be compared, but it is not printed */
    out(": 32 bytes, %s", !have_pub ? "not compared" : !memcmp(secret, pub + 1, 32) ? "equal to the public key's X, as expected"
                                                                                  : "NOT the public key's X");
  }
  out("\n");
  forget(secret, sizeof(secret));
  if (fatal(t, r) && r != SE050_ERR_FORMAT) return -1;

  r = se050_delete_object(t, VERIFY_KEY_ID, &sw);
  line(t, "DeleteSecureObject", r, sw);
  out("\n");
  if (fatal(t, r)) {
    out("not sent again. Run once more after a power cycle: the first lines then say whether the object exists\n");
    return -1;
  }
  if (state(t, "CheckObjectExists after deleting", &exists)) return -1;
  if (exists != SE050_RESULT_FAILURE) {
    out("THE KEY PAIR %08lx IS STILL ON THE CHIP\n", (unsigned long) VERIFY_KEY_ID);
    ret = -1;
  }
  memory(t, "GetFreeMemory after");
  return ret;
}

/* What the report says about a shared secret with the base point. */
static const char *secret_note(bool have_pub, const uint8_t *secret, const uint8_t *pub) {
  if (!have_pub) return "not compared";
  if (!memcmp(secret, pub + 1, SE050_P256_SECRET_LEN)) return "equal to the public key's X, as expected";
  return "NOT the public key's X";
}

/* Nothing is under the key's identifier: true. Otherwise the run must not
 * touch what is there. */
static bool absent_before(struct se050_t1 *t) {
  uint8_t exists;

  if (state(t, "CheckObjectExists before", &exists)) return false;
  if (exists == SE050_RESULT_FAILURE) return true;
  out("the object is there already, or the chip did not say: nothing is generated and nothing deleted\n");
  out("if an earlier run of this example left it, build with -DVERIFY_CLEANUP=ON to delete it\n");
  return false;
}

/* Delete the pair and see that it is gone. */
static int delete_pair(struct se050_t1 *t, const char *what) {
  uint8_t exists;
  uint16_t sw;
  int r = se050_delete_object(t, VERIFY_KEY_ID, &sw);

  line(t, what, r, sw);
  out("\n");
  if (fatal(t, r)) {
    out("not sent again. Run once more after a power cycle: the first lines then say whether the object exists\n");
    return -1;
  }
  if (state(t, "CheckObjectExists after deleting", &exists)) return -1;
  if (exists != SE050_RESULT_FAILURE) {
    out("THE KEY PAIR %08lx IS STILL ON THE CHIP\n", (unsigned long) VERIFY_KEY_ID);
    return -1;
  }
  return 0;
}

/* The attributes of the pair, and the policy bytes in them. -1 if the
 * run must end. */
static int attributes_of(struct se050_t1 *t, uint32_t id, const char *what) {
  uint8_t attr[96];
  struct se050_attributes a;
  size_t len;
  uint16_t sw;
  int r = se050_read_attributes(t, id, attr, sizeof(attr), &len, &sw);

  if (line(t, what, r, sw)) {
    out(": %u bytes:", (unsigned) len);
    hex(attr, len);
    if (se050_parse_attributes(attr, len, &a) == SE050_T1_OK) {
      out("\n  type %02x, authentication indicator %02x, origin %02x, policy bytes (%u):", a.type, a.auth, a.origin,
          (unsigned) a.policy_len);
      hex(a.policy, a.policy_len);
    }
  }
  out("\n");
  return fatal(t, r) && r != SE050_ERR_FORMAT && r != SE050_T1_ERR_OVERFLOW ? -1 : 0;
}

static int policy_attributes(struct se050_t1 *t) {
  return attributes_of(t, VERIFY_KEY_ID, "ReadAttributes");
}

/* What the set allows (the public key read, ECDH) and what it does not
 * (signing). -1 if the run must end; *held false if the chip signed. */
static int policy_use(struct se050_t1 *t, bool *held) {
  uint8_t pub[SE050_P256_PUBLIC_LEN];
  uint8_t sig[SE050_P256_SIGNATURE_MAX];
  uint8_t secret[SE050_P256_SECRET_LEN];
  bool have_pub = false;
  size_t n = 0;
  uint16_t sw;
  int r = se050_p256_public_key(t, VERIFY_KEY_ID, pub, &sw);

  if (line(t, "ReadObject (public key; the set allows it)", r, sw)) {
    have_pub = true;
    out(":");
    hex(pub, sizeof(pub));
  }
  out("\n");
  if (fatal(t, r) && r != SE050_ERR_FORMAT) return -1;

  r = se050_p256_ecdh(t, VERIFY_KEY_ID, base_point, secret, &sw);
  if (line(t, "ECDH with the base point (the set allows it)", r, sw)) out(": 32 bytes, %s", secret_note(have_pub, secret, pub));
  out("\n");
  forget(secret, sizeof(secret));
  if (fatal(t, r) && r != SE050_ERR_FORMAT) return -1;

  r = se050_p256_sign(t, VERIFY_KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  if (line(t, "ECDSASign (the set does NOT allow it)", r, sw)) {
    out(": THE CHIP SIGNED, %u bytes: the policy did not hold", (unsigned) n);
    *held = false;
  } else if (r == SE050_ERR_SW) {
    out(": refused, as expected");
  }
  out("\n");
  return fatal(t, r) && r != SE050_ERR_FORMAT ? -1 : 0;
}

/* A pair made with a policy set: key agreement, reading and deleting
 * for all other users, and nothing else. What the run shows: that the
 * chip takes the set, where the attributes keep it, that what the set
 * allows works, what the chip answers to what it does not allow (signing),
 * and that the pair can be deleted again. */
static int policy(struct se050_t1 *t) {
  static const struct se050_policy_rule rules[] = {
      {SE050_USER_ANY, SE050_ALLOW_KA | SE050_ALLOW_READ | SE050_ALLOW_DELETE}};
  uint8_t set[SE050_POLICY_MAX];
  uint8_t cmd[SE050_CMD_P256_GENERATE_POLICY_MAX];
  uint8_t exists;
  bool held = true;
  size_t len;
  uint16_t sw;
  int r;

  out("\n[policy] a key pair with a policy set as object %08lx: THIS CHANGES THE CHIP\n", (unsigned long) VERIFY_KEY_ID);
  if (!absent_before(t)) return -1;
  if (se050_policy_encode(rules, 1, SE050_RULES_P256, set, &len) != SE050_T1_OK) return -1;
  out("policy set (all other users: key agreement, read, delete):");
  hex(set, len);
  len = se050_cmd_p256_generate_policy(VERIFY_KEY_ID, set, len, cmd);
  out("\ncommand:");
  hex(cmd, len);
  out("\n");

  r = se050_p256_generate_with_policy(t, VERIFY_KEY_ID, rules, 1, &sw);
  line(t, "WriteECKey (generate) with the policy set", r, sw);
  out("\n");
  if (fatal(t, r)) {
    out("not sent again. Run once more after a power cycle: the first lines then say whether the object exists\n");
    return -1;
  }
  if (r != SE050_T1_OK) {
    if (state(t, "CheckObjectExists after the refusal", &exists)) return -1;
    return exists == SE050_RESULT_FAILURE ? 0 : -1;
  }

  /* From here the pair exists, and the run ends by deleting it unless the
   * transport fails. */
  if (state(t, "CheckObjectExists after generating", &exists)) return -1;
  if (policy_attributes(t) || policy_use(t, &held)) return -1;
  if (delete_pair(t, "DeleteSecureObject (the set allows it)")) return -1;
  return held ? 0 : -1;
}

#ifdef SE050_UNVERIFIED
/* ---- a session opened with a UserID ------------------------------------ */

/* The example's UserID value: "pico-pin". It is in this file and in the
 * report, and guards nothing: the UserID and the key are deleted at the end. */
static const uint8_t pin[8] = {'p', 'i', 'c', 'o', '-', 'p', 'i', 'n'};

/* Delete object id if it is there, outside a session, and see that it is
 * gone. -1 if the run must end or the object stayed. */
static int remove_object(struct se050_t1 *t, uint32_t id, const char *what) {
  uint8_t exists;
  uint16_t sw;
  int r;

  if (state_of(t, id, "CheckObjectExists", &exists)) return -1;
  if (exists != SE050_RESULT_SUCCESS) return 0;
  r = se050_delete_object(t, id, &sw);
  line(t, what, r, sw);
  out("\n");
  if (fatal(t, r)) {
    out("not sent again. Run once more after a power cycle: the first lines then say whether the object exists\n");
    return -1;
  }
  if (state_of(t, id, "CheckObjectExists after deleting", &exists)) return -1;
  if (exists != SE050_RESULT_FAILURE) {
    out("OBJECT %08lx IS STILL ON THE CHIP\n", (unsigned long) id);
    return -1;
  }
  return 0;
}

/* ECDH with the base point, where the rules say it must be refused. */
static int ecdh_refused(struct se050_t1 *t, const char *what, bool *held) {
  uint8_t secret[SE050_P256_SECRET_LEN];
  uint16_t sw;
  int r = se050_p256_ecdh(t, VERIFY_KEY_ID, base_point, secret, &sw);

  if (line(t, what, r, sw)) {
    out(": THE CHIP AGREED ON A KEY: the policy did not hold");
    *held = false;
  } else if (r == SE050_ERR_SW) {
    out(": refused, as expected");
  }
  out("\n");
  forget(secret, sizeof(secret));
  return fatal(t, r) && r != SE050_ERR_FORMAT ? -1 : 0;
}

/* What the UserID's rule allows in the session (the public key read,
 * ECDH) and what it does not (signing, deleting). -1 if the run must end. */
static int session_use(struct se050_t1 *t, bool *held) {
  uint8_t pub[SE050_P256_PUBLIC_LEN];
  uint8_t sig[SE050_P256_SIGNATURE_MAX];
  uint8_t secret[SE050_P256_SECRET_LEN];
  uint8_t exists;
  bool have_pub = false;
  size_t n = 0;
  uint16_t sw;
  int r = se050_p256_public_key(t, VERIFY_KEY_ID, pub, &sw);

  if (line(t, "in the session: ReadObject (public key; the UserID's rule allows it)", r, sw)) {
    have_pub = true;
    out(":");
    hex(pub, sizeof(pub));
  }
  out("\n");
  if (fatal(t, r) && r != SE050_ERR_FORMAT) return -1;

  r = se050_p256_ecdh(t, VERIFY_KEY_ID, base_point, secret, &sw);
  if (line(t, "in the session: ECDH with the base point (the rule allows it)", r, sw)) {
    out(": 32 bytes, %s", secret_note(have_pub, secret, pub));
  } else {
    *held = false;
  }
  out("\n");
  forget(secret, sizeof(secret));
  if (fatal(t, r) && r != SE050_ERR_FORMAT) return -1;

  r = se050_p256_sign(t, VERIFY_KEY_ID, digest, sig, sizeof(sig), &n, &sw);
  if (line(t, "in the session: ECDSASign (the rule does NOT allow it)", r, sw)) {
    out(": THE CHIP SIGNED, %u bytes: the policy did not hold", (unsigned) n);
    *held = false;
  } else if (r == SE050_ERR_SW) {
    out(": refused, as expected");
  }
  out("\n");
  if (fatal(t, r) && r != SE050_ERR_FORMAT) return -1;

  r = se050_delete_object(t, VERIFY_KEY_ID, &sw);
  if (line(t, "in the session: DeleteSecureObject (the UserID's rule does NOT allow it; the rule for all others does)", r, sw)) {
    out(": deleted: the rule for all other users held in the session too");
    *held = false;
  } else if (r == SE050_ERR_SW) {
    out(": refused, as expected");
  }
  out("\n");
  if (fatal(t, r)) return -1;
  r = se050_check_object_exists(t, VERIFY_KEY_ID, &exists, &sw);
  line(t, "in the session: CheckObjectExists of the pair", r, sw);
  out(": result %02x\n", exists);
  return fatal(t, r) ? -1 : 0;
}

static const char session_left[] =
    "the chip may hold a session; it ends with the power. Run with -DVERIFY_CLEANUP=ON after a power cycle\n";
static const char once_only[] =
    "not sent again. Run once more after a power cycle: the first lines then say whether the objects exist\n";

/* Neither object is there: write the UserID. 1 if it now exists, 0 if
 * the chip refused it and holds nothing, -1 if the run must end. */
static int session_userid(struct se050_t1 *t) {
  uint8_t cmd[SE050_CMD_USERID_CREATE_MAX];
  uint8_t exists;
  size_t len;
  uint16_t sw;
  int r;

  if (!absent_before(t)) return -1;
  if (state_of(t, VERIFY_PIN_ID, "CheckObjectExists of the UserID before", &exists)) return -1;
  if (exists != SE050_RESULT_FAILURE) {
    out("the object is there already, or the chip did not say: nothing is written and nothing deleted\n");
    out("if an earlier run of this example left it, build with -DVERIFY_CLEANUP=ON to delete it\n");
    return -1;
  }
  memory(t, "GetFreeMemory before");

  len = se050_cmd_userid_create(VERIFY_PIN_ID, pin, sizeof(pin), cmd);
  out("WriteUserID, with the policy \"all other users may delete\" and the value \"pico-pin\":");
  hex(cmd, len);
  out("\n");
  r = se050_userid_create(t, VERIFY_PIN_ID, pin, sizeof(pin), &sw);
  line(t, "WriteUserID", r, sw);
  out("\n");
  if (fatal(t, r)) {
    out(once_only);
    return -1;
  }
  if (r == SE050_T1_OK) return 1;
  if (state_of(t, VERIFY_PIN_ID, "CheckObjectExists after the refusal", &exists)) return -1;
  return exists == SE050_RESULT_FAILURE ? 0 : -1;
}

/* The UserID is there: generate the pair whose set names it. 1 if the
 * pair now exists, 0 if the chip refused it, -1 if the run must end. */
static int session_pair(struct se050_t1 *t) {
  static const struct se050_policy_rule rules[] = {{SE050_USER_ANY, SE050_ALLOW_DELETE},
                                                   {VERIFY_PIN_ID, SE050_ALLOW_KA | SE050_ALLOW_READ}};
  uint8_t set[SE050_POLICY_MAX];
  uint8_t cmd[SE050_CMD_P256_GENERATE_POLICY_MAX];
  size_t len;
  uint16_t sw;
  int r;

  if (se050_policy_encode(rules, 2, SE050_RULES_P256, set, &len) != SE050_T1_OK) return -1;
  out("policy set of the pair (all other users: delete; the UserID: key agreement, read):");
  hex(set, len);
  len = se050_cmd_p256_generate_policy(VERIFY_KEY_ID, set, len, cmd);
  out("\ncommand:");
  hex(cmd, len);
  out("\n");
  r = se050_p256_generate_with_policy(t, VERIFY_KEY_ID, rules, 2, &sw);
  line(t, "WriteECKey (generate) with the policy set", r, sw);
  out("\n");
  if (fatal(t, r)) {
    out(once_only);
    return -1;
  }
  return r == SE050_T1_OK ? 1 : 0;
}

/* Both objects are there: the pair outside a session, in one, and after
 * it. -1 if the run must end; *held false if anything was not as the
 * rules say. */
static int session_try(struct se050_t1 *t, bool *held) {
  static struct se050_session s;
  uint16_t sw;
  int r;

  if (attributes_of(t, VERIFY_KEY_ID, "ReadAttributes of the pair")) return -1;
  if (ecdh_refused(t, "outside a session: ECDH (only the UserID's rule allows it)", held)) return -1;

  r = se050_session_open(t, &s, VERIFY_PIN_ID, pin, sizeof(pin), &sw);
  if (line(t, "CreateSession and VerifySessionUserID", r, sw)) {
    out(": open, session identifier");
    hex(s.id, sizeof(s.id));
  }
  out("\n");
  if (fatal(t, r)) {
    out(session_left);
    return -1;
  }
  if (r != SE050_T1_OK) {
    *held = false;
    out("no session: the pair was not tried in one\n");
    return 0;
  }
  if (session_use(t, held)) {
    se050_session_forget(t);
    out(session_left);
    return -1;
  }
  r = se050_session_close(t, &sw);
  line(t, "CloseSession", r, sw);
  out("\n");
  if (fatal(t, r)) {
    out(session_left);
    return -1;
  }
  return ecdh_refused(t, "after the session: ECDH", held);
}

/* A UserID, a key pair that only its session may use, and the session.
 * What the run shows: that the chip takes a UserID with the policy "all
 * other users may delete", what its attributes are, that the pair is
 * refused outside the session and works in it, that the session closes,
 * and that both objects can be deleted again from outside a session.
 * Every step after the UserID is written ends by deleting what was made,
 * unless the transport fails. */
static int session(struct se050_t1 *t) {
  bool held = true;
  int made;

  out("\n[session] a UserID as object %08lx and a key pair as object %08lx that only its session may use: "
      "THIS CHANGES THE CHIP\n",
      (unsigned long) VERIFY_PIN_ID, (unsigned long) VERIFY_KEY_ID);
  made = session_userid(t);
  if (made <= 0) return made;

  /* From here the UserID exists. */
  if (attributes_of(t, VERIFY_PIN_ID, "ReadAttributes of the UserID")) return -1;
  made = session_pair(t);
  if (made < 0) return -1;
  if (made == 0) held = false; /* the run did not go as meant */
  if (made == 1 && session_try(t, &held)) return -1;

  /* Both objects are deleted from outside a session, by the rule for all other users. */
  if (remove_object(t, VERIFY_KEY_ID, "DeleteSecureObject of the pair (outside a session)")) return -1;
  if (remove_object(t, VERIFY_PIN_ID, "DeleteSecureObject of the UserID (outside a session)")) return -1;
  memory(t, "GetFreeMemory after");
  return held ? 0 : -1;
}
#endif

/* A run that stopped between generating and deleting left an object on
 * the chip, and no step will touch an object that exists. This deletes
 * it: only that identifier, and only if it is there. */
static int cleanup_one(struct se050_t1 *t, uint32_t id) {
  uint8_t exists;
  uint16_t sw;
  int r;

  out("\n[cleanup] delete object %08lx if it exists: THIS CHANGES THE CHIP\n", (unsigned long) id);
  if (state_of(t, id, "CheckObjectExists before", &exists)) return -1;
  if (exists != SE050_RESULT_SUCCESS) {
    out("nothing to delete\n");
    return 0;
  }
  r = se050_delete_object(t, id, &sw);
  line(t, "DeleteSecureObject", r, sw);
  out("\n");
  if (fatal(t, r)) {
    out("not sent again. Run once more after a power cycle\n");
    return -1;
  }
  if (state_of(t, id, "CheckObjectExists after deleting", &exists)) return -1;
  return exists == SE050_RESULT_FAILURE ? 0 : -1;
}

/* The pair first, then the UserID that a run with VERIFY_SESSION may have
 * left: both are made so that anyone may delete them. */
static int cleanup(struct se050_t1 *t) {
  if (cleanup_one(t, VERIFY_KEY_ID)) return -1;
  return cleanup_one(t, VERIFY_PIN_ID);
}

int verify_run(struct se050_t1 *t, unsigned steps, verify_print print) {
  uint8_t ver[16];
  size_t len;
  uint16_t sw;
  int r;

  out = print;
  out("pico-se050 %s, a run on a part\n", PICO_SE050_VERSION_STRING);
  r = se050_select(t, ver, sizeof(ver), &len, &sw);
  if (line(t, "SELECT", r, sw)) {
    out(": applet version");
    hex(ver, len);
  }
  out("\n");
  if (r != SE050_T1_OK) return -1;
  if ((steps & VERIFY_READS) && reads(t, steps)) return -1;
  if ((steps & VERIFY_CLEANUP) && cleanup(t)) return -1;
  if ((steps & VERIFY_KEYS) && keys(t)) return -1;
  if ((steps & VERIFY_POLICY) && policy(t)) return -1;
#ifdef SE050_UNVERIFIED
  if ((steps & VERIFY_SESSION) && session(t)) return -1;
#endif
  out("\nran to the end\n");
  return 0;
}
