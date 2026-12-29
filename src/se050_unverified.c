/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See se050_unverified.h: commands left out of the default build. Here:
 * policies, and the keys made with them.
 *
 * Written for this project; no code was copied.
 *
 * Read on 2026-12-26, in the files se050_p256.c names, at the same commits
 * ([P&T] 7102413e, [NK] ac7bd0ec), and in NXP's
 * AN12413 (SE050 APDU Specification, Rev. 2.12, 24 March 2021; the SE050E
 * runs a later applet; an SE050E2 took one policy set on 2026-12-29, and
 * what that run does not show is TO BE CHECKED: docs/se050.md, "Policies"):
 *
 *  - The policy set: tag 11h ([P&T] kSE05x_TAG_POLICY, se05x_enums.h line
 *    291; [NK] TAG_POLICY, se05x.rs line 790), written first in the
 *    command ([P&T] Se05x_API_WriteECKey, se05x_APDU_impl.h line 268).
 *    Its value is one policy after another: a length byte, the
 *    authentication object's identifier in four bytes, and the access
 *    rules, a header of four bytes, big-endian, with an extension only
 *    for the rules that need one (AN12413 tables 8 to 10; [NK]
 *    src/se05x/policies.rs, Policy::to_bytes line 112 and its test, "08
 *    00000000 00040000"; [P&T] sss/src/se05x/fsl_sss_se05x_policy.c,
 *    sss_se05x_create_object_policy_buffer line 466, with
 *    DEFAULT_OBJECT_POLICY_SIZE 8 of hostlib/hostLib/inc/se05x_const.h
 *    line 118). No rule sent here has an extension: each policy is 08h and
 *    eight bytes.
 *  - Identifier 00000000h: "all other users", and "a specific user policy
 *    overrides the policy for all other users" (AN12413 table 9). [P&T]
 *    writes one policy per identifier (it merges the caller's entries,
 *    sss_se05x_find_authId_instances line 454); so does this code.
 *  - The access rules ([P&T] se05x_const.h lines 140 to 155,
 *    POLICY_OBJ_*; [NK] policies.rs lines 15 to 45; they agree):
 *    ALLOW_SIGN 10000000h, ALLOW_VERIFY 08000000h, ALLOW_KA 04000000h,
 *    ALLOW_READ 00200000h, ALLOW_WRITE 00100000h, ALLOW_GEN 00080000h,
 *    ALLOW_DELETE 00040000h.
 *    Never sent: FORBID_ALL 20000000h, REQUIRE_SM 00020000h,
 *    REQUIRE_PCR_VALUE 00010000h, and the rest.
 *  - Which class has which rule: AN12413 table 11. An EC key: SIGN,
 *    VERIFY, KA, READ, WRITE, GEN, DELETE (and more, not used here). A
 *    policy with a rule its class does not have is answered 6A80 and
 *    nothing is created (AN12413 3.7.1.4).
 *  - With no policy the default applies: every rule of table 11 the class
 *    has, but REQUIRE_SM, REQUIRE_PCR_VALUE, FORBID_ALL and
 *    ALLOW_ATTESTATION, for all users (AN12413 3.7).
 *  - WriteECKey with a policy: as in se050_p256.c with tag 11h first, Lc 09h more
 *    by the policy's two bytes of tag and length and its value.
 *  - A symmetric key is not made by the chip: WriteSymmKey takes its
 *    value ([NK] write_symm_key, commands.toml line 175, where policy,
 *    maximum of attempts and KEK are optional and the value is not;
 *    AN12413 4.7.1.3 the same; [P&T] sss_se05x_key_store_generate_key,
 *    sss/src/se05x/fsl_sss_se05x_apis.c line 3931, has EC and RSA only).
 *    No command for one is here.
 *
 * The command goes through se050_exchange_once: on the bus at most once.
 *
 * Sessions opened with a UserID, read on 2026-12-29 in the same files at
 * the same commits and in AN12413 Rev. 2.12. NONE OF IT HAS RUN ON A
 * PART; what is marked TO BE CHECKED is not in the sources either:
 *
 *  - WriteUserID: 80 41 07 00, Lc, 11 09 and one policy, 41 04 and the
 *    identifier, 42 and the value. INS 41h is WRITE (01h) with the
 *    authentication-object bit (40h): [P&T] kSE05x_INS_AUTH_OBJECT,
 *    se05x_enums.h line 109, which Se05x_API_WriteUserID
 *    (se05x_APDU_impl.h line 487) takes as its attestation_type and or's
 *    in; [NK] write_user_id, commands.toml line 205, "INS_WRITE |
 *    INS_AUTH_OBJECT". P1 07h: [P&T] kSE05x_P1_UserID line 151, [NK]
 *    P1_USERID. The fields in this order in both: policy (tag 11h),
 *    maximum of attempts (tag 12h, optional), identifier (tag 41h), value
 *    (tag 42h). [P&T] through DoAPDUTx_s_Case3: no Le; the answer is the
 *    status word alone. The value is 4 to 16 bytes (AN12413 3.2.1.9 and
 *    4.7.1.5; [P&T] refuses fewer than 4, fsl_sss_se05x_apis.c line 8136).
 *  - The policy sent with it, always: 08 00000000 00040000, all other
 *    users may delete. WITHOUT A POLICY SET AN AUTHENTICATION OBJECT HAS
 *    ONLY ALLOW_READ (AN12413 3.7.3, the default policy of an
 *    authentication object), so nobody could delete it: a UserID written
 *    with no policy stays on the chip for good. ALLOW_DELETE is a rule of
 *    every class, the UserID's included (AN12413 table 11, and 3.7.4 for
 *    authentication objects); the bytes are [NK]'s own test of
 *    Policy::to_bytes.
 *  - The maximum of attempts (tag 12h) is NEVER SENT: with none the
 *    attempts are unlimited (AN12413 3.2.4.6: 0, the default) and the
 *    counter does not count (3.2.4.4). An object that locks after wrong
 *    values could not be set back. THE SOURCES DISAGREE on the field's
 *    length, were it sent: two bytes in [P&T] (tlvSet_MaxAttemps,
 *    se05x_tlv.c line 351) and AN12413 3.7.4, one in [NK] (Be<u8>).
 *  - A UserID's value cannot be changed (AN12413 3.2.1.9): to change it,
 *    the object is deleted and written again. What WriteUserID over an
 *    object that exists is answered is not in the sources; TO BE CHECKED.
 *  - CreateSession: 80 04 00 1B, Lc 06, 41 04 and the authentication
 *    object's identifier. [P&T] Se05x_API_CreateSession (line 23, P2
 *    kSE05x_P2_SESSION_CREATE line 194) through _Case4: no Le; [NK]
 *    create_session (line 9), Le 0Ch. The answer: tag 41h with the session
 *    identifier, 8 bytes (AN12413 tables 54 and 55; [NK] SessionId, se05x.rs
 *    line 665).
 *  - ProcessSessionCmd, which carries every command of a session: 80 05
 *    00 00, Lc, 10 08 and the session identifier, 41 and the command.
 *    INS 05h [P&T] kSE05x_INS_PROCESS line 122; tag 10h kSE05x_TAG_SESSION_ID
 *    line 290; [NK] ProcessSessionCmd, se05x.rs line 578. [P&T]
 *    se05x_Transform (se05x_tlv.c line 771) writes the command inside as
 *    its header, then Lc and the data if it has data, AND NO Le; a command
 *    with no data is its four header bytes. The Lc inside and the Lc and
 *    Le outside follow the command's own form: one byte and no Le, or 00
 *    and two bytes with Le 00 00 outside, for a command that is sent with
 *    an extended Le outside a session. [NK] writes the command inside
 *    whole, with its Le. [P&T]'s bytes are used.
 *  - The answer to ProcessSessionCmd in a session opened with a UserID is
 *    the command's own answer, in the clear ([P&T] se05x_DeCrypt, line
 *    858: only the status word is read where there is no session key;
 *    AN12413 3.2.1.9: no secure messaging in such a session).
 *  - VerifySessionUserID, in the session: 80 04 00 2C, Lc, 41 and the
 *    value. [P&T] Se05x_API_VerifySessionUserID (line 141, P2 line 206)
 *    through _Case3; [NK] verify_session_user_id (line 57). The answer is
 *    the status word alone; 6985 for a wrong value (AN12413 table 71).
 *    [P&T] opens a session so: CreateSession, then this in the session
 *    (fsl_sss_se05x_apis.c lines 8128 to 8143).
 *  - CloseSession, in the session: 80 04 00 1C and nothing else. [P&T]
 *    Se05x_API_CloseSession (line 107) through _Case3 with no data; [NK]
 *    close_session (line 48). A session also ends when the applet is
 *    selected again or the chip loses power, and when its authentication
 *    object is deleted in it (AN12413 3.6.4 and 3.6.5); it is transient.
 *    "Only fully set-up sessions can be closed" (3.6.5): what becomes of a
 *    session created and not verified, short of that, is TO BE CHECKED.
 *  - At most two sessions at a time ([P&T] SE050_MAX_NUMBER_OF_SESSIONS,
 *    se05x_enums.h line 819; AN12413 3.6.3). This code attaches one.
 *  - In a session the user of a policy is the session's authentication
 *    object (AN12413 3.7.1, table 9).
 *  - A session is opened here only with an object in the application's
 *    range. The applet's own authentication objects (7FFF0200h and up:
 *    transport lock, factory reset, [P&T] se05x_enums.h lines 23 to 60)
 *    open commands that cannot be undone; no session is created with
 *    them.
 */
#ifdef SE050_UNVERIFIED

#include "se050_unverified.h"

#include <stdbool.h>
#include <string.h>

#include "se050_apdu_internal.h"
#include "se050_t1_internal.h"

static void put_id(uint8_t *p, uint32_t id) {
  p[0] = (uint8_t) (id >> 24);
  p[1] = (uint8_t) (id >> 16);
  p[2] = (uint8_t) (id >> 8);
  p[3] = (uint8_t) id;
}

static bool user_id(uint32_t id) {
  return id >= SE050_ID_USER_FIRST && id <= SE050_ID_USER_LAST;
}

/* The end of the command here, as in se050_p256.c: the answer is zeroed in
 * the buffer unless it did not have the expected form. */
static int done(struct se050_t1 *t, int r) {
  if (r != SE050_ERR_FORMAT) se050_forget_answer(t);
  return r;
}

/* A command answered with the status word alone. */
static int once_no_data(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, uint16_t *sw) {
  size_t n;
  int r = se050_exchange_once(t, cmd, cmd_len, &n, sw);

  if (r != SE050_T1_OK) return done(t, r);
  return done(t, n == 0 ? SE050_T1_OK : SE050_ERR_FORMAT);
}

static const uint8_t head_write_ec[4] = {0x80, 0x01, 0x61, 0x00};
/* the curve, after the identifier */
static const uint8_t tail_generate[3] = {0x42, 0x01, 0x03};

int se050_policy_encode(const struct se050_policy_rule *rules, size_t n, uint32_t applicable,
                        uint8_t out[SE050_POLICY_MAX], size_t *len) {
  size_t any = 0;

  *len = 0;
  if (!rules || n < 1 || n > SE050_POLICY_RULES_MAX) return SE050_T1_ERR_ARG;
  /* never, whatever the caller says the class has */
  applicable &= SE050_RULES_P256;
  for (size_t i = 0; i < n; i++) {
    if (rules[i].allow == 0 || (rules[i].allow & ~applicable) != 0) return SE050_T1_ERR_ARG;
    for (size_t k = 0; k < i; k++)
      if (rules[k].user == rules[i].user) return SE050_T1_ERR_ARG;
    if (rules[i].user == SE050_USER_ANY) {
      /* the rule that keeps the object deletable */
      if (!(rules[i].allow & SE050_ALLOW_DELETE)) return SE050_T1_ERR_ARG;
      any++;
    }
  }
  if (any != 1) return SE050_T1_ERR_ARG;
  for (size_t i = 0; i < n; i++) {
    out[9 * i] = 0x08;
    put_id(out + 9 * i + 1, rules[i].user);
    put_id(out + 9 * i + 5, rules[i].allow);
  }
  *len = 9 * n;
  return SE050_T1_OK;
}

/* Tag 11h and the policy set, if there is one: the bytes written. */
static size_t put_policy(uint8_t *p, const uint8_t *policy, size_t policy_len) {
  if (policy_len == 0) return 0;
  p[0] = 0x11;
  p[1] = (uint8_t) policy_len; /* at most 24h */
  memcpy(p + 2, policy, policy_len);
  return 2 + policy_len;
}

size_t se050_cmd_p256_generate_policy(uint32_t id, const uint8_t *policy, size_t policy_len,
                                      uint8_t cmd[SE050_CMD_P256_GENERATE_POLICY_MAX]) {
  size_t i = 5;

  /* a set that would not fit the command, or is not there: no command */
  if (policy_len > SE050_POLICY_MAX || (policy_len > 0 && !policy)) return 0;
  memcpy(cmd, head_write_ec, sizeof(head_write_ec));
  i += put_policy(cmd + i, policy, policy_len);
  cmd[i++] = 0x41;
  cmd[i++] = 0x04;
  put_id(cmd + i, id);
  i += 4;
  memcpy(cmd + i, tail_generate, sizeof(tail_generate));
  i += sizeof(tail_generate);
  cmd[4] = (uint8_t) (i - 5);
  return i;
}

int se050_p256_generate_with_policy(struct se050_t1 *t, uint32_t id, const struct se050_policy_rule *rules, size_t n,
                                    uint16_t *sw) {
  uint8_t cmd[SE050_CMD_P256_GENERATE_POLICY_MAX];
  uint8_t policy[SE050_POLICY_MAX];
  size_t policy_len;
  size_t cmd_len;

  *sw = 0;
  if (!user_id(id)) return SE050_T1_ERR_ARG;
  if (se050_policy_encode(rules, n, SE050_RULES_P256, policy, &policy_len) != SE050_T1_OK) return SE050_T1_ERR_ARG;
  cmd_len = se050_cmd_p256_generate_policy(id, policy, policy_len, cmd);
  if (cmd_len == 0) return SE050_T1_ERR_ARG;
  return once_no_data(t, cmd, cmd_len, sw);
}

/* ---- Sessions opened with a UserID -------------------------------------- */

/* header; Lc is written after it */
static const uint8_t head_write_userid[4] = {0x80, 0x41, 0x07, 0x00};
/* tag 11h: one policy, all other users may delete. Always sent. */
static const uint8_t userid_policy[11] = {0x11, 0x09, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00};
/* header, Lc 06, tag 41h of four bytes: the identifier follows */
static const uint8_t head_create_session[7] = {0x80, 0x04, 0x00, 0x1B, 0x06, 0x41, 0x04};
static const uint8_t head_verify_userid[4] = {0x80, 0x04, 0x00, 0x2C};
static const uint8_t cmd_close_session[4] = {0x80, 0x04, 0x00, 0x1C};
static const uint8_t head_process[4] = {0x80, 0x05, 0x00, 0x00};

static bool userid_len(size_t len) {
  return len >= SE050_USERID_MIN && len <= SE050_USERID_MAX;
}

/* The last block sent stays in the transport, to be sent again if the
 * chip asks: after a command that carried a UserID's value it is zeroed.
 * Only once the exchange is over, with an answer. */
static void forget_sent(struct se050_t1 *t) {
  se050_t1_wipe(t->last, sizeof(t->last));
  t->last_len = 0;
}

size_t se050_cmd_userid_create(uint32_t id, const uint8_t *value, size_t len, uint8_t cmd[SE050_CMD_USERID_CREATE_MAX]) {
  size_t i = 5;

  if (!value || !userid_len(len)) return 0;
  memcpy(cmd, head_write_userid, sizeof(head_write_userid));
  memcpy(cmd + i, userid_policy, sizeof(userid_policy));
  i += sizeof(userid_policy);
  cmd[i++] = 0x41;
  cmd[i++] = 0x04;
  put_id(cmd + i, id);
  i += 4;
  cmd[i++] = 0x42;
  cmd[i++] = (uint8_t) len;
  memcpy(cmd + i, value, len);
  i += len;
  cmd[4] = (uint8_t) (i - 5);
  return i;
}

void se050_cmd_session_create(uint32_t user, uint8_t cmd[11]) {
  memcpy(cmd, head_create_session, sizeof(head_create_session));
  put_id(cmd + 7, user);
}

int se050_session_wrap(const struct se050_session *s, const uint8_t *cmd, size_t cmd_len, uint8_t *out, size_t cap,
                       size_t *out_len) {
  size_t inner; /* the command inside: its header, and Lc and data if it has data; no Le */
  bool ext = false;
  size_t body;
  size_t i;

  *out_len = 0;
  if (!s || !cmd || cmd_len < 4 || cmd[0] != 0x80) return SE050_T1_ERR_ARG; /* not SELECT, in a session */
  if (cmd_len == 4 || (cmd_len == 5 && cmd[4] == 0x00)) {
    inner = 4; /* no data */
  } else if (cmd_len >= 5 && cmd[4] != 0x00 && cmd_len == 5u + cmd[4]) {
    inner = cmd_len; /* a one-byte Lc and no Le */
  } else if (cmd_len > 9 && cmd[4] == 0x00 && cmd_len == 9u + ((size_t) cmd[5] << 8 | cmd[6]) &&
             cmd[cmd_len - 2] == 0x00 && cmd[cmd_len - 1] == 0x00) {
    inner = cmd_len - 2; /* an extended Lc; the Le 00 00 goes outside */
    ext = true;
  } else {
    return SE050_T1_ERR_ARG;
  }
  if (inner > 0xFF) return SE050_T1_ERR_ARG;
  body = 2 + SE050_SESSION_ID_LEN + (inner > 0x7F ? 3 : 2) + inner;
  if (!ext && body > 0xFE) return SE050_T1_ERR_ARG; /* as [P&T]: a one-byte Lc below FFh */
  if (4 + (ext ? 3 : 1) + body + (ext ? 2 : 0) > cap) return SE050_T1_ERR_ARG;
  memcpy(out, head_process, sizeof(head_process));
  i = 4;
  if (ext) {
    out[i++] = 0x00;
    out[i++] = (uint8_t) (body >> 8);
  }
  out[i++] = (uint8_t) body;
  out[i++] = 0x10;
  out[i++] = SE050_SESSION_ID_LEN;
  memcpy(out + i, s->id, SE050_SESSION_ID_LEN);
  i += SE050_SESSION_ID_LEN;
  out[i++] = 0x41;
  if (inner > 0x7F) out[i++] = 0x81;
  out[i++] = (uint8_t) inner;
  memcpy(out + i, cmd, inner);
  i += inner;
  if (ext) {
    out[i++] = 0x00;
    out[i++] = 0x00;
  }
  *out_len = i;
  return SE050_T1_OK;
}

int se050_userid_create(struct se050_t1 *t, uint32_t id, const uint8_t *value, size_t len, uint16_t *sw) {
  uint8_t cmd[SE050_CMD_USERID_CREATE_MAX];
  size_t cmd_len;
  int r;

  *sw = 0;
  /* not in a session: the object would be that session's, which no source
   * here describes well enough */
  if (!t || t->session || !user_id(id)) return SE050_T1_ERR_ARG;
  cmd_len = se050_cmd_userid_create(id, value, len, cmd);
  if (cmd_len == 0) return SE050_T1_ERR_ARG;
  r = once_no_data(t, cmd, cmd_len, sw);
  se050_t1_wipe(cmd, sizeof(cmd));
  if (r == SE050_T1_OK || r == SE050_ERR_SW) forget_sent(t);
  return r;
}

int se050_session_open(struct se050_t1 *t, struct se050_session *s, uint32_t user, const uint8_t *value, size_t len,
                       uint16_t *sw) {
  uint8_t cmd[5 + 2 + SE050_USERID_MAX];
  const uint8_t *val;
  size_t n;
  size_t vlen;
  size_t pos = 0;
  int r;

  *sw = 0;
  if (!se050_exchange_wraps_sessions) return SE050_T1_ERR_ARG; /* se050_apdu_internal.h: must link */
  if (!t || !s || t->session || !value || !userid_len(len) || !user_id(user)) return SE050_T1_ERR_ARG;
  se050_cmd_session_create(user, cmd);
  r = se050_exchange_once(t, cmd, 11, &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = se050_tlv_next(t->answer, n, &pos, 0x41, &val, &vlen);
  if (r != SE050_T1_OK || pos != n || vlen != SE050_SESSION_ID_LEN) return done(t, SE050_ERR_FORMAT);
  memcpy(s->id, val, SE050_SESSION_ID_LEN);
  s->user = user;
  se050_forget_answer(t);

  /* From here the commands go in the session; the first shows the value. */
  t->session = s;
  memcpy(cmd, head_verify_userid, sizeof(head_verify_userid));
  cmd[4] = (uint8_t) (2 + len);
  cmd[5] = 0x41;
  cmd[6] = (uint8_t) len;
  memcpy(cmd + 7, value, len);
  r = se050_exchange_once(t, cmd, 7 + len, &n, sw);
  se050_t1_wipe(cmd, sizeof(cmd));
  if (r == SE050_T1_OK || r == SE050_ERR_SW) forget_sent(t);
  if (r == SE050_T1_OK && n != 0) r = SE050_ERR_FORMAT;
  if (r != SE050_T1_OK) {
    /* not open, as far as this side knows */
    t->session = NULL;
    se050_t1_wipe(s, sizeof(*s));
  }
  return done(t, r);
}

int se050_session_close(struct se050_t1 *t, uint16_t *sw) {
  struct se050_session *s;
  int r;

  *sw = 0;
  if (!t || !t->session) return SE050_T1_ERR_ARG;
  s = t->session;
  r = once_no_data(t, cmd_close_session, sizeof(cmd_close_session), sw);
  /* whatever the chip answered, nothing more is sent in it */
  t->session = NULL;
  se050_t1_wipe(s, sizeof(*s));
  return r;
}

void se050_session_forget(struct se050_t1 *t) {
  if (!t || !t->session) return;
  se050_t1_wipe(t->session, sizeof(*t->session));
  t->session = NULL;
}

#else

/* Not built: SE050_UNVERIFIED is not defined (se050_unverified.h). */
typedef int se050_unverified_not_built;

#endif
