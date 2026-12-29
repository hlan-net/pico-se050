/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The header for UNVERIFIED commands: written from the sources and tested
 * against the model (test/fake_se050.c) only. The model is written from the
 * same sources as the code, so the tests show that the code does what it
 * intends, not that the chip agrees. CONTRIBUTING.md, "Verified and
 * unverified", has the rules, and docs/status.md a row for each command.
 *
 * There are two groups here. The first is one command, which has since
 * run on one part, an SE050E2 with applet 7.2.0, WITH ONE POLICY SET
 * (2026-12-29, docs/se050.md, "Policies"), and has not been moved out of
 * this header yet. No other rule or set has run on a part. The second,
 * sessions opened with a UserID (a PIN), below under "Sessions", HAS NOT
 * RUN ON A PART AT ALL.
 *
 * It CHANGES THE CHIP: it generates an EC key pair on NIST P-256 WITH A
 * POLICY, the rules for its use, which stay with it for good (see
 * "Policies" below):
 *
 *   WriteECKey with a policy set   80 01 61 00 <Lc> 11 <n> <policy set, n bytes> 41 04 <identifier> 42 01 03
 *
 * The sessions CHANGE THE CHIP too: a UserID is an object written to it,
 * and a session is state it keeps until the session is closed, the applet
 * is selected again or the power goes:
 *
 *   WriteUserID          80 41 07 00 <Lc> 11 09 08 00 00 00 00 00 04 00 00 41 04 <identifier> 42 <n> <value, n bytes>
 *   CreateSession        80 04 00 1B 06 41 04 <identifier of the UserID>
 *   ProcessSessionCmd    80 05 00 00 <Lc> 10 08 <session identifier> 41 <n> <the command, n bytes>
 *   VerifySessionUserID  80 04 00 2C <Lc> 41 <n> <value>   (in ProcessSessionCmd)
 *   CloseSession         80 04 00 1C                       (in ProcessSessionCmd)
 *
 * Only the fields in angle brackets vary. The bytes and their sources are
 * in se050_unverified.c and docs/se050.md, "Policies" and "Sessions". What se050_p256.h
 * says of the commands there holds for it too: sent at most once, only for
 * an identifier in the user range, through a Platform SCP03 channel when
 * one is attached.
 *
 * The commands that were here in 0.4.0 have run on a part and are in the
 * default build: ReadObject, ReadType, ReadSize and GetTimestamp in
 * se050_apdu.h, the key commands and DeleteSecureObject in se050_p256.h.
 * Both are included below, so code written for 0.4.0 still builds.
 *
 * What is declared here is out of the default build: this header refuses to
 * compile, and se050_unverified.c compiles to nothing, unless
 * SE050_UNVERIFIED is defined (CMake: PICO_SE050_UNVERIFIED=ON, which also
 * adds the file).
 *
 * If you run it on a part, please report what the chip answered, whether
 * it worked or not: the "Ran on a part" issue form.
 */
#ifndef SE050_UNVERIFIED_H
#define SE050_UNVERIFIED_H

#ifndef SE050_UNVERIFIED
#error "se050_unverified.h: these commands are not in the default build. Define SE050_UNVERIFIED (CMake: PICO_SE050_UNVERIFIED=ON) to build them; see docs/status.md."
#endif

#include <stddef.h>
#include <stdint.h>

#include "se050_apdu.h"
#include "se050_p256.h"

/* ---- Policies: what may be done with an object, and by whom -------------
 *
 * Run on one part with one set: SE050_ALLOW_KA, SE050_ALLOW_READ and
 * SE050_ALLOW_DELETE for SE050_USER_ANY. The rest is from the sources and
 * the model only.
 *
 * A policy set is given WHEN THE OBJECT IS CREATED and cannot be changed
 * afterwards (AN12413 3.7.1.1). It is a list of rules, each naming a user
 * and what that user may do with the object. With no policy set at all
 * the applet's default applies: everything the object's class has, for
 * everyone. With one, WHAT A RULE DOES NOT ALLOW IS FORBIDDEN, to that
 * user, for as long as the object exists.
 *
 * The user is the identifier of an authentication object (a UserID, an
 * AES key or an EC key a session was opened with), or SE050_USER_ANY:
 * "all other users" (AN12413, table 9), which is everyone who has no rule
 * of their own, and so everyone as long as no session is opened. Sessions
 * opened with a UserID are below ("Sessions"), unverified, and "a specific
 * user policy overrides the policy for all other users" (the same table).
 *
 * WHAT IS REFUSED HERE, with SE050_T1_ERR_ARG and nothing sent, because
 * it could not be undone on the part (CONTRIBUTING.md, "Commands that
 * change the chip"):
 *
 *  - a policy set in which SE050_USER_ANY may not delete the object.
 *    Every set must hold exactly one rule for SE050_USER_ANY, and that
 *    rule must have SE050_ALLOW_DELETE. An object nobody can delete stays
 *    on the chip for good; one only a session's user can delete stays
 *    if the session cannot be opened, and waits until sessions have run
 *    on a part.
 *    The price: anyone on the bus can delete the object. They cannot use
 *    or read it beyond what the rules say.
 *  - REQUIRE_SM (secure messaging required), REQUIRE_PCR_VALUE and
 *    FORBID_ALL, and every access rule not listed below: there is no name
 *    for them here. REQUIRE_SM waits for the application's own Platform
 *    SCP03 keys and a run on a part that shows which channel satisfies it.
 *  - a rule the object's class does not have: the chip would answer
 *    6A80 (AN12413 3.7.1.4) and create nothing, but it is not asked.
 *  - two rules for one user, a rule that allows nothing, and more than
 *    SE050_POLICY_RULES_MAX rules.
 */
#define SE050_USER_ANY 0x00000000u
#define SE050_ALLOW_SIGN   0x10000000u /* ECDSASign with the key */
#define SE050_ALLOW_VERIFY 0x08000000u /* ECDSAVerify with it */
#define SE050_ALLOW_KA     0x04000000u /* key agreement: ECDH */
#define SE050_ALLOW_READ   0x00200000u /* read the object; of a key pair that is the public key */
#define SE050_ALLOW_WRITE  0x00100000u /* write a new value over the object */
#define SE050_ALLOW_GEN    0x00080000u /* have the chip generate the key again in place */
#define SE050_ALLOW_DELETE 0x00040000u /* delete the object */
/* What a rule for an EC key pair may hold (AN12413, table 11; the rules
 * of that class no command here uses are left out). */
#define SE050_RULES_P256                                                                                            \
  (SE050_ALLOW_SIGN | SE050_ALLOW_VERIFY | SE050_ALLOW_KA | SE050_ALLOW_READ | SE050_ALLOW_WRITE | SE050_ALLOW_GEN | \
   SE050_ALLOW_DELETE)
#define SE050_POLICY_RULES_MAX 4
#define SE050_POLICY_MAX (9 * SE050_POLICY_RULES_MAX) /* bytes of a policy set: nine a rule */

struct se050_policy_rule {
  uint32_t user;  /* SE050_USER_ANY, or an authentication object's identifier */
  uint32_t allow; /* SE050_ALLOW_* or'ed */
};

/* The policy set of n rules as the chip takes it, to out: for each rule
 * 08h, the user and the access rules, four bytes each, big-endian. applicable is
 * the class's SE050_RULES_*. SE050_T1_ERR_ARG, and *len 0, for a set
 * refused above. Sends nothing; the commands below call it. */
int se050_policy_encode(const struct se050_policy_rule *rules, size_t n, uint32_t applicable,
                        uint8_t out[SE050_POLICY_MAX], size_t *len);

/* WriteECKey as se050_p256_generate sends it, with a policy set (tag 11h)
 * before the identifier: the chip generates a persistent key pair on NIST
 * P-256 as object id, with these rules, for good. n from 1 to
 * SE050_POLICY_RULES_MAX; identifiers as for se050_p256_generate. The
 * object must not exist: AN12413 takes a policy only for an identifier
 * that is not in use, and what the chip answers otherwise is TO BE
 * CHECKED. Call se050_check_object_exists first.
 *
 * For a key that guards something, by ECDH and nothing else:
 *
 *   static const struct se050_policy_rule rules[] = {
 *       {SE050_USER_ANY, SE050_ALLOW_KA | SE050_ALLOW_READ | SE050_ALLOW_DELETE}};
 *
 * Without SE050_ALLOW_READ the public key cannot be read back, and
 * without SE050_ALLOW_GEN and SE050_ALLOW_WRITE the key cannot be
 * replaced in place: only deleted. */
/* The exact command bytes, for reports and tests: the command's length is
 * returned, or 0 and nothing written for a set longer than
 * SE050_POLICY_MAX or a missing one. The set itself is not checked
 * (se050_policy_encode does that). */
#define SE050_CMD_P256_GENERATE_POLICY_MAX (16 + SE050_POLICY_MAX)
size_t se050_cmd_p256_generate_policy(uint32_t id, const uint8_t *policy, size_t policy_len,
                                      uint8_t cmd[SE050_CMD_P256_GENERATE_POLICY_MAX]);
int se050_p256_generate_with_policy(struct se050_t1 *t, uint32_t id, const struct se050_policy_rule *rules, size_t n,
                                    uint16_t *sw);

/* ---- Sessions: a user who has shown a PIN ---------------------------------
 *
 * NOT RUN ON A PART. From the sources and the model only.
 *
 * A UserID is an authentication object: a value of 4 to 16 bytes kept on
 * the chip (AN12413 3.2.1.9). Whoever shows the value opens a session, and
 * in the session is the user that a policy's rule names by the UserID's
 * identifier. So a key made with
 *
 *   static const struct se050_policy_rule rules[] = {
 *       {SE050_USER_ANY, SE050_ALLOW_DELETE},
 *       {PIN_ID, SE050_ALLOW_KA}};
 *
 * agrees on a key only in a session opened with UserID PIN_ID, and outside
 * one can only be deleted.
 *
 * WHAT THIS DOES NOT GIVE, as the library stands:
 *
 *  - THE VALUE CROSSES THE BUS IN THE CLEAR, when the UserID is written
 *    and every time a session is opened, unless a Platform SCP03 channel
 *    is attached; and that channel protects only with keys of the
 *    application's own, which this library cannot set yet (ROADMAP.md).
 *    A session opened with a UserID has no secure messaging of its own
 *    (AN12413 3.2.1.9).
 *  - ANYONE WHO CAN TALK TO THE CHIP CAN DELETE THE UserID AND WRITE ONE OF
 *    THEIR OWN under the same identifier, and then open the session: the
 *    UserID is written with a policy that lets all other users delete it,
 *    for the reason below. Until the library writes a UserID that only
 *    its own session may delete, a rule that names it keeps out a mistake,
 *    not an attacker on the bus.
 *  - There is no count of wrong values: the maximum of attempts is never
 *    sent, so the attempts are unlimited (AN12413 3.2.4.6). A short PIN
 *    can be tried out.
 *
 * WHAT IS REFUSED OR NEVER SENT, because it could not be undone on the
 * part (CONTRIBUTING.md, "Commands that change the chip"):
 *
 *  - A UserID without a policy set. An authentication object's default
 *    policy is ALLOW_READ alone (AN12413 3.7.3): NOBODY COULD DELETE IT.
 *    se050_userid_create always sends "all other users may delete".
 *  - A maximum of attempts: an object that locks cannot be set back.
 *  - A session with an authentication object outside the application's
 *    range: the applet's own (7FFF02xxh) guard the transport lock, the
 *    factory reset and the like.
 *
 * A session is state on the chip, not an object: it is gone when it is
 * closed, when the applet is selected again, and when the power goes
 * (AN12413 3.6.5). The chip keeps at most two; this library attaches one
 * to a transport. While one is attached, EVERY command of se050_apdu.h,
 * se050_p256.h and this header goes in it, but se050_select, which is
 * refused with SE050_T1_ERR_ARG (close or forget the session first), and
 * se050_userid_create and se050_session_open, refused the same way. The
 * session goes inside a Platform SCP03 channel when one is attached: OPEN
 * THE CHANNEL FIRST. se050_scp03_open is refused with SE050_T1_ERR_ARG
 * while a session is attached: its commands would go around the session,
 * and its SELECT ends the chip's sessions.
 */
#define SE050_USERID_MIN 4
#define SE050_USERID_MAX 16
#define SE050_SESSION_ID_LEN 8

/* A session, the caller's: it must stay where it is from
 * se050_session_open until se050_session_close or se050_session_forget.
 * Not to be written by the caller. */
struct se050_session {
  uint8_t id[SE050_SESSION_ID_LEN]; /* the chip's name for the session */
  uint32_t user;                    /* the UserID it was opened with */
};

/* The exact command bytes, for reports and tests. se050_cmd_userid_create
 * returns the command's length, or 0 and nothing written for a value that
 * is missing or not SE050_USERID_MIN to SE050_USERID_MAX bytes long. THE
 * COMMAND HOLDS THE VALUE: zero it after use. */
#define SE050_CMD_USERID_CREATE_MAX (24 + SE050_USERID_MAX)
size_t se050_cmd_userid_create(uint32_t id, const uint8_t *value, size_t len, uint8_t cmd[SE050_CMD_USERID_CREATE_MAX]);
void se050_cmd_session_create(uint32_t user, uint8_t cmd[11]);

/* WriteUserID: a persistent UserID as object id, with the value, which
 * cannot be changed afterwards, only deleted (se050_delete_object) and
 * written again; and with the policy "all other users may delete", always.
 * Identifiers as for se050_p256_generate. The object must not exist: call
 * se050_check_object_exists first; what the chip answers otherwise is TO
 * BE CHECKED (6985, by a report on NXP's forum). Not in a session.
 * The value is zeroed in this call's own copies, and the transport keeps
 * nothing of an exchange once it has ended (se050_t1.c); the caller's
 * copy is the caller's. */
int se050_userid_create(struct se050_t1 *t, uint32_t id, const uint8_t *value, size_t len, uint16_t *sw);

/* CreateSession with UserID user, then VerifySessionUserID with the value
 * in that session; on success s is attached to t and every command goes
 * in the session. Both are sent at most once. A wrong value is
 * SE050_ERR_SW with 6985 (AN12413 table 71), and no session is attached.
 *
 * After any failure of the second command the chip may hold a session
 * that was created and never opened, or one that is open and this side
 * does not know. Neither can be closed from here; each is gone when the
 * applet is selected again (se050_select) or the power goes. Whether
 * such a session takes one of the chip's two places until then is TO BE
 * CHECKED: after a failure, select the applet again before trying again. */
int se050_session_open(struct se050_t1 *t, struct se050_session *s, uint32_t user, const uint8_t *value, size_t len,
                       uint16_t *sw);

/* CloseSession, in the session, at most once. Whatever the chip answers,
 * the session is detached and zeroed: nothing more is sent in it. If the
 * call fails, the session may live on in the chip until the applet is
 * selected again or the power goes. SE050_T1_ERR_ARG with no session. */
int se050_session_close(struct se050_t1 *t, uint16_t *sw);

/* Detach and zero the session without sending anything: after a power
 * cycle or a reset of the chip, or before se050_select, which ends the
 * chip's sessions. */
void se050_session_forget(struct se050_t1 *t);

/* THE CHIP DOES NOT GENERATE A SYMMETRIC KEY: WriteSymmKey takes an AES
 * key's value from outside (AN12413 4.7.1.3, where the value is not
 * optional; [NK] write_symm_key; [P&T] generates only EC and RSA keys),
 * so such a key has been on the bus and in the application's memory. A
 * secret that must be made in the chip and never leave it is an EC key
 * pair, used by ECDH (docs/se050.md, "A key that guards other keys").
 * There is no command for AES keys here. */

#endif
