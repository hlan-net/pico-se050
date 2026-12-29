/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The header for UNVERIFIED commands: written from the sources and tested
 * against the model (test/fake_se050.c) only, and not run on a part. The
 * model is written from the same sources as the code, so the tests show
 * that the code does what it intends, not that the chip agrees.
 * CONTRIBUTING.md, "Verified and unverified", has the rules, and
 * docs/status.md a row for each command.
 *
 * Here: SESSIONS OPENED WITH A UserID (a PIN), below under "Sessions".
 * NONE OF IT HAS RUN ON A PART.
 *
 * They CHANGE THE CHIP: a UserID is an object written to it,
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
 * in se050_unverified.c and docs/se050.md, "Sessions". What se050_p256.h
 * says of its commands holds for these too: sent at most once, only for
 * an identifier in the user range, through a Platform SCP03 channel when
 * one is attached.
 *
 * The commands that were here before have run on a part and are in the
 * default build: ReadObject, ReadType, ReadSize and GetTimestamp in
 * se050_apdu.h; the key commands, DeleteSecureObject, and generating a key
 * pair with a policy set in se050_p256.h. Both are included below, so code
 * written when they were here still builds.
 *
 * What is declared here is out of the default build: this header refuses to
 * compile, and se050_unverified.c compiles to nothing, unless
 * SE050_UNVERIFIED is defined (CMake: PICO_SE050_UNVERIFIED=ON, which also
 * adds the file).
 *
 * If you run such a command on a part, please report what the chip
 * answered, whether it worked or not: the "Ran on a part" issue form.
 */
#ifndef SE050_UNVERIFIED_H
#define SE050_UNVERIFIED_H

#ifndef SE050_UNVERIFIED
#error "se050_unverified.h: for commands that are not in the default build. Define SE050_UNVERIFIED (CMake: PICO_SE050_UNVERIFIED=ON) to build them; see docs/status.md."
#endif

#include <stddef.h>
#include <stdint.h>

#include "se050_apdu.h"
#include "se050_p256.h"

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

#endif
