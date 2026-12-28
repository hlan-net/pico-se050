/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Commands that joined the library UNVERIFIED: written from the sources
 * and tested against the model (test/fake_se050.c) only. All but one have
 * since run on one part, an SE050E2 with applet 7.2.0 (2026-12-28,
 * docs/se050.md), and have not been moved out of this header yet. WriteECKey
 * WITH A POLICY SET ("Policies" below) HAS NOT RUN ON A PART.
 * CONTRIBUTING.md, "Verified and unverified", has the rules, and
 * docs/status.md a row for each command with what is still to be seen.
 *
 * They are out of the default build: this header refuses to compile, and
 * se050_unverified.c compiles to nothing, unless SE050_UNVERIFIED is
 * defined (CMake: PICO_SE050_UNVERIFIED=ON, which also adds the file).
 *
 * Four commands that only read:
 *
 *   ReadObject, the whole object   80 02 00 00 00 00 06 41 04 <identifier, 4 bytes> 00 00
 *   ReadType                       80 02 00 26 06 41 04 <identifier, 4 bytes>
 *   ReadSize                       80 02 00 07 06 41 04 <identifier, 4 bytes>
 *   GetTimestamp                   80 04 00 3D 00
 *
 * and five that CHANGE THE CHIP OR USE A KEY ON IT, for an EC key pair on
 * NIST P-256 (see "Keys" below):
 *
 *   WriteECKey, generate a pair    80 01 61 00 09 41 04 <identifier> 42 01 03
 *   ECDSASign of a SHA-256 digest  80 03 0C 09 2B 41 04 <identifier> 42 01 21 43 20 <digest, 32 bytes>
 *   ECDSAVerify                    80 03 0C 0A <Lc> 41 04 <identifier> 42 01 21 43 20 <digest> 45 <n> <signature, n bytes>
 *   ECDH                           80 03 01 0F 00 00 49 41 04 <identifier> 42 41 <public key, 65 bytes> 00 00
 *   DeleteSecureObject             80 04 00 28 06 41 04 <identifier>
 *
 * and one that creates such a pair WITH A POLICY, the rules for its use,
 * which stay with it for good (see "Policies" below):
 *
 *   WriteECKey with a policy set   80 01 61 00 <Lc> 11 <n> <policy set, n bytes> 41 04 <identifier> 42 01 03
 *
 * Only the fields in angle brackets vary. The bytes and their sources are
 * in se050_unverified.c and docs/se050.md, "More reads, and the
 * P-256 key commands".
 *
 * They go through a Platform SCP03 channel when one is attached, as the
 * commands of se050_apdu.h do, need the answer buffer of se050_set_buffer,
 * and zero it after every call but one that ends in SE050_ERR_FORMAT.
 * Single context, not reentrant.
 *
 * If you run one on a part, please report what the chip answered, whether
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

/* The object NXP provisions with the chip's unique identifier ([P&T]
 * kSE05x_AppletResID_UNIQUE_ID, [NK] UNIQUE_ID), and its length ([NK]
 * reads 18 bytes; AN12436 lists the object for the SE050E2, and the part
 * listed it in ReadIDList). */
#define SE050_ID_UNIQUE_ID  0x7FFF0206u
#define SE050_UNIQUE_ID_LEN 18
#define SE050_TIMESTAMP_LEN 12
/* ReadType's second byte ([P&T] SE05x_TransientIndicator_t, [NK]
 * TransientIndicator). */
#define SE050_PERSISTENT 0x01
#define SE050_TRANSIENT  0x02

/* The exact command bytes, for reports and tests. */
extern const uint8_t se050_cmd_get_timestamp[5];
void se050_cmd_read_object(uint32_t id, uint8_t cmd[15]);
void se050_cmd_read_type(uint32_t id, uint8_t cmd[11]);
void se050_cmd_read_size(uint32_t id, uint8_t cmd[11]);

/* ReadObject of the whole object (no offset, no length): the contents of
 * tag 41h go to data. What they are depends on the object: a binary
 * file's bytes; for an EC key pair or public key, [P&T] and [NK] say the
 * public key. An object the policy does not let be read is SE050_ERR_SW
 * (the chip's status word in *sw). An answer longer than SE050_RSP_MAX is
 * SE050_T1_ERR_OVERFLOW from the transport; reading in parts is not here. */
int se050_read_object(struct se050_t1 *t, uint32_t id, uint8_t *data, size_t cap, size_t *len, uint16_t *sw);

/* ReadObject of SE050_ID_UNIQUE_ID: exactly SE050_UNIQUE_ID_LEN bytes to
 * uid, or an error (another length is SE050_ERR_FORMAT). */
int se050_read_unique_id(struct se050_t1 *t, uint8_t uid[SE050_UNIQUE_ID_LEN], uint16_t *sw);

/* ReadType: the object's type (the byte of tag 41h, as ReadAttributes'
 * type) to *type, and the byte of tag 42h to *transient as the chip sent
 * it (SE050_PERSISTENT, SE050_TRANSIENT, or something else, which the
 * caller must not take for either). */
int se050_read_type(struct se050_t1 *t, uint32_t id, uint8_t *type, uint8_t *transient, uint16_t *sw);

/* ReadSize: the object's size in bytes, as the chip counts it: for an EC
 * key on P-256 the part said 32, though ReadObject gives 65 bytes. [P&T]
 * reads tag 41h as two bytes, [NK] as eight; two, four and eight are taken,
 * big-endian. */
int se050_read_size(struct se050_t1 *t, uint32_t id, uint64_t *size, uint16_t *sw);

/* GetTimestamp: the SE050_TIMESTAMP_LEN bytes of tag 41h to ts, as they
 * came. Neither source says what the bytes mean; they are not interpreted. */
int se050_get_timestamp(struct se050_t1 *t, uint8_t ts[SE050_TIMESTAMP_LEN], uint16_t *sw);

/* ---- Keys: an EC key pair on NIST P-256 ---------------------------------
 *
 * THESE CHANGE THE CHIP (generate, delete) OR USE A KEY ON IT (sign,
 * verify, ECDH). What follows from
 * CONTRIBUTING.md, "Commands that change the chip":
 *
 *  - Each is put on the bus AT MOST ONCE. When the transport cannot tell
 *    whether the chip took the command, the call returns
 *    SE050_T1_ERR_UNKNOWN (t->cause holds why) and does not try again.
 *    After that, and after SE050_ERR_SW in a Platform SCP03 channel (an
 *    error status word is not authenticated there), find out what the
 *    chip holds (se050_check_object_exists, se050_read_type) before
 *    anything else; do not simply call again.
 *  - se050_p256_generate and se050_delete_object take only identifiers
 *    from SE050_ID_USER_FIRST to SE050_ID_USER_LAST, the range [P&T]
 *    leaves to the application (ex_sss_objid.h, EX_SSS_OBJID_CUST_START
 *    and _END). Anything else is SE050_T1_ERR_ARG and nothing is sent:
 *    not the applet's own objects (7FFFxxxx), not what NXP provisioned
 *    (F0000000h and up), and not the ranges in between.
 *  - DeleteAll is not here and is never sent.
 *  - What is done can be undone on the same part: a key generated is
 *    deleted with se050_delete_object. The pair is persistent and is made
 *    with no policy, so the applet's default policy applies: by NXP's
 *    APDU specification (AN12413, read 2026-12-25) every operation the
 *    object's class has, for every user, deleting included, with no
 *    secure messaging required. That is what lets the pair be deleted
 *    again, and it is NOT what a key that guards something wants.
 *  - A POLICY IS FIXED WHEN THE OBJECT IS CREATED and cannot be changed
 *    afterwards (AN12413: "A policy set can be specified when creating an
 *    object and it is not modifiable"). se050_p256_generate gives none;
 *    se050_p256_generate_with_policy ("Policies" below) gives one, and
 *    takes only a policy that leaves the pair deletable. A key that needs
 *    other rules must be made anew, not converted.
 *
 * Generating a pair, and deleting an object, use up write cycles of the
 * chip's flash; neither belongs in a loop.
 */
#define SE050_ID_USER_FIRST 0x00000001u
#define SE050_ID_USER_LAST  0x7BFFFFFFu
#define SE050_P256_PUBLIC_LEN    65 /* 04h, X and Y: the uncompressed point */
#define SE050_P256_DIGEST_LEN    32 /* SHA-256 */
#define SE050_P256_SECRET_LEN    32 /* the X coordinate of the shared point */
#define SE050_P256_SIGNATURE_MAX 72 /* an ECDSA signature in DER: SEQUENCE of two INTEGERs */
#define SE050_P256_SIGNATURE_MIN 8  /* ... the shortest that can be one */

/* The exact command bytes, for reports and tests. The verify command is
 * 50 + sig_len bytes, which se050_cmd_p256_verify returns; it does not
 * check sig_len (se050_p256_verify does). */
#define SE050_CMD_P256_VERIFY_MAX (50 + SE050_P256_SIGNATURE_MAX)
void se050_cmd_p256_generate(uint32_t id, uint8_t cmd[14]);
void se050_cmd_p256_sign(uint32_t id, const uint8_t digest[SE050_P256_DIGEST_LEN], uint8_t cmd[48]);
size_t se050_cmd_p256_verify(uint32_t id, const uint8_t digest[SE050_P256_DIGEST_LEN], const uint8_t *sig,
                             size_t sig_len, uint8_t cmd[SE050_CMD_P256_VERIFY_MAX]);
void se050_cmd_p256_ecdh(uint32_t id, const uint8_t peer[SE050_P256_PUBLIC_LEN], uint8_t cmd[82]);
void se050_cmd_delete_object(uint32_t id, uint8_t cmd[11]);

/* WriteECKey with neither key given: the chip generates a persistent key
 * pair on NIST P-256 as object id. The private key never leaves the chip.
 * When the object exists already, AN12413 says a write updates its value
 * and keeps its attributes; for a generated pair that is TO BE CHECKED.
 * Call se050_check_object_exists first and do not generate over an
 * object. */
int se050_p256_generate(struct se050_t1 *t, uint32_t id, uint16_t *sw);

/* The public key of pair id: ReadObject, which must answer exactly
 * SE050_P256_PUBLIC_LEN bytes beginning with 04h (SE050_ERR_FORMAT
 * otherwise; the answer is then se050_last_answer). Only reads. */
int se050_p256_public_key(struct se050_t1 *t, uint32_t id, uint8_t pub[SE050_P256_PUBLIC_LEN], uint16_t *sw);

/* ECDSASign with key id over a SHA-256 digest the caller computed: the
 * chip does not hash. The signature, as the chip sent it (the sources say
 * DER), goes to sig, at most cap bytes, its length to *len. Without a
 * Platform SCP03 channel someone on the bus can swap the digest: the chip
 * then signs something else. */
int se050_p256_sign(struct se050_t1 *t, uint32_t id, const uint8_t digest[SE050_P256_DIGEST_LEN], uint8_t *sig,
                    size_t cap, size_t *len, uint16_t *sw);

/* ECDSAVerify with the public key of object id: the Result byte to
 * *result as the chip sent it (SE050_RESULT_SUCCESS: the signature is
 * good; anything else is not a good signature). sig_len from
 * SE050_P256_SIGNATURE_MIN to _MAX, else SE050_T1_ERR_ARG. Without a
 * channel the answer is only as good as the bus. */
int se050_p256_verify(struct se050_t1 *t, uint32_t id, const uint8_t digest[SE050_P256_DIGEST_LEN],
                      const uint8_t *sig, size_t sig_len, uint8_t *result, uint16_t *sw);

/* ECDH with the private key of pair id and the other side's public key
 * (65 bytes beginning with 04h, else SE050_T1_ERR_ARG): the shared secret,
 * exactly SE050_P256_SECRET_LEN bytes, to secret. Without a channel the
 * secret crosses the bus in the clear. It is zeroed in the answer buffer
 * before the call returns; zero your copy when you are done with it. */
int se050_p256_ecdh(struct se050_t1 *t, uint32_t id, const uint8_t peer[SE050_P256_PUBLIC_LEN],
                    uint8_t secret[SE050_P256_SECRET_LEN], uint16_t *sw);

/* DeleteSecureObject: object id is gone for good. Only identifiers in the
 * user range (above). */
int se050_delete_object(struct se050_t1 *t, uint32_t id, uint16_t *sw);

/* ---- Policies: what may be done with an object, and by whom -------------
 *
 * UNVERIFIED: not run on a part.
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
 * are not in this library yet; a rule for another user can be given now
 * so that the object need not be made anew when they are, and "a specific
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
 *    until this library can open sessions and that has run on a part.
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

/* THE CHIP DOES NOT GENERATE A SYMMETRIC KEY: WriteSymmKey takes an AES
 * key's value from outside (AN12413 4.7.1.3, where the value is not
 * optional; [NK] write_symm_key; [P&T] generates only EC and RSA keys),
 * so such a key has been on the bus and in the application's memory. A
 * secret that must be made in the chip and never leave it is an EC key
 * pair, used by ECDH (docs/se050.md, "A key that guards other keys").
 * There is no command for AES keys here. */

#endif
