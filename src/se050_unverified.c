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
 */
#ifdef SE050_UNVERIFIED

#include "se050_unverified.h"

#include <stdbool.h>
#include <string.h>

#include "se050_apdu_internal.h"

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

#else

/* Not built: SE050_UNVERIFIED is not defined (se050_unverified.h). */
typedef int se050_unverified_not_built;

#endif
