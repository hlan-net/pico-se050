/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See se050_p256.h.
 *
 * Written for this project; no code was copied. The command bytes were
 * read on 2026-12-25 in the two implementations se050_apdu.c names, at
 * the same commits ([P&T] 7102413e, [NK] ac7bd0ec), and every command was
 * answered with 9000 by an SE050E2 on 2026-12-28 (docs/se050.md). Each
 * field with where it is in [P&T]
 * (hostlib/hostLib/inc/se05x_enums.h: kSE05x_INS_WRITE line 114, kSE05x_INS_CRYPTO 118,
 * kSE05x_P1_KEY_PAIR 138, kSE05x_P1_EC 145, kSE05x_P1_SIGNATURE 155,
 * kSE05x_P2_SIGN 177, kSE05x_P2_VERIFY 178, kSE05x_P2_DH 183,
 * kSE05x_P2_DELETE_OBJECT 204, kSE05x_TAG_5 300,
 * kSE05x_ECSignatureAlgo_SHA_256 334, kSE05x_ECCurve_NIST_P256 513;
 * [NK] se05x.rs: INS_WRITE line 809, INS_CRYPTO 812, P1_KEY_PAIR 828,
 * P1_EC 835, P1_SIGNATURE 845, P2_SIGN 855, P2_VERIFY 856, P2_DH 861,
 * P2_DELETE_OBJECT 880). Both agree on CLA, INS, P1, P2 and the tags:
 *
 *  - WriteECKey, generating: 80 01 61 00, Lc 09, 41 04 and the identifier,
 *    42 01 03. INS 01 (WRITE) with neither the transient nor the
 *    authentication-object bit; P1 61h is EC (01h) with key pair (60h);
 *    the curve in tag 42h, 03h NIST P-256. [P&T] Se05x_API_WriteECKey
 *    (se05x_APDU_impl.h line 236) through DoAPDUTx_s_Case3: no Le. With
 *    no policy (tag 11h), no maximum of attempts (tag 12h) and no key
 *    (tags 43h, 44h) those fields are left out (tlvSet_Se05xPolicy,
 *    tlvSet_MaxAttemps, tlvSet_u8bufOptional), and with neither key the
 *    chip generates the pair ([P&T] refuses to "generate" a private key
 *    alone). [NK] write_ec_key (commands.toml line 120), all four
 *    optional. The answer: the status word alone.
 *  - ECDSASign: 80 03 0C 09, Lc 2B, 41 04 and the identifier, 42 01 21
 *    (SHA-256), 43 20 and the digest. [P&T] Se05x_API_ECDSASign (line
 *    1771) through _Case4: no Le. [NK] ecdsa_sign (line 525), Le "Max".
 *    The answer: tag 41h with the signature. [NK] notes "ASN.1 format";
 *    the bytes are passed on as they came.
 *  - ECDSAVerify: 80 03 0C 0A, Lc, 41 04 and the identifier, 42 01 21, 43
 *    20 and the digest, 45 and the signature (tag 45h, not 44h, in both).
 *    [P&T] Se05x_API_ECDSAVerify (line 1871) through _Case4; [NK]
 *    ecdsa_verify (line 574), Le 03. The answer: tag 41h, one Result
 *    byte (01 success, 02 failure).
 *  - ECDH: 80 03 01 0F, Lc 00 00 49, 41 04 and the identifier, 42 41 and
 *    the other side's public key (65 bytes), Le 00 00. [P&T]
 *    Se05x_API_ECDHGenerateSharedSecret (line 1981) through _Case4_ext.
 *    [NK] ecdh_generate_shared_secret (line 609), Le "Max". The answer: tag 41h with the
 *    shared secret.
 *  - DeleteSecureObject: 80 04 00 28, Lc 06, 41 04 and the identifier.
 *    [P&T] Se05x_API_DeleteSecureObject (line 1506) through _Case3; [NK]
 *    delete_secure_object (line 402). The answer: the status word alone.
 *  - A TLV length up to 7Fh is one byte ([P&T] tlvSet_u8buf, se05x_tlv.c
 *    line 245); every length written here is.
 *  - The identifiers an application may use: 00000001h to 7BFFFFFFh
 *    ([P&T] sss/ex/inc/ex_sss_objid.h, EX_SSS_OBJID_CUST_START line 30
 *    and _END line 32). 7FFF0000h to 7FFFFFFFh are the applet's (line 54
 *    to 57), F0000000h and up what NXP provisions (line 66 to 89).
 *
 * As in se050_apdu.c, the headers are constants and only the identifier,
 * the digest, the signature and the public key are written into a copy of
 * them. P2 28h (DeleteObject) sits two below 2Ah (DeleteAll) under the
 * same INS 04h: it is a constant, checked below, and DeleteAll is never
 * sent. Every command here goes through se050_exchange_once, on the bus at
 * most once, but the read of the public key, which is ReadObject
 * (se050_apdu.c).
 */
#include "se050_p256.h"

#include <stdbool.h>
#include <string.h>

#include "se050_apdu_internal.h"

static void put_id(uint8_t *p, uint32_t id) {
  p[0] = (uint8_t) (id >> 24);
  p[1] = (uint8_t) (id >> 16);
  p[2] = (uint8_t) (id >> 8);
  p[3] = (uint8_t) id;
}

/* The end of every command here, as in se050_apdu.c: the answer is zeroed
 * in the buffer unless it did not have the expected form. */
static int done(struct se050_t1 *t, int r) {
  if (r != SE050_ERR_FORMAT) se050_forget_answer(t);
  return r;
}

/* The answer must be exactly one TLV of tag 41h, as [P&T] takes it. */
static int one_tlv(const struct se050_t1 *t, size_t len, const uint8_t **val, size_t *val_len) {
  size_t pos = 0;
  int r = se050_tlv_next(t->answer, len, &pos, 0x41, val, val_len);

  if (r != SE050_T1_OK) return r;
  return pos == len ? SE050_T1_OK : SE050_ERR_FORMAT;
}

/* P2 of DeleteSecureObject: 28h, and NOT 2Ah (DeleteAll). */
#define P2_DELETE_OBJECT 0x28
_Static_assert(P2_DELETE_OBJECT == 0x28 && P2_DELETE_OBJECT != 0x2A, "DeleteSecureObject is P2 28h");

/* header, Lc 09, tag 41h of four bytes: the identifier follows, then the curve */
static const uint8_t head_generate[7] = {0x80, 0x01, 0x61, 0x00, 0x09, 0x41, 0x04};
static const uint8_t tail_generate[3] = {0x42, 0x01, 0x03};
/* header, Lc 2Bh, tag 41h: the identifier, then the algorithm and the digest's tag */
static const uint8_t head_sign[7] = {0x80, 0x03, 0x0C, 0x09, 0x2B, 0x41, 0x04};
/* header; Lc is written after it */
static const uint8_t head_verify[4] = {0x80, 0x03, 0x0C, 0x0A};
static const uint8_t algo_digest[5] = {0x42, 0x01, 0x21, 0x43, 0x20};
/* header, Lc 00 00 49, tag 41h: the identifier, then the key's tag, the key and Le 00 00 */
static const uint8_t head_ecdh[9] = {0x80, 0x03, 0x01, 0x0F, 0x00, 0x00, 0x49, 0x41, 0x04};
static const uint8_t head_delete[7] = {0x80, 0x04, 0x00, P2_DELETE_OBJECT, 0x06, 0x41, 0x04};

static bool user_id(uint32_t id) {
  return id >= SE050_ID_USER_FIRST && id <= SE050_ID_USER_LAST;
}

void se050_cmd_p256_generate(uint32_t id, uint8_t cmd[14]) {
  memcpy(cmd, head_generate, sizeof(head_generate));
  put_id(cmd + 7, id);
  memcpy(cmd + 11, tail_generate, sizeof(tail_generate));
}

void se050_cmd_p256_sign(uint32_t id, const uint8_t digest[SE050_P256_DIGEST_LEN], uint8_t cmd[48]) {
  memcpy(cmd, head_sign, sizeof(head_sign));
  put_id(cmd + 7, id);
  memcpy(cmd + 11, algo_digest, sizeof(algo_digest));
  memcpy(cmd + 16, digest, SE050_P256_DIGEST_LEN);
}

size_t se050_cmd_p256_verify(uint32_t id, const uint8_t digest[SE050_P256_DIGEST_LEN], const uint8_t *sig,
                             size_t sig_len, uint8_t cmd[SE050_CMD_P256_VERIFY_MAX]) {
  memcpy(cmd, head_verify, sizeof(head_verify));
  cmd[4] = (uint8_t) (6 + 3 + 2 + SE050_P256_DIGEST_LEN + 2 + sig_len); /* at most 75h */
  cmd[5] = 0x41;
  cmd[6] = 0x04;
  put_id(cmd + 7, id);
  memcpy(cmd + 11, algo_digest, sizeof(algo_digest));
  memcpy(cmd + 16, digest, SE050_P256_DIGEST_LEN);
  cmd[48] = 0x45;
  cmd[49] = (uint8_t) sig_len;
  memcpy(cmd + 50, sig, sig_len);
  return 50 + sig_len;
}

void se050_cmd_p256_ecdh(uint32_t id, const uint8_t peer[SE050_P256_PUBLIC_LEN], uint8_t cmd[82]) {
  memcpy(cmd, head_ecdh, sizeof(head_ecdh));
  put_id(cmd + 9, id);
  cmd[13] = 0x42;
  cmd[14] = SE050_P256_PUBLIC_LEN;
  memcpy(cmd + 15, peer, SE050_P256_PUBLIC_LEN);
  cmd[80] = 0x00; /* extended Le */
  cmd[81] = 0x00;
}

void se050_cmd_delete_object(uint32_t id, uint8_t cmd[11]) {
  memcpy(cmd, head_delete, sizeof(head_delete));
  put_id(cmd + 7, id);
}

/* A command answered with the status word alone. */
static int once_no_data(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, uint16_t *sw) {
  size_t n;
  int r = se050_exchange_once(t, cmd, cmd_len, &n, sw);

  if (r != SE050_T1_OK) return done(t, r);
  return done(t, n == 0 ? SE050_T1_OK : SE050_ERR_FORMAT);
}

int se050_p256_generate(struct se050_t1 *t, uint32_t id, uint16_t *sw) {
  uint8_t cmd[14];

  *sw = 0;
  if (!user_id(id)) return SE050_T1_ERR_ARG;
  se050_cmd_p256_generate(id, cmd);
  return once_no_data(t, cmd, sizeof(cmd), sw);
}

int se050_delete_object(struct se050_t1 *t, uint32_t id, uint16_t *sw) {
  uint8_t cmd[11];

  *sw = 0;
  if (!user_id(id)) return SE050_T1_ERR_ARG;
  se050_cmd_delete_object(id, cmd);
  return once_no_data(t, cmd, sizeof(cmd), sw);
}

int se050_p256_public_key(struct se050_t1 *t, uint32_t id, uint8_t pub[SE050_P256_PUBLIC_LEN], uint16_t *sw) {
  uint8_t cmd[15];
  const uint8_t *val;
  size_t n, vlen;
  int r;

  se050_cmd_read_object(id, cmd);
  r = se050_exchange_read(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = one_tlv(t, n, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != SE050_P256_PUBLIC_LEN || val[0] != 0x04) return done(t, SE050_ERR_FORMAT);
  memcpy(pub, val, SE050_P256_PUBLIC_LEN);
  return done(t, SE050_T1_OK);
}

int se050_p256_sign(struct se050_t1 *t, uint32_t id, const uint8_t digest[SE050_P256_DIGEST_LEN], uint8_t *sig,
                    size_t cap, size_t *len, uint16_t *sw) {
  uint8_t cmd[48];
  const uint8_t *val;
  size_t n, vlen;
  int r;

  *len = 0;
  se050_cmd_p256_sign(id, digest, cmd);
  r = se050_exchange_once(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = one_tlv(t, n, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen == 0) return done(t, SE050_ERR_FORMAT);
  if (vlen > cap) return done(t, SE050_T1_ERR_OVERFLOW);
  memcpy(sig, val, vlen);
  *len = vlen;
  return done(t, SE050_T1_OK);
}

int se050_p256_verify(struct se050_t1 *t, uint32_t id, const uint8_t digest[SE050_P256_DIGEST_LEN],
                      const uint8_t *sig, size_t sig_len, uint8_t *result, uint16_t *sw) {
  uint8_t cmd[SE050_CMD_P256_VERIFY_MAX];
  const uint8_t *val;
  size_t n, vlen, cmd_len;
  int r;

  *result = 0;
  *sw = 0;
  if (sig_len < SE050_P256_SIGNATURE_MIN || sig_len > SE050_P256_SIGNATURE_MAX) return SE050_T1_ERR_ARG;
  cmd_len = se050_cmd_p256_verify(id, digest, sig, sig_len, cmd);
  r = se050_exchange_once(t, cmd, cmd_len, &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = one_tlv(t, n, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != 1) return done(t, SE050_ERR_FORMAT);
  *result = val[0];
  return done(t, SE050_T1_OK);
}

int se050_p256_ecdh(struct se050_t1 *t, uint32_t id, const uint8_t peer[SE050_P256_PUBLIC_LEN],
                    uint8_t secret[SE050_P256_SECRET_LEN], uint16_t *sw) {
  uint8_t cmd[82];
  const uint8_t *val;
  size_t n, vlen;
  int r;

  *sw = 0;
  if (peer[0] != 0x04) return SE050_T1_ERR_ARG;
  se050_cmd_p256_ecdh(id, peer, cmd);
  r = se050_exchange_once(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = one_tlv(t, n, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  /* a secret of another length is not kept for se050_last_answer either */
  if (vlen != SE050_P256_SECRET_LEN) {
    se050_forget_answer(t);
    return SE050_ERR_FORMAT;
  }
  memcpy(secret, val, SE050_P256_SECRET_LEN);
  return done(t, SE050_T1_OK);
}
