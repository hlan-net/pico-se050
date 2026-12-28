/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See se050_unverified.h: commands left out of the default build.
 *
 * Written for this project; no code was copied. The command bytes were
 * read on 2026-12-25 in the two implementations se050_apdu.c names, at
 * the same commits ([P&T] 7102413e, [NK] ac7bd0ec), and every
 * command but WriteECKey with a policy set, which has not run on a part,
 * was answered with 9000 by an SE050E2 on 2026-12-28 (docs/se050.md). Each field with where it is in [P&T]
 * (hostlib/hostLib/inc/se05x_enums.h: kSE05x_AppletResID_UNIQUE_ID line
 * 46, kSE05x_INS_READ 116, kSE05x_INS_MGMT 120, kSE05x_P1_DEFAULT 144,
 * kSE05x_P2_DEFAULT 173, kSE05x_P2_SIZE 176, kSE05x_P2_TYPE 202,
 * kSE05x_P2_TIME 222, kSE05x_TAG_1 to _3 296 to 298,
 * SE05x_TransientIndicator_t 698 to 700) and in [NK] (src/se05x.rs:
 * UNIQUE_ID line 701, P2_DEFAULT 851, P2_SIZE 854, P2_TYPE 878, P2_TIME
 * 897, TransientIndicator 1303; src/se05x/commands.toml). Both agree on
 * CLA, INS, P1, P2 and the tags; Lc and Le are written as [P&T] writes
 * them (se050_apdu.c, "How [P&T] writes Lc and Le").
 *
 *  - ReadObject: 80 02 00 00, Lc 00 00 06, 41 04 and the identifier, Le
 *    00 00. [P&T] Se05x_API_ReadObject (se05x_APDU_impl.h line 759)
 *    through _Case4_ext; its offset (tag 42h) and length (tag 43h) are
 *    left out when they are 0 (tlvSet_U16Optional, se05x_tlv.c line 80),
 *    and the whole object is read. [NK] read_object (commands.toml line
 *    256): offset, length and an RSA key component (tag 44h) optional, Le
 *    "Max". Only the form without them is sent here. The answer: tag 41h
 *    with the data, and the status word right after it ([P&T]).
 *  - ReadType: 80 02 00 26, Lc 06, 41 04 and the identifier. [P&T]
 *    Se05x_API_ReadType (line 1332) through _Case4, with no attestation:
 *    no Le. [NK] read_type (line 347), Le "Max". The answer: tag 41h with
 *    the type, one byte, then tag 42h with a TransientIndicator, one byte
 *    (01 persistent, 02 transient).
 *  - ReadSize: 80 02 00 07, Lc 06, 41 04 and the identifier. [P&T]
 *    Se05x_API_ReadSize (line 1378) through _Case4: no Le. [NK] read_size
 *    (line 361), Le "Max". The answer's tag 41h: [P&T] reads two bytes
 *    (tlvGet_U16), [NK] eight (Be<u64>). THE SOURCES DISAGREE; two, four
 *    and eight bytes are taken. The part's answer was one of these; which
 *    is TO BE CHECKED.
 *  - GetTimestamp: 80 04 00 3D, then 00. [P&T] Se05x_API_GetTimestamp
 *    (line 3754) through _Case2: no data and the single 00. [NK]
 *    get_timestamp (line 964), Le 14h. The answer: tag 41h with 12 bytes
 *    ([P&T] SE05x_TimeStamp_t, se05x_tlv.h line 246; [NK] [u8; 12]).
 *  - The unique identifier: object 7FFF0206h, 18 bytes ([NK]
 *    read_attest_object's chip_unique_id, commands.toml line 292).
 *
 * The key commands, read on the same day in the same files ([P&T]
 * se05x_enums.h: kSE05x_INS_WRITE line 114, kSE05x_INS_CRYPTO 118,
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
 * sent. Every command of this second group goes through
 * se050_exchange_once: on the bus at most once.
 */
#ifdef SE050_UNVERIFIED

#include "se050_unverified.h"

#include <stdbool.h>
#include <string.h>

#include "se050_apdu_internal.h"

const uint8_t se050_cmd_get_timestamp[5] = {0x80, 0x04, 0x00, 0x3D, 0x00};

/* header, Lc 00 00 06, tag 41h of four bytes: the identifier follows, then Le 00 00 */
static const uint8_t head_read_object[9] = {0x80, 0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x41, 0x04};
/* header, Lc 06, tag 41h of four bytes: the identifier follows */
static const uint8_t head_read_type[7] = {0x80, 0x02, 0x00, 0x26, 0x06, 0x41, 0x04};
static const uint8_t head_read_size[7] = {0x80, 0x02, 0x00, 0x07, 0x06, 0x41, 0x04};

static void put_id(uint8_t *p, uint32_t id) {
  p[0] = (uint8_t) (id >> 24);
  p[1] = (uint8_t) (id >> 16);
  p[2] = (uint8_t) (id >> 8);
  p[3] = (uint8_t) id;
}

void se050_cmd_read_object(uint32_t id, uint8_t cmd[15]) {
  memcpy(cmd, head_read_object, sizeof(head_read_object));
  put_id(cmd + 9, id);
  cmd[13] = 0x00; /* extended Le */
  cmd[14] = 0x00;
}

void se050_cmd_read_type(uint32_t id, uint8_t cmd[11]) {
  memcpy(cmd, head_read_type, sizeof(head_read_type));
  put_id(cmd + 7, id);
}

void se050_cmd_read_size(uint32_t id, uint8_t cmd[11]) {
  memcpy(cmd, head_read_size, sizeof(head_read_size));
  put_id(cmd + 7, id);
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

int se050_read_object(struct se050_t1 *t, uint32_t id, uint8_t *data, size_t cap, size_t *len, uint16_t *sw) {
  uint8_t cmd[15];
  const uint8_t *val;
  size_t n, vlen;
  int r;

  *len = 0;
  se050_cmd_read_object(id, cmd);
  r = se050_exchange_read(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = one_tlv(t, n, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen > cap) return done(t, SE050_T1_ERR_OVERFLOW);
  memcpy(data, val, vlen);
  *len = vlen;
  return done(t, SE050_T1_OK);
}

int se050_read_unique_id(struct se050_t1 *t, uint8_t uid[SE050_UNIQUE_ID_LEN], uint16_t *sw) {
  uint8_t cmd[15];
  const uint8_t *val;
  size_t n, vlen;
  int r;

  se050_cmd_read_object(SE050_ID_UNIQUE_ID, cmd);
  r = se050_exchange_read(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = one_tlv(t, n, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != SE050_UNIQUE_ID_LEN) return done(t, SE050_ERR_FORMAT);
  memcpy(uid, val, SE050_UNIQUE_ID_LEN);
  return done(t, SE050_T1_OK);
}

int se050_read_type(struct se050_t1 *t, uint32_t id, uint8_t *type, uint8_t *transient, uint16_t *sw) {
  uint8_t cmd[11];
  const uint8_t *val;
  size_t n, vlen, pos = 0;
  int r;

  *type = 0;
  *transient = 0;
  se050_cmd_read_type(id, cmd);
  r = se050_exchange_read(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = se050_tlv_next(t->answer, n, &pos, 0x41, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != 1) return done(t, SE050_ERR_FORMAT);
  *type = val[0];
  r = se050_tlv_next(t->answer, n, &pos, 0x42, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != 1 || pos != n) return done(t, SE050_ERR_FORMAT);
  *transient = val[0];
  return done(t, SE050_T1_OK);
}

int se050_read_size(struct se050_t1 *t, uint32_t id, uint64_t *size, uint16_t *sw) {
  uint8_t cmd[11];
  const uint8_t *val;
  size_t n, vlen, i;
  int r;

  *size = 0;
  se050_cmd_read_size(id, cmd);
  r = se050_exchange_read(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = one_tlv(t, n, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != 2 && vlen != 4 && vlen != 8) return done(t, SE050_ERR_FORMAT);
  for (i = 0; i < vlen; i++) *size = *size << 8 | val[i];
  return done(t, SE050_T1_OK);
}

int se050_get_timestamp(struct se050_t1 *t, uint8_t ts[SE050_TIMESTAMP_LEN], uint16_t *sw) {
  const uint8_t *val;
  size_t n, vlen;
  int r;

  r = se050_exchange_read(t, se050_cmd_get_timestamp, sizeof(se050_cmd_get_timestamp), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = one_tlv(t, n, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != SE050_TIMESTAMP_LEN) return done(t, SE050_ERR_FORMAT);
  memcpy(ts, val, SE050_TIMESTAMP_LEN);
  return done(t, SE050_T1_OK);
}

/* ---- keys ------------------------------------------------------------- */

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

/* ---- policies, and the keys made with them -----------------------------
 *
 * Read on 2026-12-26, in the same files at the same commits, and in NXP's
 * AN12413 (SE050 APDU Specification, Rev. 2.12, 24 March 2021; the SE050E
 * runs a later applet, so what follows is TO BE CHECKED on it):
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
 *  - WriteECKey with a policy: as above with tag 11h first, Lc 09h more
 *    by the policy's two bytes of tag and length and its value.
 *  - A symmetric key is not made by the chip: WriteSymmKey takes its
 *    value ([NK] write_symm_key, commands.toml line 175, where policy,
 *    maximum of attempts and KEK are optional and the value is not;
 *    AN12413 4.7.1.3 the same; [P&T] sss_se05x_key_store_generate_key,
 *    sss/src/se05x/fsl_sss_se05x_apis.c line 3931, has EC and RSA only).
 *    No command for one is here.
 *
 * The command goes through se050_exchange_once.
 */

static const uint8_t head_write_ec[4] = {0x80, 0x01, 0x61, 0x00};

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
