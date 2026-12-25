/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See se050_unverified.h: commands that have NOT run on a part.
 *
 * Written for this project; no code was copied. The command bytes were
 * read on 2026-12-25 in the two implementations se050_apdu.c names, at
 * the same commits ([P&T] 7102413e, [NK] ac7bd0ec), and nothing here has
 * been checked on a chip. Each field with where it is in [P&T]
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
 *    and eight bytes are taken. TO BE CHECKED on a part.
 *  - GetTimestamp: 80 04 00 3D, then 00. [P&T] Se05x_API_GetTimestamp
 *    (line 3754) through _Case2: no data and the single 00. [NK]
 *    get_timestamp (line 964), Le 14h. The answer: tag 41h with 12 bytes
 *    ([P&T] SE05x_TimeStamp_t, se05x_tlv.h line 246; [NK] [u8; 12]).
 *  - The unique identifier: object 7FFF0206h, 18 bytes ([NK]
 *    read_attest_object's chip_unique_id, commands.toml line 292).
 *
 * As in se050_apdu.c, the headers are constants and only the identifier is
 * written into a copy of them. Under INS 02h (READ) none of the P2 values
 * here is next to one that changes the chip; INS 01h is WRITE and 03h
 * CRYPTO, and neither appears in this file.
 */
#ifdef SE050_UNVERIFIED

#include "se050_unverified.h"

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

#else

/* Not built: SE050_UNVERIFIED is not defined (se050_unverified.h). */
typedef int se050_unverified_not_built;

#endif
