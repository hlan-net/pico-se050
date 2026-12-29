/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See se050_apdu.h.
 *
 * Written for this project; no code was copied. The command bytes were
 * read, on 2026-12-12 and 2026-12-13, in two public implementations, and
 * checked on an SE050E2 ("seen", docs/se050.md):
 *
 *  [P&T] NXP's Plug & Trust middleware, github.com/NXP/plug-and-trust,
 *        commit 7102413e: hostlib/hostLib/inc/sm_const.h (APPLET_NAME for
 *        SSS_HAVE_APPLET_SE05X_IOT), libCommon/infra/global_platf.c
 *        (GP_Select), libCommon/infra/sm_connect.c (what the SELECT answer
 *        is read as), inc/se05x_enums.h and se05x_tlv.h (kSE05x_CLA,
 *        INS_MGMT, P1_DEFAULT, P2_VERSION, P2_RANDOM, TAG_1),
 *        se05x_03_xx_xx/se05x_APDU_impl.h (Se05x_API_GetVersion,
 *        Se05x_API_GetRandom), se05x/src/se05x_tlv.c (TLV lengths,
 *        DoAPDUTxRx_s_Case2 and _Case4_ext) and
 *        sss/src/se05x/fsl_sss_se05x_apis.c (sss_se05x_channel_txnRaw: how
 *        Lc and Le are written). The same constants are in NXP's
 *        Apache-2.0 nano package (github.com/NXPPlugNTrust/nano-package,
 *        lib/apdu/se05x_types.h).
 *  [NK]  Nitrokey's se05x crate, github.com/Nitrokey/se05x, commit
 *        ac7bd0ec: src/se05x.rs (APP_ID, Select, INS_MGMT, P2_VERSION,
 *        P2_RANDOM, TAG_1, ObjectAttributes) and src/se05x/commands.rs
 *        and commands.toml (GetVersion, GetRandom and the other five).
 *
 *  - The IoT applet's AID: A0 00 00 03 96 54 53 00 00 00 01 03 00 00 00 00.
 *    [P&T] and [NK] agree.
 *  - SELECT: CLA 00, INS A4, P1 04, P2 00, Lc 10, the AID, Le 00. [P&T]
 *    GP_Select (CLA_ISO7816 0, INS_GP_SELECT A4, P1 4, P2 0, Le 0); [NK]
 *    has the same header with Le 07. [P&T] sm_connect.c takes 4, 5 or 7
 *    bytes of answer as the applet's version, the first three bytes being
 *    major, minor, patch. Seen: 7 bytes.
 *  - GetVersion: CLA 80, INS 04 (MGMT), P1 00, P2 20 (VERSION), no data,
 *    Le 00; the answer is TLV 41h with the version, then 9000. [P&T]
 *    Se05x_API_GetVersion through DoAPDUTxRx_s_Case2, which writes the
 *    header and a one-byte Le of 00; [NK] GetVersion (Le 11).
 *  - GetRandom: CLA 80, INS 04, P1 00, P2 49 (RANDOM), data TLV 41h with
 *    the length as two bytes, big-endian; [P&T] sends it with an extended
 *    Lc (00 00 04) and an extended Le (00 00) (Case4_ext, hasle). The
 *    answer is TLV 41h with the bytes, then 9000.
 *  - A TLV length is one byte up to 7Fh, or 81h and one byte, or 82h and
 *    two. [P&T] tlvGet_u8buf. Seen: the chip writes the 82h form.
 *
 * How [P&T] writes Lc and Le (sss_se05x_channel_txnRaw, with hasle 0 for
 * DoAPDUTxRx_s_Case2 and _Case4, 1 for _Case4_ext; se05x_Transform passes
 * header and data through unchanged when there is no session): with data
 * and hasle 0, a one-byte Lc and no Le at all; with no data, a single 00
 * after the header; with hasle 1, Lc as 00 and two bytes, then Le 00 00.
 * [NK] writes some of these with an Le; [P&T]'s bytes are used. Seen: the
 * chip answers all of them, written so, with 9000.
 *
 * The five commands added on 2026-12-13, each field with where it is in
 * [P&T] (se05x_enums.h: kSE05x_INS_READ line 116, kSE05x_INS_MGMT 120,
 * kSE05x_P1_DEFAULT 144, kSE05x_P1_CURVE 154, the P2 values 200 to 220,
 * kSE05x_TAG_1 to _4 296 to 299; se05x_tlv.h kSE05x_CLA 80h line 30) and
 * in [NK] (src/se05x.rs: TAG_1 line 794, INS_READ 810, INS_MGMT 813,
 * P1_DEFAULT 834, P1_CURVE 844, P2 values 876 to 895;
 * src/se05x/commands.toml). Both agree on CLA, INS, P1, P2 and the tags:
 *
 *  - ReadECCurveList: 80 02 0B 25, then 00. [P&T]
 *    Se05x_API_ReadECCurveList (se05x_APDU_impl.h line 1623) through _Case4
 *    with no data, so the single 00. [NK] read_ec_curve_list (commands.toml
 *    line 445) with an expected length of 0; its iso7816 crate, which
 *    writes the bytes, was not read. The answer: tag 41h, one SetIndicator
 *    for each curve identifier, from 01h, in order. Seen: 17 bytes, only
 *    the third (03h, NIST P-256) set.
 *  - GetFreeMemory: 80 04 00 22, Lc 03, 41 01 and the memory type (01
 *    persistent, 02 transient cleared on reset, 03 transient cleared on
 *    deselect: [P&T] SE05x_MemoryType_t lines 263 to 269, [NK] MEM_* lines
 *    1010 to 1014). [P&T] Se05x_API_GetFreeMemory (line 3785) through
 *    _Case4, TLVSET_MemoryType being TLVSET_U8: no Le. [NK]
 *    get_free_memory (line 975): Le 06. The answer's tag 41h: [P&T] four
 *    bytes when SE05X_CHECK_52F_VERSION holds (the patch byte of the
 *    version 10h to 1Fh), two otherwise; [NK] two. Both are taken. Seen:
 *    two bytes, 7FFFh for the persistent memory of a new SE050E2, whose
 *    data sheet gives it more user memory than that; so 7FFFh is taken as
 *    a cap, and reported as 32768 bytes or more.
 *  - ReadIDList: 80 02 00 25, Lc 00 00 07, 41 02 and the offset (two
 *    bytes, big-endian: [P&T] tlvSet_U16), 42 01 FF (all types: [NK]
 *    SecureObjectFilter::All line 1553), Le 00 00. [P&T]
 *    Se05x_API_ReadIDList (line 1414) through _Case4_ext. [NK] read_id_list
 *    (line 374), Le "Max". The answer: tag 41h with a MoreIndicator, tag
 *    42h with 4-byte identifiers. The next command's offset is the number
 *    of identifiers so far.
 *  - CheckObjectExists: 80 04 00 27, Lc 06, 41 04 and the identifier (four
 *    bytes, big-endian: [P&T] tlvSet_U32). [P&T] Se05x_API_CheckObjectExists
 *    (line 1468) through _Case4: no Le. [NK] check_object_exists (line
 *    389), Le "Max". The answer: tag 41h, one Result byte.
 *  - ReadAttributes: 80 02 00 3B, Lc 06, 41 04 and the identifier. [P&T]
 *    Se05x_API_ReadObjectAttributes (se05x_04_xx_APDU_impl.h line 807)
 *    through _Case4: no Le. [NK] read_attributes (line 295), expected
 *    length 0. The answer: tag 43h for applet 7.2 and later ([P&T]; seen);
 *    [P&T] before 7.2 and [NK] read tag 42h.
 *  - The values in the answers: Result 01 success, 02 failure ([P&T] lines
 *    689 to 691, [NK] line 1000); SetIndicator 01 not set, 02 set ([P&T]
 *    707 to 709, [NK] 1006); MoreIndicator 01 no more, 02 more ([P&T] 716
 *    to 720, [NK] 1119). This code returns the MoreIndicator as sent and
 *    the caller follows only 02h.
 *  - [P&T] takes the answers strictly: the tags in order, and the status
 *    word right after them (rspIndex + 2 == rspbufLen). So does this code
 *    for the five; it takes any of the three length forms, as for the
 *    first three commands, where [P&T]'s tlvGet_U8 and tlvGet_U16 take only
 *    a one-byte length.
 *
 * The four commands read on 2026-12-25 in the same two implementations, at
 * the same commits, and answered with 9000 by an SE050E2 on 2026-12-28
 * (docs/se050.md). Each field with where it is in [P&T]
 * (hostlib/hostLib/inc/se05x_enums.h: kSE05x_AppletResID_UNIQUE_ID line
 * 46, kSE05x_INS_READ 116, kSE05x_INS_MGMT 120, kSE05x_P1_DEFAULT 144,
 * kSE05x_P2_DEFAULT 173, kSE05x_P2_SIZE 176, kSE05x_P2_TYPE 202,
 * kSE05x_P2_TIME 222, kSE05x_TAG_1 to _3 296 to 298,
 * SE05x_TransientIndicator_t 698 to 700) and in [NK] (src/se05x.rs:
 * UNIQUE_ID line 701, P2_DEFAULT 851, P2_SIZE 854, P2_TYPE 878, P2_TIME
 * 897, TransientIndicator 1303; src/se05x/commands.toml). Both agree on
 * CLA, INS, P1, P2 and the tags; Lc and Le are written as [P&T] writes
 * them (above).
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
 * Nearby values that must never be sent by mistake ([P&T] se05x_enums.h
 * and [NK] P2_DELETE_ALL): P2 2Ah under INS 04 is DeleteAll, P2 28h DeleteObject; INS 01h is
 * WRITE and 03h CRYPTO. The command bytes are therefore constants here, not
 * assembled from parameters; only payload values (GetRandom's length, the
 * list offset, an object identifier) are written into a copy of them.
 */
#include "se050_apdu.h"
#include "se050_apdu_internal.h"
#include "se050_t1_internal.h"

#include <string.h>

#ifndef SE050_NO_SCP03
#include "se050_scp03.h"
_Static_assert(SE050_BUFFER_SIZE == SE050_RSP_MAX + SE050_SCP03_OVERHEAD, "room for an answer in the channel");
#endif

/* P2 of CheckObjectExists. 27h, and NOT 28h (DeleteObject) or 2Ah
 * (DeleteAll), which sit next to it under the same INS 04h. */
#define P2_EXIST 0x27
_Static_assert(P2_EXIST == 0x27 && P2_EXIST != 0x28 && P2_EXIST != 0x2A, "CheckObjectExists is P2 27h");

const uint8_t se050_cmd_select[22] = {
    0x00, 0xA4, 0x04, 0x00, 0x10,                                                                  /* header, Lc */
    0xA0, 0x00, 0x00, 0x03, 0x96, 0x54, 0x53, 0x00, 0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00, /* AID */
    0x00,                                                                                          /* Le */
};

const uint8_t se050_cmd_get_version[5] = {0x80, 0x04, 0x00, 0x20, 0x00};

const uint8_t se050_cmd_read_ec_curve_list[5] = {0x80, 0x02, 0x0B, 0x25, 0x00};

const uint8_t se050_cmd_get_timestamp[5] = {0x80, 0x04, 0x00, 0x3D, 0x00};

const uint8_t se050_cmd_get_free_memory[3][8] = {
    {0x80, 0x04, 0x00, 0x22, 0x03, 0x41, 0x01, SE050_MEM_PERSISTENT},
    {0x80, 0x04, 0x00, 0x22, 0x03, 0x41, 0x01, SE050_MEM_TRANSIENT_RESET},
    {0x80, 0x04, 0x00, 0x22, 0x03, 0x41, 0x01, SE050_MEM_TRANSIENT_DESELECT},
};

/* header, Lc 00 00 07, tag 41h of two bytes: the offset follows */
static const uint8_t head_read_id_list[9] = {0x80, 0x02, 0x00, 0x25, 0x00, 0x00, 0x07, 0x41, 0x02};
/* tag 42h of one byte, FFh (all types); Le 00 00 */
static const uint8_t tail_read_id_list[5] = {0x42, 0x01, 0xFF, 0x00, 0x00};
/* header, Lc 06, tag 41h of four bytes: the identifier follows */
static const uint8_t head_check_object_exists[7] = {0x80, 0x04, 0x00, P2_EXIST, 0x06, 0x41, 0x04};
static const uint8_t head_read_attributes[7] = {0x80, 0x02, 0x00, 0x3B, 0x06, 0x41, 0x04};
/* header, Lc 00 00 06, tag 41h of four bytes: the identifier follows, then Le 00 00 */
static const uint8_t head_read_object[9] = {0x80, 0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x41, 0x04};
/* header, Lc 06, tag 41h of four bytes: the identifier follows */
static const uint8_t head_read_type[7] = {0x80, 0x02, 0x00, 0x26, 0x06, 0x41, 0x04};
static const uint8_t head_read_size[7] = {0x80, 0x02, 0x00, 0x07, 0x06, 0x41, 0x04};

void se050_cmd_get_random(size_t n, uint8_t cmd[13]) {
  static const uint8_t head[9] = {0x80, 0x04, 0x00, 0x49, 0x00, 0x00, 0x04, 0x41, 0x02};

  memcpy(cmd, head, sizeof(head));
  cmd[9] = (uint8_t) (n >> 8);
  cmd[10] = (uint8_t) n;
  cmd[11] = 0x00; /* extended Le */
  cmd[12] = 0x00;
}

void se050_cmd_read_id_list(uint16_t offset, uint8_t cmd[16]) {
  memcpy(cmd, head_read_id_list, sizeof(head_read_id_list));
  cmd[9] = (uint8_t) (offset >> 8);
  cmd[10] = (uint8_t) offset;
  memcpy(cmd + 11, tail_read_id_list, sizeof(tail_read_id_list));
}

static void put_id(uint8_t *p, uint32_t id) {
  p[0] = (uint8_t) (id >> 24);
  p[1] = (uint8_t) (id >> 16);
  p[2] = (uint8_t) (id >> 8);
  p[3] = (uint8_t) id;
}

void se050_cmd_check_object_exists(uint32_t id, uint8_t cmd[11]) {
  memcpy(cmd, head_check_object_exists, sizeof(head_check_object_exists));
  put_id(cmd + 7, id);
}

void se050_cmd_read_attributes(uint32_t id, uint8_t cmd[11]) {
  memcpy(cmd, head_read_attributes, sizeof(head_read_attributes));
  put_id(cmd + 7, id);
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

const char *se050_strerror(int err) {
  if (err == SE050_ERR_SW) return "status word not 9000";
  if (err == SE050_ERR_FORMAT) return "answer of an unexpected form";
  if (err == SE050_ERR_SCP03_AUTH) return "SCP03: card cryptogram did not verify";
  if (err == SE050_ERR_SCP03_MAC) return "SCP03: answer did not verify, channel closed";
  if (err == SE050_ERR_SCP03_CLOSED) return "SCP03: channel closed, nothing sent";
  return se050_t1_strerror(err);
}

/* The answer to the last command is in the caller's buffer (t->answer,
 * se050_set_buffer); nothing of it is kept in this file. In an SCP03
 * channel the answer arrives encrypted, up to SE050_SCP03_OVERHEAD bytes
 * longer, and is decrypted in place. */
void se050_set_buffer(struct se050_t1 *t, uint8_t *buf, size_t cap) {
  if (!t) return;
  t->answer = buf;
  t->answer_cap = buf ? cap : 0;
  t->answer_len = 0;
}

void se050_forget_answer(struct se050_t1 *t) {
  if (!t) return;
  if (t->answer) se050_t1_wipe(t->answer, t->answer_cap);
  t->answer_len = 0;
}

const uint8_t *se050_last_answer(const struct se050_t1 *t, size_t *len) {
  if (len) *len = t && t->answer ? t->answer_len : 0;
  return t ? t->answer : NULL;
}

/* The end of every command of se050_apdu.h: the answer has been copied to
 * where the caller asked, or not taken, and is zeroed in the buffer. Only
 * an answer of an unexpected form is kept, for se050_last_answer. */
static int done(struct se050_t1 *t, int r) {
  if (r != SE050_ERR_FORMAT) se050_forget_answer(t);
  return r;
}

/* Send cmd; the answer's data in t->answer, *data_len bytes, and its status
 * word. once: the command must not run twice, and is put on the bus at most
 * once, in the clear and in the channel alike; a failure whose outcome is
 * unknown is SE050_T1_ERR_UNKNOWN, and in the channel closes it on this
 * side, as every transport failure does. The caller ends with done(). */
static int send_plain(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, bool once, size_t *data_len,
                      uint16_t *sw) {
  uint8_t *rsp;
  size_t len;
  int r;

  *sw = 0;
  *data_len = 0;
  if (!t || !t->answer || t->answer_cap == 0) return SE050_T1_ERR_ARG; /* no buffer: nothing is sent */
  se050_forget_answer(t);
  rsp = t->answer;
#ifndef SE050_NO_SCP03
  if (t->scp03) {
    uint8_t wire[SE050_T1_INF_MAX];
    size_t wire_len;

    r = se050_scp03_wrap(t->scp03, cmd, cmd_len, wire, sizeof(wire), &wire_len);
    if (r != SE050_T1_OK) return r;
    r = se050_t1_exchange(t, wire, wire_len, rsp, t->answer_cap, &len, once);
    if (r != SE050_T1_OK) {
      se050_scp03_fail(t->scp03); /* the chip's counter and ours may now differ */
      return r;
    }
    r = se050_scp03_unwrap(t->scp03, rsp, &len);
    if (r != SE050_T1_OK) return r;
  } else
#endif
  {
    r = se050_t1_exchange(t, cmd, cmd_len, rsp, t->answer_cap, &len, once);
    if (r != SE050_T1_OK) return r;
  }
  if (len < 2) {
    t->answer_len = len; /* no status word: the byte, if any, is kept for se050_last_answer */
    return SE050_ERR_FORMAT;
  }
  *sw = (uint16_t) (rsp[len - 2] << 8 | rsp[len - 1]);
  *data_len = len - 2;
  t->answer_len = len - 2;
  return *sw == SE050_SW_OK ? SE050_T1_OK : SE050_ERR_SW;
}

/* A command that only reads: the transport may send it again as the
 * protocol asks. */
#ifdef SE050_UNVERIFIED
const uint8_t se050_exchange_wraps_sessions = 1; /* se050_apdu_internal.h */
#endif

/* send_plain, and with SE050_UNVERIFIED, while a session is attached
 * (se050_unverified.h, "Sessions"), the command wrapped for the session
 * first. The wrapped copy may hold a UserID's value: it is zeroed. The
 * default build has only the first line. */
static int send(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, bool once, size_t *data_len, uint16_t *sw) {
#ifdef SE050_UNVERIFIED
  if (t && t->session) {
    uint8_t wrapped[SE050_T1_INF_MAX];
    size_t wrapped_len;
    int r = se050_session_wrap(t->session, cmd, cmd_len, wrapped, sizeof(wrapped), &wrapped_len);

    *sw = 0;
    *data_len = 0;
    if (r == SE050_T1_OK) r = send_plain(t, wrapped, wrapped_len, once, data_len, sw);
    se050_t1_wipe(wrapped, sizeof(wrapped));
    return r;
  }
#endif
  return send_plain(t, cmd, cmd_len, once, data_len, sw);
}

static int exchange(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, size_t *data_len, uint16_t *sw) {
  return send(t, cmd, cmd_len, false, data_len, sw);
}

/* The same, for the library's other files (se050_apdu_internal.h). */
int se050_exchange_read(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, size_t *data_len, uint16_t *sw) {
  return send(t, cmd, cmd_len, false, data_len, sw);
}

/* A command that changes the chip (CONTRIBUTING.md, "Commands that change
 * the chip"): at most once, in the clear or in the channel. None of the
 * commands here uses it; those of se050_p256.c do. The answer stays in the
 * buffer for the caller, who ends with se050_forget_answer. */
int se050_exchange_once(struct se050_t1 *t, const uint8_t *cmd, size_t cmd_len, size_t *data_len, uint16_t *sw) {
  return send(t, cmd, cmd_len, true, data_len, sw);
}

/* The TLV at buf[*pos] must have this tag; its value in *val and *val_len,
 * and *pos moves past it. */
static int tlv_next(const uint8_t *buf, size_t len, size_t *pos, uint8_t tag, const uint8_t **val, size_t *val_len) {
  size_t n, i = *pos;

  if (i > len || len - i < 2 || buf[i] != tag) return SE050_ERR_FORMAT;
  n = buf[i + 1];
  i += 2;
  if (n == 0x81) {
    if (len - i < 1) return SE050_ERR_FORMAT;
    n = buf[i];
    i += 1;
  } else if (n == 0x82) {
    if (len - i < 2) return SE050_ERR_FORMAT;
    n = (size_t) buf[i] << 8 | buf[i + 1];
    i += 2;
  } else if (n > 0x7F) {
    return SE050_ERR_FORMAT;
  }
  if (n > len - i) return SE050_ERR_FORMAT;
  *val = buf + i;
  *val_len = n;
  *pos = i + n;
  return SE050_T1_OK;
}

int se050_tlv_next(const uint8_t *buf, size_t len, size_t *pos, uint8_t tag, const uint8_t **val, size_t *val_len) {
  return tlv_next(buf, len, pos, tag, val, val_len);
}

/* The first TLV of buf must have this tag; whatever follows it is not looked at. */
static int tlv(const uint8_t *buf, size_t len, uint8_t tag, const uint8_t **val, size_t *val_len) {
  size_t pos = 0;

  return tlv_next(buf, len, &pos, tag, val, val_len);
}

/* The answer must be exactly one TLV of this tag, as [P&T] takes it. */
static int tlv_only(const uint8_t *buf, size_t len, uint8_t tag, const uint8_t **val, size_t *val_len) {
  size_t pos = 0;
  int r = tlv_next(buf, len, &pos, tag, val, val_len);

  if (r != SE050_T1_OK) return r;
  return pos == len ? SE050_T1_OK : SE050_ERR_FORMAT;
}

int se050_select(struct se050_t1 *t, uint8_t *data, size_t cap, size_t *len, uint16_t *sw) {
  size_t n;
  int r;

  *len = 0;
  *sw = 0;
  if (!t || t->scp03) return SE050_T1_ERR_ARG; /* no transport; or it would end the channel */
  r = exchange(t, se050_cmd_select, sizeof(se050_cmd_select), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  if (n > cap) return done(t, SE050_T1_ERR_OVERFLOW);
  memcpy(data, t->answer, n);
  *len = n;
  return done(t, SE050_T1_OK);
}

int se050_get_version(struct se050_t1 *t, uint8_t *data, size_t cap, size_t *len, uint16_t *sw) {
  const uint8_t *val;
  size_t n, vlen;
  int r;

  *len = 0;
  r = exchange(t, se050_cmd_get_version, sizeof(se050_cmd_get_version), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv(t->answer, n, 0x41, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen > cap) return done(t, SE050_T1_ERR_OVERFLOW);
  memcpy(data, val, vlen);
  *len = vlen;
  return done(t, SE050_T1_OK);
}

int se050_get_random(struct se050_t1 *t, uint8_t *out, size_t n, uint16_t *sw) {
  uint8_t cmd[13];
  const uint8_t *val;
  size_t len, vlen;
  int r;

  *sw = 0;
  if (n == 0 || n > SE050_RANDOM_MAX) return SE050_T1_ERR_ARG;
  se050_cmd_get_random(n, cmd);
  r = exchange(t, cmd, sizeof(cmd), &len, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv(t->answer, len, 0x41, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != n) return done(t, SE050_ERR_FORMAT);
  memcpy(out, val, n);
  return done(t, SE050_T1_OK);
}

int se050_read_ec_curve_list(struct se050_t1 *t, uint8_t *data, size_t cap, size_t *len, uint16_t *sw) {
  const uint8_t *val;
  size_t n, vlen;
  int r;

  *len = 0;
  r = exchange(t, se050_cmd_read_ec_curve_list, sizeof(se050_cmd_read_ec_curve_list), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv_only(t->answer, n, 0x41, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen > cap) return done(t, SE050_T1_ERR_OVERFLOW);
  memcpy(data, val, vlen);
  *len = vlen;
  return done(t, SE050_T1_OK);
}

int se050_get_free_memory(struct se050_t1 *t, uint8_t type, uint32_t *bytes, bool *or_more, uint16_t *sw) {
  const uint8_t *val;
  size_t n, vlen, i;
  int r;

  *sw = 0;
  *bytes = 0;
  *or_more = false;
  if (type < SE050_MEM_PERSISTENT || type > SE050_MEM_TRANSIENT_DESELECT) return SE050_T1_ERR_ARG;
  r = exchange(t, se050_cmd_get_free_memory[type - 1], sizeof(se050_cmd_get_free_memory[0]), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv_only(t->answer, n, 0x41, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != 2 && vlen != 4) return done(t, SE050_ERR_FORMAT);
  for (i = 0; i < vlen; i++) *bytes = *bytes << 8 | val[i];
  if (vlen == 2 && *bytes == 0x7FFF) { /* a cap: 32768 bytes or more (see above) */
    *bytes = 32768;
    *or_more = true;
  }
  return done(t, SE050_T1_OK);
}

int se050_read_id_list(struct se050_t1 *t, uint16_t offset, uint32_t *ids, size_t cap, size_t *n, uint8_t *more,
                       uint16_t *sw) {
  uint8_t cmd[16];
  const uint8_t *val;
  size_t len, vlen, pos = 0, i;
  int r;

  *n = 0;
  *more = 0;
  se050_cmd_read_id_list(offset, cmd);
  r = exchange(t, cmd, sizeof(cmd), &len, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv_next(t->answer, len, &pos, 0x41, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != 1) return done(t, SE050_ERR_FORMAT);
  *more = val[0];
  r = tlv_next(t->answer, len, &pos, 0x42, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (pos != len || vlen % 4) return done(t, SE050_ERR_FORMAT);
  if (vlen / 4 > cap) return done(t, SE050_T1_ERR_OVERFLOW);
  for (i = 0; i < vlen / 4; i++) {
    const uint8_t *p = val + 4 * i;

    ids[i] = (uint32_t) p[0] << 24 | (uint32_t) p[1] << 16 | (uint32_t) p[2] << 8 | p[3];
  }
  *n = vlen / 4;
  return done(t, SE050_T1_OK);
}

int se050_check_object_exists(struct se050_t1 *t, uint32_t id, uint8_t *result, uint16_t *sw) {
  uint8_t cmd[11];
  const uint8_t *val;
  size_t len, vlen;
  int r;

  *result = 0;
  se050_cmd_check_object_exists(id, cmd);
  r = exchange(t, cmd, sizeof(cmd), &len, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv_only(t->answer, len, 0x41, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != 1) return done(t, SE050_ERR_FORMAT);
  *result = val[0];
  return done(t, SE050_T1_OK);
}

int se050_read_attributes(struct se050_t1 *t, uint32_t id, uint8_t *data, size_t cap, size_t *len, uint16_t *sw) {
  uint8_t cmd[11];
  const uint8_t *val;
  size_t n, vlen;
  int r;

  *len = 0;
  se050_cmd_read_attributes(id, cmd);
  r = exchange(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv_only(t->answer, n, 0x43, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen > cap) return done(t, SE050_T1_ERR_OVERFLOW);
  memcpy(data, val, vlen);
  *len = vlen;
  return done(t, SE050_T1_OK);
}

int se050_read_object(struct se050_t1 *t, uint32_t id, uint8_t *data, size_t cap, size_t *len, uint16_t *sw) {
  uint8_t cmd[15];
  const uint8_t *val;
  size_t n, vlen;
  int r;

  *len = 0;
  se050_cmd_read_object(id, cmd);
  r = exchange(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv_only(t->answer, n, 0x41, &val, &vlen);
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
  r = exchange(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv_only(t->answer, n, 0x41, &val, &vlen);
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
  r = exchange(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv_next(t->answer, n, &pos, 0x41, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != 1) return done(t, SE050_ERR_FORMAT);
  *type = val[0];
  r = tlv_next(t->answer, n, &pos, 0x42, &val, &vlen);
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
  r = exchange(t, cmd, sizeof(cmd), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv_only(t->answer, n, 0x41, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != 2 && vlen != 4 && vlen != 8) return done(t, SE050_ERR_FORMAT);
  for (i = 0; i < vlen; i++) *size = *size << 8 | val[i];
  return done(t, SE050_T1_OK);
}

int se050_get_timestamp(struct se050_t1 *t, uint8_t ts[SE050_TIMESTAMP_LEN], uint16_t *sw) {
  const uint8_t *val;
  size_t n, vlen;
  int r;

  r = exchange(t, se050_cmd_get_timestamp, sizeof(se050_cmd_get_timestamp), &n, sw);
  if (r != SE050_T1_OK) return done(t, r);
  r = tlv_only(t->answer, n, 0x41, &val, &vlen);
  if (r != SE050_T1_OK) return done(t, r);
  if (vlen != SE050_TIMESTAMP_LEN) return done(t, SE050_ERR_FORMAT);
  memcpy(ts, val, SE050_TIMESTAMP_LEN);
  return done(t, SE050_T1_OK);
}

static uint32_t be32(const uint8_t *p) {
  return (uint32_t) p[0] << 24 | (uint32_t) p[1] << 16 | (uint32_t) p[2] << 8 | p[3];
}

int se050_parse_attributes(const uint8_t *a, size_t len, struct se050_attributes *out) {
  memset(out, 0, sizeof(*out));
  if (len < 19) return SE050_ERR_FORMAT;
  out->id = be32(a);
  out->type = a[4];
  out->auth = a[5];
  out->field2 = (uint16_t) (a[6] << 8 | a[7]);
  out->owner = be32(a + 8);
  out->field4 = (uint16_t) (a[12] << 8 | a[13]);
  out->policy = a + 14;
  out->policy_len = len - 19;
  out->origin = a[len - 5];
  out->version = be32(a + len - 4);
  return SE050_T1_OK;
}
