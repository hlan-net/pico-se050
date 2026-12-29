/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See fake_se050.h.
 */
#include "fake_se050.h"

#include <string.h>

#include "se050_t1.h"

/* An ATR in the layout of Nitrokey's se05x crate, from its test of
 * Atr::parse (src/t1.rs); not one read from a chip. */
static const uint8_t atr[] = {0x00, 0xa0, 0x00, 0x00, 0x03, 0x96, 0x04, 0x03, 0xe8, 0x00, 0xfe, 0x02,
                              0x0b, 0x03, 0xe8, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00,
                              0x0a, 0x4a, 0x43, 0x4f, 0x50, 0x34, 0x20, 0x41, 0x54, 0x50, 0x4f};

static const uint8_t aid[16] = {0xA0, 0x00, 0x00, 0x03, 0x96, 0x54, 0x53, 0x00,
                                0x00, 0x00, 0x01, 0x03, 0x00, 0x00, 0x00, 0x00};

void fake_se050_init(struct fake_se050 *f) {
  static const uint8_t v[7] = {7, 2, 0, 0x6f, 0xff, 0x01, 0x0b};
  /* Made up for the tests, not read from a chip: two identifiers the part
   * was seen to list and one of NXP's range. */
  static const uint32_t ids[3] = {0x7FFF0201, 0x7FFF0206, 0x7FFF3001};

  memset(f, 0, sizeof(*f));
  memcpy(f->version, v, sizeof(v));
  f->wtx_mult = 1;
  f->random_byte = 0x10;
  memcpy(f->ids, ids, sizeof(ids));
  f->nids = 3;
  memset(f->curves, 0x01, sizeof(f->curves)); /* NOT_SET, */
  f->curves[2] = 0x02;                       /* but P-256 (03h) SET, as seen on the part */
  f->free_mem[0] = 0x7FFF;
  f->free_mem[1] = 0x0F00;
  f->free_mem[2] = 0x0E00;
  for (int k = 0; k < 16; k++) {
    f->scp_enc[k] = (uint8_t) (0x40 + k); /* the keys of test/scp03_vectors.py */
    f->scp_mac[k] = (uint8_t) (0x50 + k);
  }
  f->scp_kvn = 0x0B;
  for (int k = 0; k < 18; k++) f->unique_id[k] = (uint8_t) (0xC0 + k); /* made up */
  for (int k = 0; k < 12; k++) f->timestamp[k] = (uint8_t) (0x70 + k);  /* made up */
  for (int k = 0; k < 8; k++) f->scp_card_challenge[k] = (uint8_t) (0xA1 + k);
}

void fake_se050_power_cycle(struct fake_se050 *f) {
  f->ns = f->nr = 0;
  f->have_out = false;
  f->out_len = f->out_pos = 0;
  f->pending_len = f->pending_pos = 0;
  f->wtx_left = f->s_wtx_left = 0;
  f->awaiting_wtx_answer = false;
  f->s_pending_pcb = 0;
  f->busy_left = 0;
  f->ready_at = f->ms;
  f->mute = false;
  f->mute_after = f->mute_before = 0;
  f->scp_open = false; /* the channel does not outlive the power */
  f->scp_pending = false;
  memset(f->sessions, 0, sizeof(f->sessions)); /* nor do the sessions (AN12413 3.6.5) */
  f->session_user = 0;
}

/* Put a block on the way out; the faults apply to this sending only, and
 * a resend sends it whole. */
static void queue_raw(struct fake_se050 *f, const uint8_t *frame, size_t len) {
  memcpy(f->last_sent, frame, len);
  f->last_sent_len = len;
  memcpy(f->out, frame, len);
  f->out_len = len;
  f->out_pos = 0;
  f->have_out = true;
  f->busy_left = f->busy_polls;
  if (f->corrupt_out) {
    f->corrupt_out--;
    f->out[len - 1] ^= 0x01;
  }
  if (f->truncate_out) {
    f->truncate_out--;
    f->out_len -= 2;
  }
  if (f->wrong_seq && !(frame[1] & 0x80)) {
    /* as sent: the other N(S) */
    f->wrong_seq--;
    f->out[1] ^= 0x40;
    se050_t1_crc(f->out, f->out_len - 2, f->out + f->out_len - 2);
  }
  if (f->bad_nad_once) {
    f->bad_nad_once = false;
    f->out[0] = 0x00;
    if (f->bad_nad_crc_ok) se050_t1_crc(f->out, f->out_len - 2, f->out + f->out_len - 2);
  }
}

static void queue(struct fake_se050 *f, uint8_t pcb, const uint8_t *inf, size_t len) {
  uint8_t b[300];

  b[0] = 0xA5;
  b[1] = pcb;
  b[2] = (uint8_t) len;
  if (len) memcpy(b + 3, inf, len);
  se050_t1_crc(b, 3 + len, b + 3 + len);
  queue_raw(f, b, 3 + len + 2);
}

static void resend(struct fake_se050 *f) {
  uint8_t b[300];
  size_t n = f->last_sent_len;

  f->resent++;
  memcpy(b, f->last_sent, n);
  queue_raw(f, b, n);
}

/* The five commands added on 2026-12-13, byte by byte (docs/se050.md):
 * ReadECCurveList, GetFreeMemory, ReadIDList, CheckObjectExists (P2 27h;
 * 28h would be DeleteObject, 2Ah DeleteAll) and ReadAttributes. Only the
 * memory type, the offset and the identifier may vary. */
static bool is_read_only(const uint8_t *c, size_t n) {
  static const uint8_t curves[5] = {0x80, 0x02, 0x0B, 0x25, 0x00};
  static const uint8_t memory[7] = {0x80, 0x04, 0x00, 0x22, 0x03, 0x41, 0x01};
  static const uint8_t list_head[9] = {0x80, 0x02, 0x00, 0x25, 0x00, 0x00, 0x07, 0x41, 0x02};
  static const uint8_t list_tail[5] = {0x42, 0x01, 0xFF, 0x00, 0x00};
  static const uint8_t exists[7] = {0x80, 0x04, 0x00, 0x27, 0x06, 0x41, 0x04};
  static const uint8_t attributes[7] = {0x80, 0x02, 0x00, 0x3B, 0x06, 0x41, 0x04};

  if (n == 5) return !memcmp(c, curves, 5);
  if (n == 8) return !memcmp(c, memory, 7) && c[7] >= 0x01 && c[7] <= 0x03;
  if (n == 16) return !memcmp(c, list_head, 9) && !memcmp(c + 11, list_tail, 5);
  if (n == 11) return !memcmp(c, exists, 7) || !memcmp(c, attributes, 7);
  return false;
}

/* The four reads added in 0.4.0 (se050_apdu.h), byte by byte, written
 * here again from the same sources (docs/se050.md, "More reads, and
 * the P-256 key commands"):
 * ReadObject of a whole object (80 02 00 00, extended Lc and Le, no offset
 * and no length), ReadType (P2 26h), ReadSize (P2 07h) and GetTimestamp
 * (80 04 00 3D 00). Only the identifier may vary. */
static const uint8_t read_object_head[9] = {0x80, 0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x41, 0x04};
static const uint8_t read_type_head[7] = {0x80, 0x02, 0x00, 0x26, 0x06, 0x41, 0x04};
static const uint8_t read_size_head[7] = {0x80, 0x02, 0x00, 0x07, 0x06, 0x41, 0x04};
static const uint8_t get_time[5] = {0x80, 0x04, 0x00, 0x3D, 0x00};

static bool is_object_read(const uint8_t *c, size_t n) {
  if (n == 5) return !memcmp(c, get_time, 5);
  if (n == 11) return !memcmp(c, read_type_head, 7) || !memcmp(c, read_size_head, 7);
  if (n == 15) return !memcmp(c, read_object_head, 9) && c[13] == 0x00 && c[14] == 0x00;
  return false;
}

/* The key commands (se050_p256.h), byte by byte, written
 * here again: WriteECKey generating a pair on NIST P-256 (80 01 61 00,
 * the identifier, 42 01 03), ECDSASign and ECDSAVerify of a SHA-256
 * digest (80 03 0C 09 and 0A; 42 01 21, 43 20, and for verify 45 and the
 * signature), ECDH (80 03 01 0F with a 65-byte key beginning 04h) and
 * DeleteSecureObject (80 04 00 28; 2Ah would be DeleteAll). Generating and
 * deleting only for an identifier from 00000001h to 7BFFFFFFh. */
static const uint8_t key_gen_head[7] = {0x80, 0x01, 0x61, 0x00, 0x09, 0x41, 0x04};
static const uint8_t key_gen_tail[3] = {0x42, 0x01, 0x03};
static const uint8_t key_sign_head[7] = {0x80, 0x03, 0x0C, 0x09, 0x2B, 0x41, 0x04};
static const uint8_t key_verify_head[4] = {0x80, 0x03, 0x0C, 0x0A};
static const uint8_t key_algo_digest[5] = {0x42, 0x01, 0x21, 0x43, 0x20};
static const uint8_t key_ecdh_head[9] = {0x80, 0x03, 0x01, 0x0F, 0x00, 0x00, 0x49, 0x41, 0x04};
static const uint8_t key_delete_head[7] = {0x80, 0x04, 0x00, 0x28, 0x06, 0x41, 0x04};

static bool user_range(const uint8_t *p) {
  uint32_t id = (uint32_t) p[0] << 24 | (uint32_t) p[1] << 16 | (uint32_t) p[2] << 8 | p[3];

  return id >= 0x00000001 && id <= 0x7BFFFFFF;
}

/* The command of se050_unverified.h, written here again too:
 * WriteECKey generating a P-256 pair with a policy set: 80 01 61 00, Lc,
 * 11 and the set, 41 04 and the identifier, 42 01 03. The set as this
 * library may send it to a real chip, written here again from AN12413
 * (tables 8 to 11) and the two implementations: one to four policies of
 * 08h, a user and four bytes of access rules; of the rules only ALLOW_SIGN
 * (10000000h), ALLOW_VERIFY (08000000h), ALLOW_KA (04000000h), ALLOW_READ
 * (00200000h), ALLOW_WRITE (00100000h), ALLOW_GEN (00080000h) and
 * ALLOW_DELETE (00040000h), and at least one; no user twice; and user
 * 00000000h, all other users, there exactly once WITH ALLOW_DELETE, so
 * that what is made can be deleted again. FORBID_ALL, REQUIRE_SM,
 * REQUIRE_PCR_VALUE and every other bit are on no list. */
#define POLICY_BITS 0x1C3C0000u
#define POLICY_DELETE 0x00040000u

static uint32_t be32(const uint8_t *p) {
  return (uint32_t) p[0] << 24 | (uint32_t) p[1] << 16 | (uint32_t) p[2] << 8 | p[3];
}

static bool policy_allowed(const uint8_t *p, size_t n) {
  size_t any = 0;

  if (n < 9 || n > 36 || n % 9 != 0) return false;
  for (size_t i = 0; i < n; i += 9) {
    uint32_t user = be32(p + i + 1);
    uint32_t bits = be32(p + i + 5);

    if (p[i] != 0x08 || bits == 0 || (bits & ~POLICY_BITS) != 0) return false;
    for (size_t k = 0; k < i; k += 9)
      if (be32(p + k + 1) == user) return false;
    if (user == 0) {
      if (!(bits & POLICY_DELETE)) return false;
      any++;
    }
  }
  return any == 1;
}

static bool is_generate_with_policy(const uint8_t *c, size_t n) {
  size_t pl;

  if (n < 25 || n > 52 || memcmp(c, key_gen_head, 4) != 0 || c[4] != n - 5 || c[5] != 0x11) return false;
  pl = c[6];
  if (n != 16 + pl || !policy_allowed(c + 7, pl)) return false;
  return c[7 + pl] == 0x41 && c[8 + pl] == 0x04 && user_range(c + 9 + pl) && !memcmp(c + 13 + pl, key_gen_tail, 3);
}

/* 0 if c is none of them; otherwise 1 generate, 2 sign, 3 verify, 4 ECDH,
 * 5 delete, 6 generate with a policy. */
static int key_kind(const uint8_t *c, size_t n) {
  if (is_generate_with_policy(c, n)) return 6;
  if (n == 14 && !memcmp(c, key_gen_head, 7) && !memcmp(c + 11, key_gen_tail, 3) && user_range(c + 7)) return 1;
  if (n == 48 && !memcmp(c, key_sign_head, 7) && !memcmp(c + 11, key_algo_digest, 5)) return 2;
  if (n >= 58 && n <= 122 && !memcmp(c, key_verify_head, 4) && c[4] == n - 5 && c[5] == 0x41 && c[6] == 0x04 &&
      !memcmp(c + 11, key_algo_digest, 5) && c[48] == 0x45 && c[49] == n - 50)
    return 3;
  if (n == 82 && !memcmp(c, key_ecdh_head, 9) && c[13] == 0x42 && c[14] == 0x41 && c[15] == 0x04 && c[80] == 0x00 &&
      c[81] == 0x00)
    return 4;
  if (n == 11 && !memcmp(c, key_delete_head, 7) && user_range(c + 7)) return 5;
  return 0;
}

/* The sessions of se050_unverified.h, written here again from the same
 * sources (se050_unverified.c; docs/se050.md, "Sessions"):
 * WriteUserID: 80 41 07 00, Lc, 11 09 08 00000000 00040000 (the one
 * policy this library may send with it: all other users may delete), 41 04
 * and the identifier, 42 and a value of 4 to 16 bytes. No tag 12h.
 * CreateSession: 80 04 00 1B 06 41 04 and the identifier.
 * ProcessSessionCmd: 80 05 00 00, Lc, 10 08 and the session identifier, 41
 * and the command inside: its header, and Lc and data if it has data, and
 * no Le. With a one-byte Lc outside the command inside has a one-byte Lc
 * or no data; with 00 and two bytes outside, and Le 00 00 after, it has
 * an extended Lc. In it: VerifySessionUserID, 80 04 00 2C, Lc, 41 and the
 * value; CloseSession, 80 04 00 1C. */
static const uint8_t userid_head[4] = {0x80, 0x41, 0x07, 0x00};
static const uint8_t userid_policy[11] = {0x11, 0x09, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00};
static const uint8_t session_create_head[7] = {0x80, 0x04, 0x00, 0x1B, 0x06, 0x41, 0x04};
static const uint8_t session_process_head[4] = {0x80, 0x05, 0x00, 0x00};
static const uint8_t session_verify_head[4] = {0x80, 0x04, 0x00, 0x2C};
static const uint8_t session_close[4] = {0x80, 0x04, 0x00, 0x1C};

static bool is_write_userid(const uint8_t *c, size_t n) {
  if (n < 28 || n > 40 || memcmp(c, userid_head, 4) != 0 || c[4] != n - 5) return false;
  if (memcmp(c + 5, userid_policy, 11) != 0) return false;
  return c[16] == 0x41 && c[17] == 0x04 && user_range(c + 18) && c[22] == 0x42 && c[23] == n - 24;
}

static bool is_create_session(const uint8_t *c, size_t n) {
  return n == 11 && !memcmp(c, session_create_head, 7) && user_range(c + 7);
}

static bool is_verify_userid(const uint8_t *c, size_t n) {
  return n >= 11 && n <= 23 && !memcmp(c, session_verify_head, 4) && c[4] == n - 5 && c[5] == 0x41 && c[6] == n - 7;
}

/* The outside of ProcessSessionCmd: where its data begins (*at), and
 * whether Lc is extended, with Le 00 00 at the end. */
static bool session_outer(const uint8_t *b, size_t n, size_t *at, bool *ext) {
  size_t body;

  if (n < 5 + 12 + 4 || memcmp(b, session_process_head, 4) != 0) return false;
  *ext = b[4] == 0x00;
  if (*ext) {
    body = (size_t) b[5] << 8 | b[6];
    *at = 7;
    return body >= 12 + 4 && n == 7 + body + 2 && b[n - 2] == 0x00 && b[n - 1] == 0x00;
  }
  body = b[4];
  *at = 5;
  return body >= 12 + 4 && body != 0xFF && n == 5 + body;
}

/* The command inside, of inner bytes in cmd, made what it is outside a
 * session: a 00 after a header with no data, but CloseSession's; Le 00 00
 * after an extended Lc. */
static bool session_inner(uint8_t *cmd, size_t inner, bool ext, size_t *cmd_len) {
  *cmd_len = inner;
  if (ext) {
    if (inner < 8 || cmd[4] != 0x00 || inner != 7 + ((size_t) cmd[5] << 8 | cmd[6])) return false;
    cmd[(*cmd_len)++] = 0x00;
    cmd[(*cmd_len)++] = 0x00;
    return true;
  }
  if (inner == 4) {
    if (memcmp(cmd, session_close, 4) != 0) cmd[(*cmd_len)++] = 0x00;
    return true;
  }
  return cmd[4] != 0x00 && inner == 5u + cmd[4];
}

/* ProcessSessionCmd: the session identifier, and the command inside as it
 * is sent outside a session, to cmd. */
static bool session_unwrap(const uint8_t *b, size_t n, const uint8_t **sid, uint8_t *cmd, size_t *cmd_len) {
  size_t i;
  size_t inner;
  bool ext;

  if (!session_outer(b, n, &i, &ext) || b[i] != 0x10 || b[i + 1] != 0x08) return false;
  *sid = b + i + 2;
  i += 10;
  if (b[i++] != 0x41) return false;
  inner = b[i++];
  if (inner == 0x81) {
    inner = b[i++];
    if (inner < 0x80) return false;
  } else if (inner > 0x7F) {
    return false;
  }
  if (inner < 4 || i + inner + (ext ? 2 : 0) != n || inner > 290) return false;
  memcpy(cmd, b + i, inner);
  return session_inner(cmd, inner, ext, cmd_len);
}

/* ---- Platform SCP03, the chip's end ------------------------------------ */

static void scp_kdf(const struct se050_aes *k, uint8_t constant, uint16_t bits, const uint8_t ctx[16], uint8_t out[16]) {
  uint8_t in[32] = {0};
  struct se050_cmac c;

  in[11] = constant;
  in[13] = (uint8_t) (bits >> 8);
  in[14] = (uint8_t) bits;
  in[15] = 1;
  memcpy(in + 16, ctx, 16);
  se050_cmac_init(&c, k);
  se050_cmac_update(&c, in, 32);
  se050_cmac_final(&c, out);
}

static void scp_key(const uint8_t key[16], uint8_t constant, const uint8_t ctx[16], struct se050_aes *out) {
  struct se050_aes k;
  uint8_t s[16];

  se050_aes_init(&k, key);
  scp_kdf(&k, constant, 128, ctx, s);
  se050_aes_init(out, s);
}

static bool scp_every(const struct fake_se050 *f) {
  return f->version[0] > 4 || (f->version[0] == 4 && f->version[1] >= 3);
}

static void scp_icv(const struct fake_se050 *f, const uint8_t counter[16], bool answer, uint8_t icv[16]) {
  uint8_t b[16];

  memcpy(b, counter, 16);
  if (answer) b[0] = 0x80;
  se050_aes_encrypt(&f->scp_s_enc, b, icv);
}

/* A command in the channel: its MAC checked under the chaining value the
 * chip holds, its data decrypted, and the command written as it is in the
 * clear (se050_apdu.c) into plain. Changes nothing: mcv and counter get
 * the values the chip keeps if it takes the command. */
static bool scp_unwrap(const struct fake_se050 *f, const uint8_t *b, size_t n, uint8_t *plain, size_t *plen,
                       uint8_t mcv[16], uint8_t counter[16]) {
  size_t hl, lc, elen, i, k, dlen;
  bool le = false;
  uint8_t mac[16], icv[16], d[256];
  struct se050_cmac c;

  if (!f->scp_open || n < 13 || b[0] != 0x84) return false;
  if (b[4] != 0) {
    hl = 5;
    lc = b[4];
    if (n != hl + lc) return false;
  } else {
    hl = 7;
    lc = (size_t) b[5] << 8 | b[6];
    if (n == hl + lc + 2 && b[n - 2] == 0 && b[n - 1] == 0)
      le = true;
    else if (n != hl + lc)
      return false;
  }
  if (lc < 8 || (lc - 8) % 16 || lc - 8 > sizeof(d)) return false;
  elen = lc - 8;
  se050_cmac_init(&c, &f->scp_s_mac);
  se050_cmac_update(&c, f->scp_mcv, 16);
  se050_cmac_update(&c, b, hl + elen);
  se050_cmac_final(&c, mac);
  if (memcmp(mac, b + hl + elen, 8)) return false;
  memcpy(mcv, mac, 16);
  memcpy(counter, f->scp_counter, 16);
  if (scp_every(f) || elen) {
    for (k = 16; k-- > 0;)
      if (++counter[k]) break;
  }
  dlen = 0;
  if (elen) {
    scp_icv(f, counter, false, icv);
    for (i = 0; i < elen; i += 16) {
      se050_aes_decrypt(&f->scp_s_enc, b + hl + i, d + i);
      for (k = 0; k < 16; k++) d[i + k] ^= i ? b[hl + i + k - 16] : icv[k];
    }
    dlen = elen;
    while (dlen && d[dlen - 1] == 0) dlen--;
    if (!dlen || d[dlen - 1] != 0x80 || elen - dlen >= 16) return false;
    dlen--;
  }
  plain[0] = (uint8_t) (b[0] & ~0x04);
  memcpy(plain + 1, b + 1, 3);
  i = 4;
  if (!dlen) {
    plain[i++] = 0x00;
  } else if (le) {
    plain[i++] = 0;
    plain[i++] = (uint8_t) (dlen >> 8);
    plain[i++] = (uint8_t) dlen;
    memcpy(plain + i, d, dlen);
    i += dlen;
    plain[i++] = 0;
    plain[i++] = 0;
  } else {
    plain[i++] = (uint8_t) dlen;
    memcpy(plain + i, d, dlen);
    i += dlen;
  }
  *plen = i;
  return true;
}

/* The commands that may reach the real chip, in the clear or (inner) in
 * the channel. */
static bool apdu_allowed(const struct fake_se050 *f, const uint8_t *b, size_t n, bool inner);

/* What may be sent to a real chip of the sessions; in_session: b is the
 * command inside ProcessSessionCmd. */
static bool session_allowed(const struct fake_se050 *f, const uint8_t *b, size_t n, bool in_session) {
  uint8_t cmd[300];
  const uint8_t *sid;
  size_t cn;

  if (!f->unverified) return false;
  if (in_session) return is_verify_userid(b, n) || (n == 4 && !memcmp(b, session_close, 4));
  if (is_write_userid(b, n) || is_create_session(b, n)) return true;
  if (!session_unwrap(b, n, &sid, cmd, &cn)) return false;
  if (session_allowed(f, cmd, cn, true)) return true;
  /* not these three inside a session, and nothing of the channel or SELECT: inner */
  if (is_write_userid(cmd, cn) || is_create_session(cmd, cn) || !memcmp(cmd, session_process_head, 4)) return false;
  return apdu_allowed(f, cmd, cn, true);
}

static bool apdu_allowed(const struct fake_se050 *f, const uint8_t *b, size_t n, bool inner) {
  int kind;

  if (!inner && n == 22)
    return b[0] == 0x00 && b[1] == 0xA4 && b[2] == 0x04 && b[3] == 0x00 && b[4] == 16 && !memcmp(b + 5, aid, 16) &&
           b[21] == 0x00;
  if (n == 5 && b[0] == 0x80 && b[1] == 0x04 && b[2] == 0x00 && b[3] == 0x20 && b[4] == 0x00) return true;
  if (n == 13 && b[0] == 0x80 && b[1] == 0x04) {
    static const uint8_t head[9] = {0x80, 0x04, 0x00, 0x49, 0x00, 0x00, 0x04, 0x41, 0x02};
    size_t want = (size_t) b[9] << 8 | b[10];

    return !memcmp(b, head, 9) && want >= 1 && want <= 128 && b[11] == 0 && b[12] == 0;
  }
  if (!inner && n == 13 && b[0] == 0x80 && b[1] == 0x50 && b[3] == 0x00 && b[4] == 0x08) return true;
  if (!inner && n == 21 && b[0] == 0x84 && b[1] == 0x82 && b[2] == 0x33 && b[3] == 0x00 && b[4] == 0x10) return true;
  if (!inner && n >= 1 && b[0] == 0x84) {
    uint8_t plain[300], mcv[16], counter[16];
    size_t pn;

    return scp_unwrap(f, b, n, plain, &pn, mcv, counter) && apdu_allowed(f, plain, pn, true);
  }
  if (is_read_only(b, n) || is_object_read(b, n)) return true;
  kind = key_kind(b, n);
  if (kind == 6 ? f->unverified : kind != 0 && f->key_cmds) return true;
  if (n >= 4 && b[0] == 0x80 && (b[1] == 0x41 || b[1] == 0x05 || (b[1] == 0x04 && b[3] == 0x1B)))
    return session_allowed(f, b, n, false);
  return f->ext_allowed && f->ext_allowed(f->ext_ctx, b, n);
}

/* The rule about what may reach the real chip; see fake_se050.h. */
static bool allowed(const struct fake_se050 *f, const uint8_t *b, size_t len) {
  uint8_t crc[2], pcb;
  size_t n;

  if (len < 5 || b[0] != 0x5A || (size_t) b[2] + 5 != len) return false;
  se050_t1_crc(b, len - 2, crc);
  if (crc[0] != b[len - 2] || crc[1] != b[len - 1]) return false;
  pcb = b[1];
  n = b[2];
  if (pcb == 0xC0 || pcb == 0xC7 || pcb == 0xCF) return n == 0;
  if (pcb == 0xE3) return n == 1;
  if ((pcb & 0xC0) == 0x80)
    return n == 0 && (pcb == 0x80 || pcb == 0x81 || pcb == 0x82 || pcb == 0x90 || pcb == 0x91 || pcb == 0x92);
  if (pcb != 0x00 && pcb != 0x40) return false; /* an I-block with the M bit, or any other S-block */
  if (f->any_apdu) return true;
  return apdu_allowed(f, b + 3, n, false);
}

static void r_block(struct fake_se050 *f, uint8_t err) {
  if (f->corrupt_r) {
    f->corrupt_r--;
    f->corrupt_out++;
  }
  queue(f, (uint8_t) (0x80 | (f->nr << 4) | err), NULL, 0);
}

/* The next block of the pending answer, or a WTX request before it. */
static void next(struct fake_se050 *f) {
  size_t chunk = f->chunk ? f->chunk : 254, left = f->pending_len - f->pending_pos, n;
  uint8_t pcb;

  if (f->wtx_left) {
    uint8_t inf[4] = {f->wtx_mult, 0, 0, 0};

    f->wtx_left--;
    f->wtx_sent++;
    f->awaiting_wtx_answer = true;
    queue(f, 0xC3, inf, f->wtx_len ? f->wtx_len : 1);
    return;
  }
  f->awaiting_wtx_answer = false;
  n = left < chunk ? left : chunk;
  pcb = (uint8_t) ((f->ns << 6) | (left > chunk ? 0x20 : 0));
  f->ns ^= 1;
  if (f->corrupt_each) f->corrupt_out = 1;
  if (f->corrupt_answer && (!f->corrupt_answer_at || f->apdus == f->corrupt_answer_at)) f->corrupt_out = f->corrupt_answer;
  queue(f, pcb, f->pending + f->pending_pos, n);
  f->pending_pos += n;
}

static size_t put_tlv41(const struct fake_se050 *f, uint8_t *p, size_t n) {
  size_t i = 0;

  p[i++] = 0x41;
  if (n < 0x80 && !f->long_tlv) {
    p[i++] = (uint8_t) n;
  } else if (n < 0x100 && !f->long_tlv) {
    p[i++] = 0x81;
    p[i++] = (uint8_t) n;
  } else {
    p[i++] = 0x82;
    p[i++] = (uint8_t) (n >> 8);
    p[i++] = (uint8_t) n;
  }
  return i;
}

static bool holds(const struct fake_se050 *f, uint32_t id) {
  unsigned i;

  for (i = 0; i < f->nids; i++)
    if (f->ids[i] == id) return true;
  return false;
}

static uint32_t id_at(const uint8_t *p) {
  return (uint32_t) p[0] << 24 | (uint32_t) p[1] << 16 | (uint32_t) p[2] << 8 | p[3];
}

static size_t put_tlv(const struct fake_se050 *f, uint8_t tag, uint8_t *p, size_t n) {
  size_t i = put_tlv41(f, p, n);

  p[0] = tag;
  return i;
}

/* The model's key pairs. Nothing here is elliptic curve arithmetic: the
 * "public key" is 04h and 64 bytes made from the identifier and how often
 * the pair was generated, the "signature" has the shape of a DER
 * signature (30 44 02 20 r 02 20 s) with r and s made from the digest and
 * that key, and the "shared secret" is made from the two public keys. */
static int key_index(const struct fake_se050 *f, uint32_t id) {
  unsigned i;

  for (i = 0; i < f->nkeys; i++)
    if (f->keys[i] == id) return (int) i;
  return -1;
}

static void key_public(const struct fake_se050 *f, int k, uint8_t pub[65]) {
  uint32_t id = f->keys[k];
  size_t i;

  pub[0] = 0x04;
  for (i = 0; i < 64; i++) pub[1 + i] = (uint8_t) ((id >> (8 * (i % 4))) ^ (i * 29 + 7) ^ (f->key_gen[k] * 0x55));
}

static void key_signature(const struct fake_se050 *f, int k, const uint8_t digest[32], uint8_t sig[70]) {
  uint8_t pub[65];
  size_t i;

  key_public(f, k, pub);
  memcpy(sig, ((const uint8_t[]){0x30, 0x44, 0x02, 0x20}), 4);
  for (i = 0; i < 32; i++) sig[4 + i] = (uint8_t) (digest[i] ^ pub[1 + i]);
  sig[4] = (uint8_t) ((sig[4] & 0x7F) | 0x01);
  sig[36] = 0x02;
  sig[37] = 0x20;
  for (i = 0; i < 32; i++) sig[38 + i] = (uint8_t) (digest[31 - i] ^ pub[33 + i]);
  sig[38] = (uint8_t) ((sig[38] & 0x7F) | 0x01);
}

/* The rule of the policy set that holds for a command: outside a session
 * the one for all other users. With no
 * policy set the default applies, and everything is allowed. A command
 * the rule does not allow is answered 6986 ([P&T] names it "command not
 * allowed"; the sources do not say which status word a policy's refusal
 * is). A part answered ECDSASign so (docs/se050.md, "Policies"); for the
 * other commands it is this model's choice. */
static bool key_may(const struct fake_se050 *f, int k, uint32_t bit) {
  if (f->key_policy_len[k] == 0) return true;
  /* in a session, the rule for its UserID if the set has one: "a specific
   * user policy overrides the policy for all other users" (AN12413 table 9) */
  if (f->session_user)
    for (size_t i = 0; i < f->key_policy_len[k]; i += 9)
      if (be32(f->key_policy[k] + i + 1) == f->session_user) return (be32(f->key_policy[k] + i + 5) & bit) != 0;
  for (size_t i = 0; i < f->key_policy_len[k]; i += 9)
    if (be32(f->key_policy[k] + i + 1) == 0) return (be32(f->key_policy[k] + i + 5) & bit) != 0;
  return false;
}

static int userid_index(const struct fake_se050 *f, uint32_t id) {
  for (unsigned i = 0; i < f->nuserids; i++)
    if (f->userids[i] == id) return (int) i;
  return -1;
}

/* A UserID is deleted. In its own session, that session closes (AN12413
 * 3.6.4); from elsewhere, a session opened with it stays (3.6.5). */
static void forget_userid(struct fake_se050 *f, uint32_t id) {
  int k = userid_index(f, id);
  unsigned u;

  if (k < 0) return;
  u = (unsigned) k;
  memmove(f->userids + u, f->userids + u + 1, (f->nuserids - u - 1) * sizeof(f->userids[0]));
  memmove(f->userid_value + u, f->userid_value + u + 1, (f->nuserids - u - 1) * sizeof(f->userid_value[0]));
  memmove(f->userid_len + u, f->userid_len + u + 1, f->nuserids - u - 1);
  f->nuserids--;
  if (f->session_user != id) return;
  for (unsigned i = 0; i < FAKE_SE050_SESSIONS; i++)
    if (f->sessions[i].state == 2 && f->sessions[i].user == id) memset(&f->sessions[i], 0, sizeof(f->sessions[i]));
}

static void forget_key(struct fake_se050 *f, uint32_t id) {
  int k = key_index(f, id);

  if (k < 0) return;
  memmove(f->keys + k, f->keys + k + 1, (f->nkeys - (unsigned) k - 1) * sizeof(f->keys[0]));
  memmove(f->key_gen + k, f->key_gen + k + 1, f->nkeys - (unsigned) k - 1);
  memmove(f->key_policy + k, f->key_policy + k + 1, (f->nkeys - (unsigned) k - 1) * sizeof(f->key_policy[0]));
  memmove(f->key_policy_len + k, f->key_policy_len + k + 1, f->nkeys - (unsigned) k - 1);
  f->nkeys--;
}

static void forget_id(struct fake_se050 *f, uint32_t id) {
  for (unsigned i = 0; i < f->nids; i++)
    if (f->ids[i] == id) {
      memmove(f->ids + i, f->ids + i + 1, (f->nids - i - 1) * sizeof(f->ids[0]));
      f->nids--;
      break;
    }
  forget_userid(f, id);
  forget_key(f, id);
}

/* The answers to the key commands. This model's choices, where
 * the sources say nothing: generating over a pair makes a new pair in its
 * place; over another object, 6986; with no room, 6A84; a key command for
 * an object that is not a key pair of this model, and deleting an object
 * that is not there, 6985. */
static size_t key_command(struct fake_se050 *f, const uint8_t *c, size_t len, uint8_t *p, uint16_t *sw) {
  int kind = key_kind(c, len), k;
  /* the access rule each kind needs: generating again, signing, verifying, key agreement, deleting */
  static const uint32_t needs[6] = {0, 0x00080000, 0x10000000, 0x08000000, 0x04000000, POLICY_DELETE};
  /* where the identifier is: after an extended Lc for ECDH, after the policy set for kind 6 */
  size_t id_pos = kind == 4 ? 9 : 7;
  uint32_t id;
  size_t i = 0, n;

  if (kind == 6) id_pos = 9 + (size_t) c[6];
  id = id_at(c + id_pos);
  if (kind == 1) f->gen_cmds++;
  if (kind == 6) f->policy_cmds++;
  if (kind == 2) f->sign_cmds++;
  if (kind == 3) f->verify_cmds++;
  if (kind == 4) f->ecdh_cmds++;
  if (kind == 5) f->delete_cmds++;
  if (f->sw_id_sw && id == f->sw_id) {
    *sw = f->sw_id_sw;
    return 0;
  }
  k = key_index(f, id);
  if (kind != 6 && k >= 0 && !key_may(f, k, needs[kind])) {
    *sw = 0x6986;
    return 0;
  }
  if (kind == 6 && holds(f, id)) {
    /* A policy for an identifier in use: AN12413 takes one only for a new
     * object and does not say what is answered. This model's choice. */
    *sw = 0x6985;
    return 0;
  }
  if (kind == 1 || kind == 6) {
    if (k >= 0) {
      f->key_gen[k]++;
    } else if (holds(f, id)) {
      *sw = 0x6986;
      return 0;
    } else if (f->nkeys == FAKE_SE050_KEYS || f->nids == FAKE_SE050_OBJECTS) {
      *sw = 0x6A84;
      return 0;
    } else {
      f->keys[f->nkeys] = id;
      f->key_policy_len[f->nkeys] = 0;
      if (kind == 6) {
        f->key_policy_len[f->nkeys] = c[6];
        memcpy(f->key_policy[f->nkeys], c + 7, c[6]);
      }
      f->key_gen[f->nkeys++] = 1;
      f->ids[f->nids++] = id;
    }
  } else if (kind == 5) {
    if (!holds(f, id)) {
      *sw = 0x6985;
      return 0;
    }
    forget_id(f, id);
  }
  if (kind == 1 || kind == 5 || kind == 6) {
    if (f->extra_data) {
      i = put_tlv41(f, p, 1);
      p[i++] = 0x01;
    }
    return i;
  }
  if (k < 0) {
    *sw = 0x6985;
    return 0;
  }
  if (kind == 2) {
    uint8_t sig[70];

    key_signature(f, k, c + 16, sig);
    n = f->sig_len ? f->sig_len : sizeof(sig);
    i = put_tlv41(f, p, n);
    memset(p + i, 0x30, n);
    memcpy(p + i, sig, n < sizeof(sig) ? n : sizeof(sig));
    return i + n;
  }
  if (kind == 3) {
    uint8_t sig[70];

    key_signature(f, k, c + 16, sig);
    i = put_tlv41(f, p, 1);
    p[i++] = c[49] == sizeof(sig) && !memcmp(c + 50, sig, sizeof(sig)) ? 0x01 : 0x02;
    return i;
  }
  {
    uint8_t pub[65];
    size_t j;

    key_public(f, k, pub);
    n = f->secret_len ? f->secret_len : 32;
    i = put_tlv41(f, p, n);
    for (j = 0; j < n; j++) p[i++] = (uint8_t) (pub[1 + j % 64] ^ c[16 + j % 64]);
    return i;
  }
}

/* The answers to the four reads added in 0.4.0. For an object that is not
 * there: 6985, and for ReadObject of one that has no contents in this
 * model: 6986; both are this model's choices, the sources do not say. */
static size_t object_read(struct fake_se050 *f, const uint8_t *c, size_t len, uint8_t *p, uint16_t *sw) {
  size_t i = 0, n;
  uint32_t id;
  bool own;

  if (len == 5) {
    f->time_cmds++;
    n = f->timestamp_len ? f->timestamp_len : sizeof(f->timestamp);
    i = put_tlv41(f, p, n);
    memset(p + i, 0, n);
    memcpy(p + i, f->timestamp, n < sizeof(f->timestamp) ? n : sizeof(f->timestamp));
    return i + n;
  }
  id = id_at(c + (len == 15 ? 9 : 7));
  own = f->obj_data && id == f->obj_id;
  if (len == 15) f->object_cmds++;
  else if (c[3] == 0x26) f->type_cmds++;
  else f->size_cmds++;
  if (f->sw_id_sw && id == f->sw_id) {
    *sw = f->sw_id_sw;
    return 0;
  }
  if (!holds(f, id)) {
    *sw = 0x6985;
    return 0;
  }
  if (len == 15) { /* ReadObject */
    const uint8_t *d = f->unique_id;

    n = f->unique_id_len ? f->unique_id_len : sizeof(f->unique_id);
    uint8_t pub[65];
    int k = key_index(f, id);

    if (own) {
      d = f->obj_data;
      n = f->obj_len;
    } else if (k >= 0) { /* a key pair: its public key, if the policy lets it be read */
      if (!key_may(f, k, 0x00200000)) {
        *sw = 0x6986;
        return 0;
      }
      key_public(f, k, pub);
      if (f->pub_first) pub[0] = f->pub_first;
      i = put_tlv41(f, p, sizeof(pub));
      memcpy(p + i, pub, sizeof(pub));
      return i + sizeof(pub);
    } else if (id != 0x7FFF0206) {
      *sw = 0x6986;
      return 0;
    }
    i = put_tlv41(f, p, n);
    memset(p + i, 0, n);
    memcpy(p + i, d, own || n < sizeof(f->unique_id) ? n : sizeof(f->unique_id));
    return i + n;
  }
  if (c[3] == 0x26) { /* ReadType */
    i = put_tlv41(f, p, 1);
    /* 29h: an EC key pair on NIST P-256, as the part's attributes had it (docs/se050.md) */
    p[i++] = own && f->obj_type ? f->obj_type : key_index(f, id) >= 0 ? 0x29 : 0x0B;
    if (f->type_no_42) return i;
    i += put_tlv(f, 0x42, p + i, 1);
    p[i++] = own && f->obj_transient ? f->obj_transient : 0x01;
    return i;
  }
  /* ReadSize */
  {
    uint64_t size = own ? f->obj_len : id == 0x7FFF0206 ? sizeof(f->unique_id) : 0;
    size_t k;

    n = f->size_len ? f->size_len : 2;
    i = put_tlv41(f, p, n);
    for (k = 0; k < n; k++) p[i++] = n - 1 - k < 8 ? (uint8_t) (size >> (8 * (n - 1 - k))) : 0;
    return i;
  }
}

static size_t answer(struct fake_se050 *f, const uint8_t *c, size_t len, uint8_t *p, uint16_t *sw);

static size_t session_extra(const struct fake_se050 *f, uint8_t *p) {
  size_t i = 0;

  if (f->session_extra_data) {
    i = put_tlv41(f, p, 1);
    p[i++] = 0x01;
  }
  return i;
}

/* The answers to WriteUserID, CreateSession and ProcessSessionCmd. This
 * model's choices, where the sources say nothing: WriteUserID over an
 * object that exists, 6985 (a report on NXP's forum has that for a
 * UserID); with no room, 6A84; CreateSession with an object that is not a
 * UserID of this model, or with both places taken, 6985, and A SESSION
 * CREATED AND NOT OPENED KEEPS ITS PLACE until the applet is selected
 * again or the power goes; ProcessSessionCmd for a session that is not
 * there, a command other than VerifySessionUserID in one that is not
 * open, VerifySessionUserID in one that is, and CloseSession in one that
 * is not open ("only fully set-up sessions can be closed", AN12413 3.6.5),
 * 6985. A wrong value is 6985 by AN12413 table 71, and leaves the session
 * created. */
static size_t userid_write(struct fake_se050 *f, const uint8_t *c, uint16_t *sw) {
  uint32_t id = id_at(c + 18);

  f->userid_cmds++;
  if (f->sw_id_sw && id == f->sw_id) {
    *sw = f->sw_id_sw;
  } else if (holds(f, id)) {
    *sw = 0x6985;
  } else if (f->nuserids == FAKE_SE050_USERIDS || f->nids == FAKE_SE050_OBJECTS) {
    *sw = 0x6A84;
  } else {
    f->userids[f->nuserids] = id;
    f->userid_len[f->nuserids] = c[23];
    memcpy(f->userid_value[f->nuserids++], c + 24, c[23]);
    f->ids[f->nids++] = id;
  }
  return 0;
}

/* The place of the session with this identifier, or of a free one if sid
 * is NULL; FAKE_SE050_SESSIONS if there is none. */
static unsigned session_place(const struct fake_se050 *f, const uint8_t *sid) {
  unsigned k;

  for (k = 0; k < FAKE_SE050_SESSIONS; k++) {
    if (!sid && !f->sessions[k].state) break;
    if (sid && f->sessions[k].state && !memcmp(f->sessions[k].id, sid, 8)) break;
  }
  return k;
}

static size_t session_create(struct fake_se050 *f, const uint8_t *c, uint8_t *p, uint16_t *sw) {
  uint32_t id = id_at(c + 7);
  size_t n = f->session_id_len ? f->session_id_len : 8;
  unsigned k = session_place(f, NULL);
  size_t i;

  f->session_create_cmds++;
  if (f->sw_id_sw && id == f->sw_id) {
    *sw = f->sw_id_sw;
    return 0;
  }
  if (userid_index(f, id) < 0 || k == FAKE_SE050_SESSIONS) {
    *sw = 0x6985;
    return 0;
  }
  f->sessions_made++;
  for (i = 0; i < 8; i++) f->sessions[k].id[i] = (uint8_t) (0xD0 + 7 * i + 0x11 * f->sessions_made); /* made up */
  f->sessions[k].user = id;
  f->sessions[k].state = 1;
  i = put_tlv41(f, p, n);
  memset(p + i, 0xEE, n);
  memcpy(p + i, f->sessions[k].id, n < 8 ? n : 8);
  return i + n;
}

/* VerifySessionUserID in session k. */
static size_t session_verify(struct fake_se050 *f, unsigned k, const uint8_t *cmd, uint8_t *p, uint16_t *sw) {
  int u = userid_index(f, f->sessions[k].user);

  f->session_verify_cmds++;
  if (f->sessions[k].state != 1 || u < 0 || f->userid_len[u] != cmd[6] || memcmp(f->userid_value[u], cmd + 7, cmd[6]) != 0) {
    *sw = 0x6985;
    return 0;
  }
  f->sessions[k].state = 2;
  return session_extra(f, p);
}

/* CloseSession in session k. */
static size_t session_end(struct fake_se050 *f, unsigned k, uint8_t *p, uint16_t *sw) {
  f->session_close_cmds++;
  if (f->sessions[k].state != 2) {
    *sw = 0x6985;
    return 0;
  }
  memset(&f->sessions[k], 0, sizeof(f->sessions[k]));
  return session_extra(f, p);
}

static size_t session_command(struct fake_se050 *f, const uint8_t *c, size_t len, uint8_t *p, uint16_t *sw) {
  uint8_t cmd[300];
  const uint8_t *sid;
  size_t cn;
  size_t i;
  unsigned k;

  if (is_write_userid(c, len)) return userid_write(f, c, sw);
  if (is_create_session(c, len)) return session_create(f, c, p, sw);
  f->session_cmds++;
  if (!session_unwrap(c, len, &sid, cmd, &cn)) {
    *sw = 0x6A80; /* this model's choice */
    return 0;
  }
  k = session_place(f, sid);
  if (k == FAKE_SE050_SESSIONS) {
    *sw = 0x6985;
    return 0;
  }
  if (is_verify_userid(cmd, cn)) return session_verify(f, k, cmd, p, sw);
  if (cn == 4 && !memcmp(cmd, session_close, 4)) return session_end(f, k, p, sw);
  if (f->sessions[k].state != 2 || cmd[0] != 0x80 || cmd[1] == 0x41 || cmd[1] == 0x05 || is_create_session(cmd, cn)) {
    *sw = 0x6985;
    return 0;
  }
  /* a command of an open session: as outside one, but for whose rule holds */
  f->session_run++;
  f->session_user = f->sessions[k].user;
  i = answer(f, cmd, cn, p, sw);
  f->session_user = 0;
  return i;
}

/* The answers to the five commands that look at objects. 0 if c is none
 * of them; otherwise the length of the answer's data in p, and *sw. */
static size_t objects(struct fake_se050 *f, const uint8_t *c, size_t len, uint8_t *p, uint16_t *sw, bool *known) {
  size_t i = 0, k;

  *known = true;
  if (len == 5 && !memcmp(c, ((const uint8_t[]){0x80, 0x02, 0x0B, 0x25, 0x00}), 5)) {
    f->curve_cmds++;
    i = put_tlv41(f, p, sizeof(f->curves));
    memcpy(p + i, f->curves, sizeof(f->curves));
    return i + sizeof(f->curves);
  }
  if (len == 8 && is_read_only(c, len)) {
    uint16_t m = f->free_mem[c[7] - 1];

    f->mem_cmds++;
    i = put_tlv41(f, p, f->free_mem_4 ? 4 : 2);
    if (f->free_mem_4) {
      p[i++] = 0;
      p[i++] = 0;
    }
    p[i++] = (uint8_t) (m >> 8);
    p[i++] = (uint8_t) m;
    return i;
  }
  if (len == 16 && is_read_only(c, len)) {
    size_t off = (size_t) c[9] << 8 | c[10], n = off < f->nids ? f->nids - off : 0;

    f->idlist_cmds++;
    if (f->idlist_page && n > f->idlist_page) n = f->idlist_page;
    i = put_tlv41(f, p, 1);
    p[i++] = f->more_value ? f->more_value : off + n < f->nids ? 0x02 : 0x01;
    i += put_tlv(f, 0x42, p + i, 4 * n);
    for (k = 0; k < n; k++) {
      uint32_t id = f->ids[off + k];

      p[i++] = (uint8_t) (id >> 24);
      p[i++] = (uint8_t) (id >> 16);
      p[i++] = (uint8_t) (id >> 8);
      p[i++] = (uint8_t) id;
    }
    return i;
  }
  if (len == 11 && is_read_only(c, len)) {
    uint32_t id = id_at(c + 7);

    if (f->sw_id_sw && id == f->sw_id) {
      *sw = f->sw_id_sw;
      return 0;
    }
    if (c[1] == 0x04) { /* CheckObjectExists */
      f->exist_cmds++;
      i = put_tlv41(f, p, 1);
      p[i++] = holds(f, id) ? 0x01 : 0x02;
      return i;
    }
    f->attr_cmds++;
    if (!holds(f, id)) {
      *sw = 0x6985; /* this model's choice: the sources do not say */
      return 0;
    }
    if (userid_index(f, id) >= 0) {
      /* A UserID of this model: identifier, type 0Ch ([P&T]
       * kSE05x_SecObjTyp_UserID), an authentication object (02h), 2 + 4 + 2
       * bytes of 0, the policy it was written with, origin external,
       * version 1. Made up from the layout the part gave for a key pair. */
      i = put_tlv(f, f->attr_tag ? f->attr_tag : 0x43, p, 28);
      memcpy(p + i, c + 7, 4);
      i += 4;
      p[i++] = 0x0C;
      p[i++] = 0x02;
      memset(p + i, 0, 8);
      i += 8;
      memcpy(p + i, userid_policy + 2, 9);
      i += 9;
      p[i++] = 0x01;
      memcpy(p + i, ((const uint8_t[]){0, 0, 0, 1}), 4);
      return i + 4;
    }
    if (key_index(f, id) >= 0) {
      /* A key pair of this model: identifier, type 29h, not an
       * authentication object, 2 + 4 + 2 bytes of 0, the policy set it was
       * made with (none: no bytes, as the part's objects had none), origin
       * internal, version 1. A part has the policy set in the same place and
       * as sent, but version 0 (docs/se050.md, "Policies"). */
      int kk = key_index(f, id);
      size_t pl = f->key_policy_len[kk];

      i = put_tlv(f, f->attr_tag ? f->attr_tag : 0x43, p, 19 + pl);
      memcpy(p + i, c + 7, 4);
      i += 4;
      p[i++] = 0x29;
      p[i++] = 0x01;
      memset(p + i, 0, 8);
      i += 8;
      memcpy(p + i, f->key_policy[kk], pl);
      i += pl;
      p[i++] = 0x02;
      memcpy(p + i, ((const uint8_t[]){0, 0, 0, 1}), 4);
      return i + 4;
    }
    /* Laid out as se050_apdu.h has it, made up: identifier, type 0Bh, not an
     * authentication object, 2 + 4 + 2 bytes of 0, nine arbitrary
     * bytes in place of a policy, origin provisioned, version 1 */
    i = put_tlv(f, f->attr_tag ? f->attr_tag : 0x43, p, 28);
    memcpy(p + i, c + 7, 4);
    i += 4;
    p[i++] = 0x0B;
    p[i++] = 0x01;
    memset(p + i, 0, 8);
    i += 8;
    memcpy(p + i, ((const uint8_t[]){0x08, 0, 0, 0, 0, 0x00, 0x20, 0x00, 0x00}), 9);
    i += 9;
    p[i++] = 0x03;
    memcpy(p + i, ((const uint8_t[]){0, 0, 0, 1}), 4);
    return i + 4;
  }
  if (is_object_read(c, len)) return object_read(f, c, len, p, sw);
  if (key_kind(c, len)) return key_command(f, c, len, p, sw);
  if (len >= 4 && c[0] == 0x80 &&
      (is_write_userid(c, len) || is_create_session(c, len) || !memcmp(c, session_process_head, 4)))
    return session_command(f, c, len, p, sw);
  *known = false;
  return 0;
}

/* The answer to a command in the clear: its data to p, its length returned, *sw. */
static size_t answer(struct fake_se050 *f, const uint8_t *c, size_t len, uint8_t *p, uint16_t *sw) {
  size_t i = 0, k;

  if (f->sw_override) {
    *sw = f->sw_override;
  } else if (len == 22 && c[0] == 0x00 && c[1] == 0xA4 && c[2] == 0x04 && c[3] == 0x00 && c[4] == 16 &&
             !memcmp(c + 5, aid, 16) && c[21] == 0x00) {
    f->scp_open = false; /* selecting ends the channel: this model's reading, TO BE CHECKED */
    f->scp_pending = false;
    memset(f->sessions, 0, sizeof(f->sessions)); /* and the sessions (AN12413 3.6.5: on deselect) */
    memcpy(p, f->version, 7);
    i = 7;
  } else if (len == 5 && c[0] == 0x80 && c[1] == 0x04 && c[2] == 0x00 && c[3] == 0x20 && c[4] == 0x00) {
    i = put_tlv41(f, p, 7);
    memcpy(p + i, f->version, 7);
    i += 7;
  } else if (len == 13 && c[0] == 0x80 && c[1] == 0x04 && c[2] == 0x00 && c[3] == 0x49 && c[4] == 0 && c[5] == 0 &&
             c[6] == 4 && c[7] == 0x41 && c[8] == 2 && c[11] == 0 && c[12] == 0) {
    size_t n = (size_t) c[9] << 8 | c[10];

    if (f->oversize) n += 200;
    if (n > 500) n = 500;
    i = put_tlv41(f, p, n);
    for (k = 0; k < n; k++) p[i++] = f->random_byte++;
  } else {
    bool known;

    i = objects(f, c, len, p, sw, &known);
    if (!known) {
      f->unknown_apdus++;
      *sw = 0x6D00;
    }
  }
  return i;
}

/* INITIALIZE UPDATE, EXTERNAL AUTHENTICATE and the commands in the channel:
 * the whole answer to p, its length returned. */
static size_t scp_apdu(struct fake_se050 *f, const uint8_t *c, size_t len, uint8_t *p) {
  uint16_t sw = 0x9000;
  size_t i = 0, k;

  if (c[0] == 0x80 && c[1] == 0x50) {
    uint8_t crypt[16];

    f->scp_open = false;
    f->scp_pending = false;
    if (f->sw_override) {
      sw = f->sw_override;
    } else if (len != 13 || c[3] != 0 || c[4] != 8) {
      sw = 0x6700; /* this model's choice */
    } else if (c[2] != f->scp_kvn) {
      sw = 0x6A88; /* this model's choice: no key set of that version */
    } else {
      f->scp_init_updates++;
      memcpy(f->scp_ctx, c + 5, 8);
      memcpy(f->scp_ctx + 8, f->scp_card_challenge, 8);
      f->scp_card_challenge[7]++;
      scp_key(f->scp_enc, 0x04, f->scp_ctx, &f->scp_s_enc);
      scp_key(f->scp_mac, 0x06, f->scp_ctx, &f->scp_s_mac);
      scp_key(f->scp_mac, 0x07, f->scp_ctx, &f->scp_s_rmac);
      scp_kdf(&f->scp_s_mac, 0x00, 64, f->scp_ctx, crypt);
      if (f->scp_bad_cryptogram) crypt[3] ^= 0x10;
      for (k = 0; k < 10; k++) p[i++] = (uint8_t) k; /* key diversification data, made up */
      p[i++] = f->scp_info_kvn ? f->scp_info_kvn : f->scp_kvn;
      p[i++] = f->scp_info_id ? f->scp_info_id : 0x03;
      p[i++] = f->scp_info_i_set ? f->scp_info_i : 0x00;
      memcpy(p + i, f->scp_ctx + 8, 8);
      i += 8;
      memcpy(p + i, crypt, 8);
      i += 8;
      if (f->scp_seq) {
        p[i++] = 0x00;
        p[i++] = 0x00;
        p[i++] = 0x01;
      }
      f->scp_pending = true;
    }
  } else if (c[0] == 0x84 && c[1] == 0x82) {
    uint8_t want[16], mac[16], zero[16] = {0};
    struct se050_cmac m;

    if (!f->scp_pending || len != 21 || c[2] != 0x33 || c[4] != 0x10) {
      sw = 0x6985; /* this model's choice */
    } else {
      f->scp_ext_auths++;
      scp_kdf(&f->scp_s_mac, 0x01, 64, f->scp_ctx, want);
      se050_cmac_init(&m, &f->scp_s_mac);
      se050_cmac_update(&m, zero, 16);
      se050_cmac_update(&m, c, 13);
      se050_cmac_final(&m, mac);
      if (memcmp(want, c + 5, 8) || memcmp(mac, c + 13, 8))
        sw = 0x6300;
      else if (f->scp_auth_sw)
        sw = f->scp_auth_sw;
      else {
        memcpy(f->scp_mcv, mac, 16);
        memset(f->scp_counter, 0, 16);
        f->scp_open = true;
      }
    }
    f->scp_pending = false;
  } else {
    uint8_t plain[300], mcv[16], counter[16], d[1400];
    size_t pn, dn = 0;

    if (!scp_unwrap(f, c, len, plain, &pn, mcv, counter)) {
      f->scp_mac_fails++;
      f->scp_open = false; /* this model's choice: the channel closes */
      sw = 0x6982;
    } else {
      f->scp_wrapped++;
      memcpy(f->scp_mcv, mcv, 16);
      memcpy(f->scp_counter, counter, 16);
      memcpy(f->scp_plain, plain, pn);
      f->scp_plain_len = pn;
      if (!(f->ext && !f->sw_override && f->ext(f->ext_ctx, plain, pn, d, &dn, &sw))) dn = answer(f, plain, pn, d, &sw);
      if (sw == 0x9000) {
        uint8_t icv[16], mac[16];
        size_t en = 0;
        struct se050_cmac m;

        if (dn) {
          en = (dn / 16 + 1) * 16;
          d[dn] = f->scp_bad_pad ? 0x00 : 0x80;
          memset(d + dn + 1, 0, en - dn - 1);
          scp_icv(f, f->scp_counter, true, icv);
          for (k = 0; k < en; k += 16) {
            size_t j;

            for (j = 0; j < 16; j++) p[k + j] = (uint8_t) (d[k + j] ^ (k ? p[k + j - 16] : icv[j]));
            se050_aes_encrypt(&f->scp_s_enc, p + k, p + k);
          }
        }
        i = en;
        p[i++] = 0x90;
        p[i++] = 0x00;
        se050_cmac_init(&m, &f->scp_s_rmac);
        se050_cmac_update(&m, f->scp_mcv, 16);
        se050_cmac_update(&m, p, i);
        se050_cmac_final(&m, mac);
        if (f->scp_bad_rmac) {
          f->scp_bad_rmac--;
          mac[5] ^= 0x01;
        }
        memcpy(p + en, mac, 8);
        i = en + 8;
      }
    }
  }
  p[i++] = (uint8_t) (sw >> 8);
  p[i++] = (uint8_t) sw;
  return i;
}

static void apdu(struct fake_se050 *f, const uint8_t *c, size_t len) {
  uint8_t *p = f->pending;
  size_t i = 0;
  uint16_t sw = 0x9000;

  f->apdus++;
  memcpy(f->last_apdu, c, len);
  f->last_apdu_len = len;
  if (f->mute_before && f->apdus == f->mute_before) {
    f->mute = true; /* the power went as the command arrived: not run */
    f->apdus--;
    return;
  }
  if (len >= 5 && (c[0] == 0x84 || (c[0] == 0x80 && c[1] == 0x50))) {
    f->pending_len = scp_apdu(f, c, len, p);
    if (f->raw_answer && (!f->raw_at || f->apdus == f->raw_at)) {
      /* the answer replaced on its way, after the chip took the command */
      memcpy(p, f->raw_answer, f->raw_answer_len);
      f->pending_len = f->raw_answer_len;
      f->raw_answer = NULL;
    }
    f->pending_pos = 0;
    f->wtx_left = f->wtx;
    next(f);
    return;
  }
  if (f->ext && !f->sw_override && !f->raw_answer) {
    size_t n = 0;

    if (f->ext(f->ext_ctx, c, len, p, &n, &sw)) {
      p[n++] = (uint8_t) (sw >> 8);
      p[n++] = (uint8_t) sw;
      f->pending_len = n;
      f->pending_pos = 0;
      f->wtx_left = f->wtx + f->wtx_ext;
      if (f->hold_ext_ms) f->ready_at = f->ms + f->hold_ext_ms;
      next(f);
      return;
    }
  }
  if (f->raw_answer && (!f->raw_at || f->apdus == f->raw_at)) {
    memcpy(p, f->raw_answer, f->raw_answer_len);
    f->pending_len = f->raw_answer_len;
    f->pending_pos = 0;
    f->raw_answer = NULL;
    f->wtx_left = f->wtx;
    next(f);
    return;
  }
  i = answer(f, c, len, p, &sw);
  p[i++] = (uint8_t) (sw >> 8);
  p[i++] = (uint8_t) sw;
  f->pending_len = i;
  f->pending_pos = 0;
  f->wtx_left = f->wtx;
  next(f);
}

static int fake_write(void *ctx, uint8_t addr, const uint8_t *b, size_t len) {
  struct fake_se050 *f = ctx;
  uint8_t crc[2], pcb;

  f->writes++;
  if (!allowed(f, b, len)) { /* whether or not anything acknowledges: the bytes were on the bus */
    f->forbidden++;
    f->forbidden_pcb = len >= 2 ? b[1] : 0;
  }
  if (f->absent || addr != SE050_I2C_ADDR) return I2C_BUS_NACK;
  if (f->write_nacks) {
    f->write_nacks--;
    f->nacked_writes++;
    return I2C_BUS_NACK;
  }
  f->blocks_in++;
  if (len >= 2) {
    uint32_t hold = (b[1] & 0x80) == 0 ? f->hold_cmd_ms : b[1] == 0xE3 ? f->hold_wtx_ms : 0;

    f->ready_at = f->ms + hold;
    if (b[1] == 0xE3 && f->wtx_answers < 64) f->wtx_answer_ms[f->wtx_answers] = f->ms;
  }
  if (f->corrupt_in_nth && --f->corrupt_in_nth == 0) f->corrupt_in = 1;
  f->have_out = false; /* a new block replaces whatever was not read */
  if (len >= 2 && f->npcb_in < FAKE_SE050_LOG) f->pcb_in[f->npcb_in++] = b[1];
  if (len >= 5) se050_t1_crc(b, len - 2, crc);
  if (len < 5 || b[0] != 0x5A || (size_t) b[2] + 5 != len || crc[0] != b[len - 2] || crc[1] != b[len - 1] ||
      f->corrupt_in) {
    if (f->corrupt_in) f->corrupt_in--;
    f->crc_errors_in++;
    if (!f->mute) r_block(f, 0x01);
    return I2C_BUS_OK;
  }
  if (f->mute) return I2C_BUS_OK;
  pcb = b[1];
  if (!(pcb & 0x80)) {
    f->i_blocks_in++;
    if (f->r_instead) {
      uint8_t inf[4] = {0, 0, 0, 0};

      f->r_instead--;
      queue(f, f->r_instead_pcb, inf, f->r_instead_len);
      return I2C_BUS_OK;
    }
    if (f->pending_pos < f->pending_len) {
      /* a new command while a chained answer is unfinished: this model
       * refuses it; what the chip does is not known */
      f->midchain_i_blocks++;
      r_block(f, 0x02);
      return I2C_BUS_OK;
    }
    if (((pcb >> 6) & 1) != f->nr || (pcb & 0x20)) {
      r_block(f, 0x02); /* wrong N(S), or chaining, which this model does not take */
      return I2C_BUS_OK;
    }
    f->nr ^= 1;
    apdu(f, b + 3, b[2]);
    if (f->mute_after && f->apdus >= f->mute_after) f->mute = true;
  } else if ((pcb & 0xC0) == 0x80) {
    f->r_blocks_in++;
    if (!(pcb & 0x03) && ((pcb >> 4) & 1) == f->ns && f->pending_pos < f->pending_len && !f->awaiting_wtx_answer)
      next(f); /* acknowledgement of a chained block */
    else
      resend(f);
  } else {
    f->s_blocks_in++;
    if (f->wrong_s_response && (pcb == 0xC0 || pcb == 0xC7 || pcb == 0xCF)) {
      queue(f, 0xE1, NULL, 0);
      return I2C_BUS_OK;
    }
    if (pcb == 0xC0 || pcb == 0xC7 || pcb == 0xCF) {
      if (f->s_pending_pcb != pcb) f->s_wtx_left = f->wtx_on_s; /* a request, not the same one sent again */
      if (f->s_wtx_left) {
        f->s_wtx_left--;
        f->wtx_sent++;
        f->s_pending_pcb = pcb;
        queue(f, 0xC3, &f->wtx_mult, 1);
        return I2C_BUS_OK;
      }
      f->s_pending_pcb = 0;
    }
    if (pcb == 0xE3 && f->s_pending_pcb) {
      f->wtx_answers++;
      if (b[2] != 1 || b[3] != f->wtx_mult) f->wtx_bad_answers++;
      pcb = f->s_pending_pcb; /* the waiting is over, or the next WTX follows */
      if (f->s_wtx_left) {
        f->s_wtx_left--;
        f->wtx_sent++;
        queue(f, 0xC3, &f->wtx_mult, 1);
        return I2C_BUS_OK;
      }
      f->s_pending_pcb = 0;
    }
    switch (pcb) {
    case 0xC0:
      f->ns = f->nr = 0;
      f->pending_len = f->pending_pos = 0;
      queue(f, 0xE0, NULL, 0);
      break;
    case 0xC7:
      if (f->refuse_get_atr) {
        uint8_t inf[4] = {0, 0, 0, 0};

        queue(f, (uint8_t) (0x82 | (f->nr << 4)), inf, f->s_r_len);
      } else {
        queue(f, 0xE7, atr, sizeof(atr));
      }
      break;
    case 0xCF:
      f->soft_resets_in++;
      f->ns = f->nr = 0;
      f->pending_len = f->pending_pos = 0;
      queue(f, 0xEF, atr, sizeof(atr));
      break;
    case 0xE3:
      f->wtx_answers++;
      if (b[2] != 1 || b[3] != f->wtx_mult) f->wtx_bad_answers++;
      if (f->awaiting_wtx_answer) next(f);
      break;
    default:
      r_block(f, 0x02);
    }
  }
  return I2C_BUS_OK;
}

static int fake_read(void *ctx, uint8_t addr, uint8_t *b, size_t len) {
  struct fake_se050 *f = ctx;

  f->reads++;
  if (f->absent || addr != SE050_I2C_ADDR || !f->have_out) {
    f->nacked_reads++;
    return I2C_BUS_NACK;
  }
  if (f->ms < f->ready_at) {
    f->nacked_reads++;
    return I2C_BUS_NACK;
  }
  if (f->out_pos == 0) f->ready_ms = f->ms;
  if (f->busy_left) {
    f->busy_left--;
    f->nacked_reads++;
    return I2C_BUS_NACK;
  }
  if (f->out_pos + len > f->out_len) {
    f->have_out = false; /* a short block: the rest never comes */
    f->nacked_reads++;
    return I2C_BUS_NACK;
  }
  memcpy(b, f->out + f->out_pos, len);
  f->out_pos += len;
  if (f->out_pos == f->out_len) f->have_out = false;
  return I2C_BUS_OK;
}

/* The transport sends whole frames and has no use for a register transfer.
 * One would put bytes on the bus all the same, so it counts as forbidden. */
static int no_reg(void *ctx, uint8_t addr, uint8_t reg, uint8_t *buf, size_t len) {
  struct fake_se050 *f = ctx;

  (void) addr, (void) buf, (void) len;
  f->forbidden++;
  f->forbidden_pcb = reg;
  return I2C_BUS_ERR;
}

static int no_reg_w(void *ctx, uint8_t addr, uint8_t reg, const uint8_t *buf, size_t len) {
  struct fake_se050 *f = ctx;

  (void) addr, (void) buf, (void) len;
  f->forbidden++;
  f->forbidden_pcb = reg;
  return I2C_BUS_ERR;
}

static void fake_delay(void *ctx, uint32_t ms) {
  struct fake_se050 *f = ctx;

  f->ms += ms;
}

struct i2c_bus fake_se050_bus(struct fake_se050 *f) {
  struct i2c_bus bus = {.read_reg = no_reg,
                        .write_reg = no_reg_w,
                        .read = fake_read,
                        .write = fake_write,
                        .delay_ms = fake_delay,
                        .ctx = f};
  return bus;
}
