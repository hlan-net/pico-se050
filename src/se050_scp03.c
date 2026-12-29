/* SPDX-License-Identifier: Apache-2.0 */
/*
 * See se050_scp03.h.
 *
 * Written for this project; no code was copied. The facts were read on
 * 2026-12-19 in NXP's Plug & Trust middleware, github.com/NXP/plug-and-trust,
 * commit 7102413e ([P&T]), which cites GlobalPlatform Card Specification
 * 2.3 Amendment D (SCP03) for most of them:
 *
 *  - hostlib/hostLib/inc/nxScp03_Const.h: the lengths, the derivation
 *    constants, INS 50h and 82h, CLA 80h with the secure messaging bit
 *    04h, security level 33h, the padding byte 80h.
 *  - sss/src/se05x/fsl_sss_se05x_scp03.c ([SCP]): nxScp03_AuthenticateChannel
 *    (lines 76 to 171), nxScp03_GP_ExternalAuthenticate (173 to 248), the
 *    two cryptograms (250 to 316), the session keys (318 to 439),
 *    nxScp03_GP_InitializeUpdate (468 to 565), nxScp03_setDerivationData
 *    (567 to 591).
 *  - hostlib/hostLib/libCommon/nxScp/nxScp03_Com.c ([COM]): encrypting a
 *    command (77 to 122), checking and decrypting an answer (124 to 300),
 *    the ICVs (302 to 336, 413 to 438), the counter (338 to 374), the
 *    C-MAC (376 to 411), the padding (440 to 463).
 *  - hostlib/hostLib/se05x/src/se05x_tlv.c ([TLV]): se05x_Transform_scp,
 *    the wrapped command without an applet session (898 to 1066), and
 *    se05x_DeCrypt (859 to 895).
 *  - sss/src/se05x/fsl_sss_se05x_apis.c ([API]): the order of SELECT and
 *    the channel (the session open, lines 380 to 590), and which counter
 *    rule applies (565 to 590).
 *
 * A. Order. The IoT applet is selected in the clear first (SM_I2CConnect,
 *    libCommon/infra/sm_connect.c line 544, GP_Select of the applet), then
 *    INITIALIZE UPDATE and EXTERNAL AUTHENTICATE are sent ([API] 565 to
 *    590), both without secure messaging of their own.
 * B. INITIALIZE UPDATE: 80 50 <key version> 00 08 <host challenge, 8>, no
 *    Le ([SCP] 493 to 522, through DoAPDUTxRx_s_Case4). The answer: key
 *    diversification data (10), key information (3), card challenge (8),
 *    card cryptogram (8), optionally a sequence counter (3), then the
 *    status word: 31 or 34 bytes in all, nothing else is taken ([SCP] 536 to
 *    549). The key information is key version, SCP identifier, i
 *    parameter (GlobalPlatform; [P&T] does not check it). This code takes
 *    the answer only if it names the key version asked for, SCP 03h, and
 *    the i parameter seen on a part, SE050_SCP03_I_SEEN (00h); why, in
 *    se050_scp03.h. Seen on an SE050E2 (2026-12-19): 31 bytes, key
 *    information 0B 03 00.
 * C. Derivation: AES-CMAC under a key of the 32 bytes: 11 bytes 00, the
 *    derivation constant, a separation byte 00, L as two bytes (the
 *    length of the output in bits), the counter i = 01, then the context:
 *    host challenge followed by card challenge ([SCP] 567 to 591). The
 *    constants: card cryptogram 00h, host cryptogram 01h, S-ENC 04h, S-MAC
 *    06h, S-RMAC 07h (nxScp03_Const.h). S-ENC is derived from the static
 *    ENC key, S-MAC and S-RMAC from the static MAC key; L is 0080h for a
 *    16-byte key ([SCP] 341 to 436). The cryptograms are derived from
 *    S-MAC with L 0040h and are the first 8 bytes of the CMAC ([SCP] 250
 *    to 316).
 * D. The card cryptogram is checked before anything else is sent; if it
 *    does not verify, [SCP] stops before EXTERNAL AUTHENTICATE (line 147).
 *    So does this code: a chip that counts failed authentications never
 *    sees one from the wrong keys.
 * E. EXTERNAL AUTHENTICATE: 84 82 33 00 10 <host cryptogram, 8> <C-MAC, 8>,
 *    no Le. The C-MAC is AES-CMAC under S-MAC over 16 bytes 00 (the MAC
 *    chaining value at the start) and the first 13 bytes (header, Lc 10h
 *    counting the MAC, host cryptogram); the whole 16-byte CMAC becomes
 *    the chaining value ([SCP] 173 to 248). On success the counter is
 *    set ([SCP] 100 to 102, 165): [P&T] keeps it one ahead, as 1; here it
 *    is kept as the number of steps so far, 0, which gives the same ICVs
 *    (see G).
 * F. A command in the channel ([TLV] 1010 to 1064; [COM] 77 to 122, 376
 *    to 411, 440 to 463): its data, if it has any, padded with 80h and
 *    00h to a multiple of 16 (always at least one byte of padding),
 *    then AES-CBC under S-ENC with the ICV AES(S-ENC, counter as 16 bytes
 *    big-endian). The header with CLA | 04h; Lc counting the encrypted
 *    data and the 8-byte MAC, as one byte if under FFh and the command
 *    has no Le, otherwise as 00 and two bytes; the encrypted data; the
 *    first 8 bytes of AES-CMAC under S-MAC over the chaining value, the
 *    header, Lc and the encrypted data, whose whole 16 bytes become the
 *    new chaining value; then 00 00 if the command in the clear had an
 *    (extended) Le. A command with no data has Lc 08 and only the MAC; the
 *    single 00 it has in the clear is not sent. The answer
 *    ([COM] 124 to 300, [TLV] 859 to 895): if the status word is not
 *    9000, it is passed on as it is, with no MAC checked. If it is 9000,
 *    the answer must be at least 10 bytes; the last 10 are the R-MAC (8)
 *    and the status word; the R-MAC is the first 8 bytes of AES-CMAC under
 *    S-RMAC over the chaining value, the data and the status word. Data,
 *    if any, is decrypted with AES-CBC under S-ENC, with the ICV
 *    AES(S-ENC, counter with its first byte replaced by 80h); the padding
 *    is 80h followed by up to 15 bytes 00, found within the last 16
 *    bytes. This code takes the answer more strictly than [COM]: an error status word
 *    must come alone (2 bytes), and encrypted data must be a multiple of
 *    16 bytes; anything else closes the channel.
 * G. The counter ([API] 574 to 581; [COM] 245 to 249, 315 to 318; [TLV]
 *    877 to 887). For an applet of version 4.3 or later (the SE050E's is
 *    7.2), [P&T] steps the counter after every command, with data or not,
 *    error or not. Before 4.3 it steps only after a command with data,
 *    and the answer to one without data takes the counter one back. Kept
 *    here as the number of steps so far: it steps before the command
 *    (always, or only with data), and the command's ICV and its answer's
 *    use the value after the step. That gives [P&T]'s values in both
 *    cases. ([TLV] 883 steps the old rule on an error status word unless
 *    the data in the clear is exactly 8 bytes long, where line 247 asks for
 *    more than 0; it is taken here as "has data".) The version comes from
 *    the SELECT answer, its first three bytes major, minor, patch
 *    (sm_connect.c 568 to 580), compared as [API] 574 does (>= 04 03 00).
 * H. The key version of the platform keys: 0Bh (sss/ex/inc/ex_sss_auth.h
 *    line 109, EX_SSS_AUTH_SE05X_KEY_VERSION_NO).
 * I. How each is sent (CONTRIBUTING.md, "Commands that change the chip"):
 *    all through se050_t1_exchange (se050_t1_internal.h), since the public
 *    calls refuse while the channel is attached. SELECT and INITIALIZE
 *    UPDATE as se050_t1_transceive sends, since sending
 *    them twice only starts the opening again; EXTERNAL AUTHENTICATE as
 *    se050_t1_transceive_once does, so that it is not sent a second time even
 *    when the chip asks for it again, and if its fate is unknown the
 *    channel is taken as not open (the next opening selects the applet
 *    afresh). The commands in the channel that only read go the first
 *    way, as in the clear; a second copy of one would fail
 *    its MAC on the chip, since the chaining value has moved on. A command
 *    that changes the chip goes at most once in the
 *    channel too (se050_apdu.c, exchange_once).
 *
 * None of this has run on a part yet; the model in test/fake_se050.c is
 * written from the same sources.
 */
#include "se050_scp03.h"

#include <string.h>

#include "se050_apdu.h"
#include "se050_t1_internal.h"

#define CLA_SM 0x04 /* the secure messaging bit of CLA */
#define SECURITY_LEVEL 0x33 /* C-DECRYPTION, R-ENCRYPTION, C-MAC, R-MAC */
#define DD_CARD 0x00
#define DD_HOST 0x01
#define DD_SENC 0x04
#define DD_SMAC 0x06
#define DD_SRMAC 0x07

/* C: one block of the KDF, under key k. */
static void derive(const struct se050_aes *k, uint8_t constant, uint16_t bits, const uint8_t context[16],
                   uint8_t out[16]) {
  struct se050_cmac c;
  uint8_t dd[32];

  memset(dd, 0, 11);
  dd[11] = constant;
  dd[12] = 0x00;
  dd[13] = (uint8_t) (bits >> 8);
  dd[14] = (uint8_t) bits;
  dd[15] = 0x01;
  memcpy(dd + 16, context, 16);
  se050_cmac_init(&c, k);
  se050_cmac_update(&c, dd, sizeof(dd));
  se050_cmac_final(&c, out);
  se050_wipe(dd, sizeof(dd));
}

static void session_key(const uint8_t key[16], uint8_t constant, const uint8_t context[16], struct se050_aes *out) {
  struct se050_aes k;
  uint8_t s[16];

  se050_aes_init(&k, key);
  derive(&k, constant, 0x0080, context, s);
  se050_aes_init(out, s);
  se050_wipe(s, sizeof(s));
  se050_wipe(&k, sizeof(k));
}

void se050_scp03_fail(struct se050_scp03 *s) {
  bool every = s->every_command;
  uint8_t v[7], ki[3], dd[10];
  size_t vlen = s->version_len;

  memcpy(v, s->version, sizeof(v));
  memcpy(ki, s->key_info, sizeof(ki));
  memcpy(dd, s->div_data, sizeof(dd));
  se050_wipe(s, sizeof(*s));
  s->every_command = every;
  memcpy(s->version, v, sizeof(v));
  s->version_len = vlen;
  memcpy(s->key_info, ki, sizeof(ki));
  memcpy(s->div_data, dd, sizeof(dd));
}

void se050_scp03_close(struct se050_t1 *t, struct se050_scp03 *s) {
  if (t && t->scp03 == s) t->scp03 = NULL;
  if (s) se050_wipe(s, sizeof(*s));
}

/* B: the key information names the key set asked for, SCP03, and the i
 * parameter seen on a part (se050_scp03.h; issue #12). */
static bool key_info_ok(const uint8_t ki[3], uint8_t kvn) {
  return ki[0] == kvn && ki[1] == 0x03 && ki[2] == SE050_SCP03_I_SEEN;
}

int se050_scp03_open(struct se050_t1 *t, struct se050_scp03 *s, const struct se050_scp03_keys *keys,
                     const uint8_t host_challenge[8], uint16_t *sw) {
  uint8_t cmd[21], rsp[64], context[16], crypt[16], mac[16];
  struct se050_cmac c;
  size_t len;
  int r;

  if (sw) *sw = 0;
  if (!t || !s || !keys || !host_challenge || !sw) return SE050_T1_ERR_ARG;
  /* Not while a session is attached (se050_unverified.h; never in the
   * default build): the commands below would go around it, and SELECT
   * ends the chip's sessions. The channel is opened first. */
  if (t->session) return SE050_T1_ERR_ARG;
  se050_wipe(s, sizeof(*s));
  t->scp03 = s; /* from here on, nothing of se050_apdu.h goes out in the clear */

  /* A: SELECT, in the clear; the answer tells which counter rule applies (G). */
  r = se050_t1_exchange(t, se050_cmd_select, sizeof(se050_cmd_select), rsp, sizeof(rsp), &len, false);
  if (r != SE050_T1_OK) return r;
  if (len < 2) return SE050_ERR_FORMAT;
  *sw = (uint16_t) (rsp[len - 2] << 8 | rsp[len - 1]);
  if (*sw != SE050_SW_OK) return SE050_ERR_SW;
  if (len - 2 < 3 || len - 2 > sizeof(s->version)) return SE050_ERR_FORMAT;
  memcpy(s->version, rsp, len - 2);
  s->version_len = len - 2;
  s->every_command = s->version[0] > 4 || (s->version[0] == 4 && s->version[1] >= 3);

  /* B: INITIALIZE UPDATE */
  cmd[0] = 0x80;
  cmd[1] = 0x50;
  cmd[2] = keys->kvn;
  cmd[3] = 0x00;
  cmd[4] = 0x08;
  memcpy(cmd + 5, host_challenge, 8);
  r = se050_t1_exchange(t, cmd, 13, rsp, sizeof(rsp), &len, false);
  if (r != SE050_T1_OK) return r;
  if (len < 2) return SE050_ERR_FORMAT;
  *sw = (uint16_t) (rsp[len - 2] << 8 | rsp[len - 1]);
  if (*sw != SE050_SW_OK) return SE050_ERR_SW;
  if (len != 31 && len != 34) return SE050_ERR_FORMAT;
  memcpy(s->div_data, rsp, 10);
  memcpy(s->key_info, rsp + 10, 3);
  if (!key_info_ok(s->key_info, keys->kvn)) return SE050_ERR_FORMAT;
  memcpy(context, host_challenge, 8);
  memcpy(context + 8, rsp + 13, 8); /* the card challenge */

  /* C: the session keys, then D: the card cryptogram */
  session_key(keys->enc, DD_SENC, context, &s->s_enc);
  session_key(keys->mac, DD_SMAC, context, &s->s_mac);
  session_key(keys->mac, DD_SRMAC, context, &s->s_rmac);
  derive(&s->s_mac, DD_CARD, 0x0040, context, crypt);
  if (se050_ct_differ(crypt, rsp + 21, 8)) {
    se050_wipe(crypt, sizeof(crypt));
    se050_scp03_fail(s);
    return SE050_ERR_SCP03_AUTH;
  }

  /* E: EXTERNAL AUTHENTICATE with the host cryptogram */
  derive(&s->s_mac, DD_HOST, 0x0040, context, crypt);
  cmd[0] = 0x80 | CLA_SM;
  cmd[1] = 0x82;
  cmd[2] = SECURITY_LEVEL;
  cmd[3] = 0x00;
  cmd[4] = 0x10;
  memcpy(cmd + 5, crypt, 8);
  memset(s->mcv, 0, sizeof(s->mcv));
  se050_cmac_init(&c, &s->s_mac);
  se050_cmac_update(&c, s->mcv, 16);
  se050_cmac_update(&c, cmd, 13);
  se050_cmac_final(&c, mac);
  memcpy(s->mcv, mac, 16);
  memcpy(cmd + 13, mac, 8);
  se050_wipe(mac, sizeof(mac));
  se050_wipe(crypt, sizeof(crypt));
  se050_wipe(context, sizeof(context));
  r = se050_t1_exchange(t, cmd, 21, rsp, sizeof(rsp), &len, true);
  if (r == SE050_T1_OK && len < 2) r = SE050_ERR_FORMAT;
  if (r == SE050_T1_OK) {
    *sw = (uint16_t) (rsp[len - 2] << 8 | rsp[len - 1]);
    if (*sw != SE050_SW_OK)
      r = SE050_ERR_SW;
    else if (len != 2)
      r = SE050_ERR_FORMAT;
  }
  if (r != SE050_T1_OK) {
    se050_scp03_fail(s);
    return r;
  }
  memset(s->counter, 0, sizeof(s->counter));
  s->open = true;
  return SE050_T1_OK;
}

static void step(uint8_t counter[16]) {
  int i;

  for (i = 15; i >= 0; i--)
    if (++counter[i] != 0) break;
}

/* F: the forms se050_apdu.c writes in the clear (see the top of
 * se050_apdu.c): header and a single 00 (no data); header, Lc and data;
 * header, 00, two bytes of Lc, data and 00 00 (an extended Le). */
static int parse_plain(const uint8_t *cmd, size_t len, const uint8_t **data, size_t *dlen, bool *le) {
  if (len == 5 && cmd[4] == 0x00) {
    *data = NULL;
    *dlen = 0;
    *le = false;
    return SE050_T1_OK;
  }
  if (len >= 6 && cmd[4] != 0x00 && len == 5 + (size_t) cmd[4]) {
    *data = cmd + 5;
    *dlen = cmd[4];
    *le = false;
    return SE050_T1_OK;
  }
  if (len >= 10 && cmd[4] == 0x00) {
    size_t n = (size_t) cmd[5] << 8 | cmd[6];

    if (n > 0 && len == 7 + n + 2 && cmd[len - 2] == 0x00 && cmd[len - 1] == 0x00) {
      *data = cmd + 7;
      *dlen = n;
      *le = true;
      return SE050_T1_OK;
    }
  }
  return SE050_T1_ERR_ARG;
}

/* AES-CBC in place over n bytes, a multiple of 16. */
static void cbc_encrypt(const struct se050_aes *k, const uint8_t icv[16], uint8_t *d, size_t n) {
  const uint8_t *prev = icv;
  size_t b, j;

  for (b = 0; b < n; b += 16) {
    for (j = 0; j < 16; j++) d[b + j] ^= prev[j];
    se050_aes_encrypt(k, d + b, d + b);
    prev = d + b;
  }
}

static void cbc_decrypt(const struct se050_aes *k, const uint8_t icv[16], uint8_t *d, size_t n) {
  uint8_t prev[16], cur[16];
  size_t b, j;

  memcpy(prev, icv, 16);
  for (b = 0; b < n; b += 16) {
    memcpy(cur, d + b, 16);
    se050_aes_decrypt(k, cur, d + b);
    for (j = 0; j < 16; j++) d[b + j] ^= prev[j];
    memcpy(prev, cur, 16);
  }
  se050_wipe(prev, sizeof(prev));
  se050_wipe(cur, sizeof(cur));
}

/* The length without the padding (80h and up to 15 bytes 00, in the last
 * block of n bytes), or SIZE_MAX if there is none; then d is wiped. */
static size_t unpad(uint8_t *d, size_t n) {
  size_t end = n;

  while (end > n - 16 && d[end - 1] == 0x00) end--;
  if (end == n - 16 || d[end - 1] != 0x80) {
    se050_wipe(d, n);
    return SIZE_MAX;
  }
  return end - 1;
}

int se050_scp03_wrap(struct se050_scp03 *s, const uint8_t *cmd, size_t len, uint8_t *wire, size_t cap,
                     size_t *wire_len) {
  const uint8_t *data;
  uint8_t icv[16];
  size_t dlen, elen, lc, i = 0;
  bool le;
  struct se050_cmac c;
  uint8_t mac[16];
  int r;

  *wire_len = 0;
  if (!s->open) return SE050_ERR_SCP03_CLOSED;
  r = parse_plain(cmd, len, &data, &dlen, &le);
  if (r != SE050_T1_OK) return r;
  elen = dlen ? (dlen / 16 + 1) * 16 : 0;
  lc = elen + 8;
  if (4 + (lc < 0xFF && !le ? 1 : 3) + lc + (le ? 2 : 0) > (cap < SE050_T1_INF_MAX ? cap : SE050_T1_INF_MAX))
    return SE050_T1_ERR_UNSUPPORTED;

  /* G: the step before the command */
  if (s->every_command || dlen) step(s->counter);
  wire[i++] = (uint8_t) (cmd[0] | CLA_SM);
  wire[i++] = cmd[1];
  wire[i++] = cmd[2];
  wire[i++] = cmd[3];
  if (lc < 0xFF && !le) {
    wire[i++] = (uint8_t) lc;
  } else {
    wire[i++] = 0x00;
    wire[i++] = (uint8_t) (lc >> 8);
    wire[i++] = (uint8_t) lc;
  }
  if (dlen) {
    memcpy(wire + i, data, dlen);
    wire[i + dlen] = 0x80;
    memset(wire + i + dlen + 1, 0, elen - dlen - 1);
    se050_aes_encrypt(&s->s_enc, s->counter, icv);
    cbc_encrypt(&s->s_enc, icv, wire + i, elen);
    se050_wipe(icv, sizeof(icv));
    i += elen;
  }
  se050_cmac_init(&c, &s->s_mac);
  se050_cmac_update(&c, s->mcv, 16);
  se050_cmac_update(&c, wire, i);
  se050_cmac_final(&c, mac);
  memcpy(s->mcv, mac, 16);
  memcpy(wire + i, mac, 8);
  se050_wipe(mac, sizeof(mac));
  i += 8;
  if (le) {
    wire[i++] = 0x00;
    wire[i++] = 0x00;
  }
  *wire_len = i;
  return SE050_T1_OK;
}

int se050_scp03_unwrap(struct se050_scp03 *s, uint8_t *buf, size_t *len) {
  struct se050_cmac c;
  uint8_t mac[16], icv[16];
  size_t n = *len, dlen;
  uint8_t sw1, sw2;

  if (!s->open) return SE050_ERR_SCP03_CLOSED;
  if (n < 2) goto bad_form;
  sw1 = buf[n - 2];
  sw2 = buf[n - 1];
  if (!(sw1 == 0x90 && sw2 == 0x00)) {
    if (n != 2) goto bad_form;
    return SE050_T1_OK; /* in the clear, as it came (F) */
  }
  if (n < 10) goto bad_mac;
  dlen = n - 10;
  se050_cmac_init(&c, &s->s_rmac);
  se050_cmac_update(&c, s->mcv, 16);
  se050_cmac_update(&c, buf, dlen);
  se050_cmac_update(&c, buf + n - 2, 2);
  se050_cmac_final(&c, mac);
  if (se050_ct_differ(mac, buf + dlen, 8)) {
    se050_wipe(mac, sizeof(mac));
    goto bad_mac;
  }
  se050_wipe(mac, sizeof(mac));
  if (dlen) {
    if (dlen % 16) goto bad_mac;
    memcpy(icv, s->counter, 16);
    icv[0] = 0x80;
    se050_aes_encrypt(&s->s_enc, icv, icv);
    cbc_decrypt(&s->s_enc, icv, buf, dlen);
    se050_wipe(icv, sizeof(icv));
    dlen = unpad(buf, dlen);
    if (dlen == SIZE_MAX) goto bad_mac;
  }
  buf[dlen] = sw1;
  buf[dlen + 1] = sw2;
  *len = dlen + 2;
  return SE050_T1_OK;

bad_form:
  se050_scp03_fail(s);
  return SE050_ERR_FORMAT;
bad_mac:
  se050_scp03_fail(s);
  return SE050_ERR_SCP03_MAC;
}
