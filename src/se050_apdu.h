/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The commands of this library that only read, on top of the
 * transport in se050_t1.h. All twelve only read:
 *
 *   SELECT of the IoT applet   00 A4 04 00 10 <the applet's AID, 16 bytes> 00
 *   GetVersion                 80 04 00 20 00
 *   GetRandom of n bytes       80 04 00 49 00 00 04 41 02 <n, 2 bytes> 00 00
 *   ReadECCurveList            80 02 0B 25 00
 *   GetFreeMemory              80 04 00 22 03 41 01 <type: 01, 02 or 03>
 *   ReadIDList                 80 02 00 25 00 00 07 41 02 <offset, 2 bytes> 42 01 FF 00 00
 *   CheckObjectExists          80 04 00 27 06 41 04 <identifier, 4 bytes>
 *   ReadAttributes             80 02 00 3B 06 41 04 <identifier, 4 bytes>
 *   ReadObject, whole object   80 02 00 00 00 00 06 41 04 <identifier, 4 bytes> 00 00
 *   ReadType                   80 02 00 26 06 41 04 <identifier, 4 bytes>
 *   ReadSize                   80 02 00 07 06 41 04 <identifier, 4 bytes>
 *   GetTimestamp               80 04 00 3D 00
 *
 * Only the fields shown in angle brackets vary; CLA, INS, P1, P2 and the
 * lengths are constants in se050_apdu.c. CheckObjectExists has P2 27h:
 * under the same INS 04h, 28h is DeleteObject and 2Ah DeleteAll, and
 * nothing in this file sends either. (DeleteObject is sent only by
 * se050_delete_object of se050_p256.h; DeleteAll by nothing.)
 *
 * The bytes, and where each comes from (two public implementations, and
 * what the chip answered), are in se050_apdu.c and in docs/se050.md.
 * Nothing here creates, changes or deletes anything on the chip, opens a
 * session or authenticates; commands that do are kept out of this file on
 * purpose (se050_p256.h, se050_scp03.h), so that an application that calls
 * only these cannot change the chip.
 *
 * When a Platform SCP03 channel is attached to the transport
 * (se050_scp03.h), every command here but SELECT goes through it, and
 * SELECT is refused (SE050_T1_ERR_ARG): selecting again would end the
 * channel on the chip. Built with SE050_NO_SCP03 defined, this file
 * leaves the channel out and needs neither se050_scp03.c nor
 * se050_aes.c; t->scp03 must then stay NULL.
 *
 * The answer buffer is the caller's: give one with se050_set_buffer after
 * se050_t1_init and before the first command. The library keeps no state
 * outside struct se050_t1 and that buffer, so two chips each have their
 * own; one chip's calls are still not reentrant, as the transport is not.
 * Every command zeroes the buffer before it returns, once the result has
 * been copied to where the caller asked (random bytes do not stay behind
 * in it); only after SE050_ERR_FORMAT is the answer kept, for
 * se050_last_answer.
 */
#ifndef SE050_APDU_H
#define SE050_APDU_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "se050_t1.h"

#define SE050_SW_OK 0x9000
#define SE050_RANDOM_MAX 128 /* this code's limit per command; the answer then fits one block */
#define SE050_RSP_MAX 1024   /* an answer of this size, status word included, fits a buffer of SE050_BUFFER_SIZE */
/* The size of answer buffer that takes every answer of SE050_RSP_MAX
 * bytes, in the clear and through a Platform SCP03 channel, where an
 * answer is up to 24 bytes longer on the wire (SE050_SCP03_OVERHEAD). */
#define SE050_BUFFER_SIZE (SE050_RSP_MAX + 24)

/* Values in the answers, as [P&T] se05x_enums.h and [NK] have them; see
 * se050_apdu.c. */
#define SE050_MEM_PERSISTENT         0x01
#define SE050_MEM_TRANSIENT_RESET    0x02
#define SE050_MEM_TRANSIENT_DESELECT 0x03
#define SE050_RESULT_SUCCESS 0x01 /* CheckObjectExists: the object exists */
#define SE050_RESULT_FAILURE 0x02 /* ... it does not */
#define SE050_NO_MORE 0x01        /* ReadIDList: the list is complete */
#define SE050_MORE    0x02        /* ... more identifiers follow */
#define SE050_NOT_SET 0x01        /* SetIndicator, as in ReadECCurveList */
#define SE050_SET     0x02

enum {
  /* in addition to the SE050_T1_ERR_* codes */
  SE050_ERR_SW = -20,     /* the chip answered with a status word other than 9000; see *sw */
  SE050_ERR_FORMAT = -21, /* an answer that does not have the expected form */
  /* Platform SCP03 (se050_scp03.h) */
  SE050_ERR_SCP03_AUTH = -22,   /* the card cryptogram did not verify: wrong keys, or not the chip */
  SE050_ERR_SCP03_MAC = -23,    /* an answer's MAC or padding did not verify; the channel is closed */
  SE050_ERR_SCP03_CLOSED = -24, /* the channel was closed by an earlier failure; nothing was sent */
};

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

/* Give the commands their answer buffer: cap bytes at buf, the caller's,
 * which must stay valid for as long as commands are sent on t. Call it
 * after se050_t1_init (which clears it) and before the first command or
 * se050_scp03_open; a command without a buffer is SE050_T1_ERR_ARG and
 * sends nothing. SE050_BUFFER_SIZE bytes take every answer. A smaller
 * buffer is allowed, for an image that sends only commands with short
 * answers (GetRandom of n bytes answers n + 6 bytes in the clear, at most
 * n + 30 on the wire in a channel): an answer that does not fit is
 * SE050_T1_ERR_OVERFLOW. May be called again with another buffer between
 * commands; the old one is not zeroed by that. */
void se050_set_buffer(struct se050_t1 *t, uint8_t *buf, size_t cap);

/* The exact command bytes, for reports and tests. */
extern const uint8_t se050_cmd_select[22];
extern const uint8_t se050_cmd_get_version[5];
extern const uint8_t se050_cmd_read_ec_curve_list[5];
extern const uint8_t se050_cmd_get_timestamp[5];
/* GetFreeMemory, one per memory type: [SE050_MEM_PERSISTENT - 1] and so on. */
extern const uint8_t se050_cmd_get_free_memory[3][8];

/* SELECT the IoT applet. The answer's data (before the status word) goes to
 * data; NXP's middleware reads it as the applet's version. *sw is the status word, or
 * 0 if none came. Refused with SE050_T1_ERR_ARG, nothing sent, while an
 * SCP03 channel is attached (se050_scp03_open selects by itself). */
int se050_select(struct se050_t1 *t, uint8_t *data, size_t cap, size_t *len, uint16_t *sw);

/* GetVersion: the contents of TLV tag 41h of the answer go to data. */
int se050_get_version(struct se050_t1 *t, uint8_t *data, size_t cap, size_t *len, uint16_t *sw);

/* GetRandom: exactly n bytes (1 to SE050_RANDOM_MAX) to out, or an error. */
int se050_get_random(struct se050_t1 *t, uint8_t *out, size_t n, uint16_t *sw);

/* ReadECCurveList: the contents of tag 41h to data, one SetIndicator byte
 * per curve, for the curve identifiers from 01h up, in order (se050_apdu.c). */
int se050_read_ec_curve_list(struct se050_t1 *t, uint8_t *data, size_t cap, size_t *len, uint16_t *sw);

/* GetFreeMemory of one memory type (SE050_MEM_*; anything else is
 * SE050_T1_ERR_ARG and nothing is sent). The answer's tag 41h holds two
 * bytes on the SE050, four on the SE052 ([P&T]), and two bytes of 7FFFh
 * are taken as a cap, 32768 or more (se050_apdu.c); both lengths are taken. That
 * two-byte 7FFFh gives *bytes 32768 and *or_more true; any other answer,
 * four bytes of 00007FFFh included, is exact and *or_more false. */
int se050_get_free_memory(struct se050_t1 *t, uint8_t type, uint32_t *bytes, bool *or_more, uint16_t *sw);

/* ReadIDList of all types (filter FFh) from offset, one command. The
 * identifiers of tag 42h go to ids (at most cap of them; more is
 * SE050_T1_ERR_OVERFLOW), their number to *n, the byte of tag 41h to *more
 * as the chip sent it (SE050_MORE, SE050_NO_MORE, or something else, which
 * the caller must not take for either). The caller asks again with offset
 * equal to the number of identifiers so far. */
int se050_read_id_list(struct se050_t1 *t, uint16_t offset, uint32_t *ids, size_t cap, size_t *n, uint8_t *more,
                       uint16_t *sw);

/* CheckObjectExists: the byte of tag 41h to *result as the chip sent it
 * (SE050_RESULT_SUCCESS: exists; SE050_RESULT_FAILURE: does not). */
int se050_check_object_exists(struct se050_t1 *t, uint32_t id, uint8_t *result, uint16_t *sw);

/* ReadAttributes: the contents of tag 43h, the object's attributes, to
 * data. [P&T] reads tag 43h for applet 7.2
 * and later, 42h before; [NK] reads 42h. Only 43h is taken here. */
int se050_read_attributes(struct se050_t1 *t, uint32_t id, uint8_t *data, size_t cap, size_t *len, uint16_t *sw);

/* The attributes: the first 14 bytes as [NK] ObjectAttributes reads them,
 * then the policy, then origin and version in the last five bytes. Seen on
 * a part: 19 bytes without a policy, and 28 with a policy set of nine, as
 * it was sent. Keep the raw bytes alongside. */
struct se050_attributes {
  uint32_t id;
  uint8_t type;         /* object type (class); [NK] SecureObjectType */
  uint8_t auth;         /* authentication indicator, a SetIndicator: SE050_SET for an authentication object */
  uint16_t field2;      /* authentication attempts counter ([NK]); other objects may use it otherwise */
  uint32_t owner;       /* authentication object identifier ([NK]) */
  uint16_t field4;      /* maximum authentication attempts ([NK]); likewise */
  const uint8_t *policy; /* the policy set, as stored; may be empty */
  size_t policy_len;
  uint8_t origin;       /* 01 external, 02 internal, 03 provisioned by NXP ([NK] ORIGIN_*) */
  uint32_t version;
};

/* Split attribute bytes into those fields: 14 fixed bytes, the policy,
 * then origin and version (5 bytes). SE050_ERR_FORMAT if shorter than 19.
 * The policy is not checked. */
int se050_parse_attributes(const uint8_t *a, size_t len, struct se050_attributes *out);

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

/* The commands that take a value, into cmd. The value goes into the
 * payload only; the rest of the bytes are the constants listed above. */
void se050_cmd_get_random(size_t n, uint8_t cmd[13]);
void se050_cmd_read_id_list(uint16_t offset, uint8_t cmd[16]);
void se050_cmd_check_object_exists(uint32_t id, uint8_t cmd[11]);
void se050_cmd_read_attributes(uint32_t id, uint8_t cmd[11]);
void se050_cmd_read_object(uint32_t id, uint8_t cmd[15]);
void se050_cmd_read_type(uint32_t id, uint8_t cmd[11]);
void se050_cmd_read_size(uint32_t id, uint8_t cmd[11]);

/* After a command returned SE050_ERR_FORMAT: the data of its answer
 * (without its status word; in a channel, decrypted), as it came, for a
 * report. It is in the caller's buffer, kept until the next command on t
 * or se050_forget_answer. After any other result the buffer has been
 * zeroed and *len is 0. NULL, and *len 0, without a transport or a
 * buffer. */
const uint8_t *se050_last_answer(const struct se050_t1 *t, size_t *len);

/* Zero the answer buffer now, all of it. */
void se050_forget_answer(struct se050_t1 *t);

const char *se050_strerror(int err);

#endif
