/* SPDX-License-Identifier: Apache-2.0 */
/*
 * UNVERIFIED commands: written from the sources and tested against the
 * model (test/fake_se050.c) only. NONE OF THEM HAS RUN ON A PART. The
 * model is written from the same sources as this code, so the tests show
 * that the code does what it intends, not that the chip agrees.
 * CONTRIBUTING.md, "Verified and unverified", has the rules, and
 * docs/status.md a row for each command with what is still to be seen.
 *
 * They are out of the default build: this header refuses to compile, and
 * se050_unverified.c compiles to nothing, unless SE050_UNVERIFIED is
 * defined (CMake: PICO_SE050_UNVERIFIED=ON, which also adds the file).
 *
 * All four commands here only read:
 *
 *   ReadObject, the whole object   80 02 00 00 00 00 06 41 04 <identifier, 4 bytes> 00 00
 *   ReadType                       80 02 00 26 06 41 04 <identifier, 4 bytes>
 *   ReadSize                       80 02 00 07 06 41 04 <identifier, 4 bytes>
 *   GetTimestamp                   80 04 00 3D 00
 *
 * Only the identifier varies. The bytes and their sources are in
 * se050_unverified.c and docs/se050.md, "Unverified commands".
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
#error "se050_unverified.h: these commands have not run on a part. Define SE050_UNVERIFIED (CMake: PICO_SE050_UNVERIFIED=ON) to build them; see docs/status.md."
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

/* ReadSize: the object's size in bytes. [P&T] reads tag 41h as two bytes,
 * [NK] as eight; two, four and eight are taken, big-endian. */
int se050_read_size(struct se050_t1 *t, uint32_t id, uint64_t *size, uint16_t *sw);

/* GetTimestamp: the SE050_TIMESTAMP_LEN bytes of tag 41h to ts, as they
 * came. Neither source says what the bytes mean; they are not interpreted. */
int se050_get_timestamp(struct se050_t1 *t, uint8_t ts[SE050_TIMESTAMP_LEN], uint16_t *sw);

#endif
