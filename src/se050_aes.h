/* SPDX-License-Identifier: Apache-2.0 */
/*
 * AES-128 (FIPS 197) and AES-CMAC (NIST SP 800-38B, RFC 4493), as much as
 * SCP03 (se050_scp03.h) needs: one block encrypted or decrypted, and a
 * CMAC over data given in pieces. No heap, no tables that depend on the
 * key, and no lookup whose address depends on a secret: each S-box byte
 * is found by reading the whole table (see se050_aes.c). That makes it
 * slow, about 40 000 table reads a block, which SCP03's short commands
 * can afford.
 *
 * Tested against the vectors of FIPS 197 (appendix C.1), NIST SP 800-38A
 * (F.1.1) and RFC 4493 (section 4) in test/test_se050.c.
 */
#ifndef SE050_AES_H
#define SE050_AES_H

#include <stddef.h>
#include <stdint.h>

struct se050_aes {
  uint8_t rk[176]; /* the round keys */
};

struct se050_cmac {
  const struct se050_aes *k;
  uint8_t x[16];   /* the chaining value */
  uint8_t buf[16]; /* the last block, held back until it is known whether it is the last */
  size_t n;        /* bytes in buf */
};

void se050_aes_init(struct se050_aes *k, const uint8_t key[16]);
void se050_aes_encrypt(const struct se050_aes *k, const uint8_t in[16], uint8_t out[16]);
void se050_aes_decrypt(const struct se050_aes *k, const uint8_t in[16], uint8_t out[16]);

void se050_cmac_init(struct se050_cmac *c, const struct se050_aes *k);
void se050_cmac_update(struct se050_cmac *c, const uint8_t *d, size_t len);
/* The whole 16-byte tag; the context is wiped. */
void se050_cmac_final(struct se050_cmac *c, uint8_t tag[16]);

/* Overwrite n bytes with zeros in a way the compiler keeps. */
void se050_wipe(void *p, size_t n);

/* 0 if the n bytes of a and b are equal, otherwise not 0; the time taken
 * does not depend on where they differ. */
int se050_ct_differ(const uint8_t *a, const uint8_t *b, size_t n);

#endif
