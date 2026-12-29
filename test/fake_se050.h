/* SPDX-License-Identifier: Apache-2.0 */
/*
 * A model of the SE050's end of T=1 over I2C, for tests on the development
 * machine. It answers through i2c_bus.h as the transport expects the chip
 * to (se050_t1.c, items A to L), from the same sources, so it shows that
 * the transport does what it intends, not that the intention matches the
 * chip. It is written separately from se050_t1.c and shares only
 * se050_t1_crc, which the tests check against fixed values first.
 *
 * It knows SELECT of the IoT applet, GetVersion, GetRandom,
 * ReadECCurveList, GetFreeMemory, ReadIDList, CheckObjectExists and
 * ReadAttributes, the same in a Platform SCP03 channel, and the two
 * commands that open the channel, with a list of objects the test sets, and answers 6D00
 * to anything else (and counts it, in unknown_apdus and as forbidden).
 * Faults are switched on by the test. What the chip answers where the
 * sources say nothing (ReadAttributes of an object that is not there) is
 * this model's choice and marked so in fake_se050.c.
 *
 * It also keeps the rule about what may be sent to the real chip
 * (se050_apdu.h): every block written to it, acknowledged or not, is
 * compared with the list of blocks that are allowed, and one that is not
 * on it is counted in `forbidden`. The tests fail if that is ever not 0.
 * A register transfer (read_reg, write_reg) is counted too, whatever it
 * carries: the transport has no use for one.
 * Allowed: the S requests RESYNCH, GET ATR and interface soft reset with no
 * information field; the answer to a waiting time extension with one byte;
 * R-blocks with no information field; I-blocks without the M bit that carry
 * exactly one of: SELECT of the IoT applet, GetVersion, GetRandom of 1 to
 * 128 bytes, ReadECCurveList, GetFreeMemory of type 01, 02 or 03,
 * ReadIDList of any offset with filter FFh, CheckObjectExists,
 * ReadAttributes, ReadObject of a whole object, ReadType or ReadSize of
 * any identifier, or GetTimestamp, each with the bytes of se050_apdu.h
 * and nothing else; INITIALIZE UPDATE (80 50 <any key version> 00 08 and
 * 8 bytes) and EXTERNAL AUTHENTICATE (84 82 33 00 10 and 16 bytes); and,
 * while the channel is up, a command in it whose MAC verifies and whose
 * content in the clear is one of the commands above other than SELECT. The key commands of se050_p256.h, which change the
 * chip or use a key on it, are on the list only while the test sets
 * `key_cmds`, so that a test of anything else fails if one is sent:
 * WriteECKey generating a P-256 pair and DeleteSecureObject, both only for
 * an identifier from 00000001h to 7BFFFFFFh, and ECDSASign, ECDSAVerify
 * and ECDH with the bytes of se050_p256.h. The list is written here again,
 * byte by byte, not taken from se050_apdu.c or se050_p256.c. DeleteAll
 * (80 04 00 2A) is on no list. The command of
 * se050_unverified.h, WriteECKey generating a pair with a policy set, is on
 * the list only while the test sets `unverified`, as an application gets it
 * only by defining SE050_UNVERIFIED; and then only with a set in which all
 * other users (00000000h) may delete the object and no rule is REQUIRE_SM,
 * REQUIRE_PCR_VALUE or FORBID_ALL. The model keeps the set and answers 6986
 * to what it does not allow. The sessions of se050_unverified.h are on the
 * list only while the test sets `unverified` too, written here again byte
 * by byte: WriteUserID for an identifier from 00000001h to 7BFFFFFFh with
 * a value of 4 to 16 bytes, ONLY WITH THE POLICY "all other users may
 * delete" (11 09 08 00000000 00040000) and with no maximum of attempts;
 * CreateSession for an identifier in the same range; and ProcessSessionCmd
 * carrying VerifySessionUserID, CloseSession, or one of the commands above
 * that may be sent, other than SELECT, the commands of the channel,
 * WriteUserID, CreateSession and ProcessSessionCmd itself. The model keeps
 * UserIDs and up to two sessions, and in a session applies the rule a
 * policy set has for the session's UserID, if it has one. A test that
 * sends another command on purpose sets any_apdu.
 */
#ifndef FAKE_SE050_H
#define FAKE_SE050_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "i2c_bus.h"
#include "se050_aes.h"

#define FAKE_SE050_LOG 64
#define FAKE_SE050_OBJECTS 300
#define FAKE_SE050_KEYS 8
#define FAKE_SE050_USERIDS 4
#define FAKE_SE050_SESSIONS 2

struct fake_se050 {
  /* behaviour the test chooses */
  bool absent;               /* nothing acknowledges, ever */
  bool mute;                 /* takes every write, never has an answer */
  unsigned busy_polls;       /* reads refused after each block written to it, before the answer */
  unsigned write_nacks;      /* writes refused before one is taken */
  unsigned corrupt_out;      /* the next n blocks it sends have a wrong CRC */
  unsigned corrupt_in;       /* the next n blocks it receives are taken as damaged */
  unsigned wtx;              /* WTX requests before each answer to an I-block */
  uint8_t wtx_mult;
  unsigned wrong_seq;        /* the next n I-blocks it sends, resends included, carry the wrong N(S) */
  unsigned truncate_out;     /* the next n blocks it sends end 2 bytes short (the read fails) */
  bool bad_nad_once;         /* the next block it sends starts with 0x00 */
  bool bad_nad_crc_ok;       /* ... and its CRC is computed over that 0x00 */
  bool wrong_s_response;     /* answers RESYNCH, GET ATR and soft reset with S(IFS response) */
  bool long_tlv;             /* TLV lengths always as 82h and two bytes, as the chip did on 2026-12-12 */
  size_t chunk;              /* the most information per I-block it sends (0: 254) */
  bool refuse_get_atr;       /* answers GET ATR with an R-block, as if it did not know it */
  uint8_t version[7];        /* what SELECT and GetVersion report */
  uint8_t random_byte;       /* GetRandom answers with this byte counting up */
  uint16_t sw_override;      /* if not 0: the status word of every answer, with no data */
  bool oversize;             /* GetRandom answers 200 bytes more than asked */
  bool any_apdu;             /* the test sends commands of its own: do not count them as forbidden */
  unsigned r_instead;        /* the next n I-blocks are answered with an R-block and not taken: r_instead_pcb */
  uint8_t r_instead_pcb;     /* that R-block's PCB, and r_instead_len bytes of information after it */
  uint8_t r_instead_len;
  uint8_t wtx_len;           /* length of the WTX request's information field, if not 1 */
  unsigned wtx_on_s;         /* WTX requests before the answer to each S request */
  bool corrupt_each;         /* every new block it sends is damaged the first time, whole on the resend */
  unsigned corrupt_in_nth;   /* if not 0: the nth block it receives from now is taken as damaged, once */
  uint8_t s_r_len;           /* with refuse_get_atr: that R-block carries this many bytes of information */
  const uint8_t *raw_answer; /* if set: the whole answer to the next command, as given, status word and all */
  size_t raw_answer_len;
  unsigned raw_at;           /* if not 0: raw_answer is for the command with this number (apdus), not the next */
  uint32_t ids[FAKE_SE050_OBJECTS]; /* the objects it holds, in the order ReadIDList gives them */
  unsigned nids;
  unsigned idlist_page;      /* identifiers per ReadIDList answer (0: all that are left) */
  uint8_t more_value;        /* if not 0: the MoreIndicator of every ReadIDList answer */
  uint8_t curves[17];        /* ReadECCurveList: one SetIndicator per curve 01h to 11h */
  uint16_t free_mem[3];      /* GetFreeMemory, per type */
  bool free_mem_4;           /* ... answered with four bytes, as [P&T] reads for some applet versions */
  uint8_t attr_tag;          /* the tag of the ReadAttributes answer (0: 43h) */
  uint32_t sw_id;            /* if sw_id_sw is not 0: commands about this identifier get that status word */
  uint16_t sw_id_sw;
  /* ReadObject, ReadType, ReadSize and GetTimestamp. What the model
   * answers is written from the same sources as the code, and its choices
   * where they say nothing are marked in fake_se050.c. */
  bool key_cmds;             /* the test runs the key commands: they may be sent (see above) */
  bool unverified;           /* the test runs the command of se050_unverified.h: it may be sent (see above) */
  uint32_t obj_id;           /* one object with contents, if obj_data is set: it must be among ids */
  const uint8_t *obj_data;   /* ... what ReadObject answers for it */
  size_t obj_len;            /* ... and its length, which ReadSize answers */
  uint8_t obj_type;          /* ... its type for ReadType (0: 0Bh, a binary file) */
  uint8_t obj_transient;     /* ... and its TransientIndicator (0: 01h, persistent) */
  uint8_t unique_id[18];     /* ReadObject of 7FFF0206h */
  uint8_t unique_id_len;     /* if not 0: that answer's length, not 18 */
  uint8_t timestamp[12];     /* GetTimestamp */
  uint8_t timestamp_len;     /* if not 0: that answer's length, not 12 */
  uint8_t size_len;          /* bytes in ReadSize's answer (0: 2, as [P&T] reads; [NK] reads 8) */
  bool type_no_42;           /* ReadType answers without tag 42h */
  /* The key commands (se050_p256.h). The model does no elliptic curve
   * arithmetic: its public keys, signatures and shared secrets are made
   * up from the identifier, the digest and the other key, the same way
   * each time, so that a test can tell them apart and ECDSAVerify can say
   * whether a signature is the one ECDSASign gave. */
  uint32_t keys[FAKE_SE050_KEYS]; /* the key pairs generated, also among ids */
  uint8_t key_gen[FAKE_SE050_KEYS]; /* how many times each was generated: a new pair differs */
  uint8_t key_policy[FAKE_SE050_KEYS][36]; /* the policy set each was made with, as sent */
  uint8_t key_policy_len[FAKE_SE050_KEYS]; /* ... and its length; 0: none, the default policy */
  unsigned nkeys;
  uint8_t sig_len;           /* if not 0: ECDSASign answers a signature of this many bytes, not 70 */
  uint8_t secret_len;        /* if not 0: ECDH answers a secret of this many bytes, not 32 */
  uint8_t pub_first;         /* if not 0: the first byte of a public key ReadObject gives, not 04h */
  bool extra_data;           /* WriteECKey and DeleteSecureObject answer with a TLV before the status word */
  /* Sessions opened with a UserID (se050_unverified.h). The model's
   * choices where the sources say nothing are marked in fake_se050.c. */
  uint32_t userids[FAKE_SE050_USERIDS];          /* the UserIDs written, also among ids */
  uint8_t userid_value[FAKE_SE050_USERIDS][16];  /* ... their values */
  uint8_t userid_len[FAKE_SE050_USERIDS];
  unsigned nuserids;
  struct {
    uint8_t id[8];
    uint32_t user;
    uint8_t state;           /* 0: free; 1: created, the value not shown yet; 2: open */
  } sessions[FAKE_SE050_SESSIONS];
  uint8_t session_id_len;    /* if not 0: CreateSession answers an identifier of this many bytes, not 8 */
  bool session_extra_data;   /* VerifySessionUserID and CloseSession answer with a TLV before the status word */
  unsigned mute_after;       /* if not 0: after taking this many commands it goes mute */
  uint32_t hold_cmd_ms;      /* after an I-block, no block can be read before this many ms of delays */
  uint32_t hold_wtx_ms;      /* after a WTX answer, likewise: the chip's processing time */
  unsigned corrupt_answer;   /* the I-block of each answer is sent damaged this many times, resends included */
  unsigned corrupt_answer_at; /* if not 0: corrupt_answer applies to the answer of this command (apdus) only */
  unsigned corrupt_r;        /* the next n R-blocks it makes (not resends) are sent damaged */
  unsigned mute_before;      /* if not 0: the command with this number (apdus) is not run; the chip goes mute
                              * (a power cut as the command arrives) */
  /* An extension for commands beyond those above (an application's own model of further commands):
   * ext is asked first about every command; if it returns true it has
   * answered (data to p, *len, *sw), and a command it answers gets
   * wtx_ext WTX requests before its answer, in addition to wtx. ext_allowed
   * says whether an I-block's APDU may be sent to the real chip beyond the
   * read-only list; NULL: nothing more is allowed. */
  bool (*ext)(void *ctx, const uint8_t *c, size_t len, uint8_t *p, size_t *plen, uint16_t *sw);
  bool (*ext_allowed)(void *ctx, const uint8_t *c, size_t len);
  void *ext_ctx;
  unsigned wtx_ext;
  uint32_t hold_ext_ms;      /* like hold_cmd_ms, for the commands ext answers (the chip's processing time) */
  /* Platform SCP03, the chip's end (se050_scp03.c, items A to G). Written
   * apart from se050_scp03.c; it shares only se050_aes.c, which the tests
   * check against the published vectors first. Its key information
   * (kvn, 03, 00) and 31-byte answer are as an SE050E2 answered
   * (2026-12-19); its key diversification data, card challenges, and 6982
   * for a command whose MAC does not verify are its own choices. */
  uint8_t scp_enc[16], scp_mac[16]; /* the static keys; those of test/scp03_vectors.py after init */
  uint8_t scp_kvn;                  /* their key version, 0Bh after init */
  uint8_t scp_card_challenge[8];    /* the next card challenge; its last byte counts up after each use */
  bool scp_seq;                     /* INITIALIZE UPDATE answers with a sequence counter too (34 bytes with the status word) */
  bool scp_bad_cryptogram;          /* ... with a card cryptogram that does not verify */
  uint8_t scp_info_kvn, scp_info_id; /* if not 0: the key version and SCP identifier its key information names */
  bool scp_info_i_set;              /* if set: its key information names scp_info_i as the i parameter, not 00h */
  uint8_t scp_info_i;
  uint16_t scp_auth_sw;             /* if not 0: EXTERNAL AUTHENTICATE is answered with this and fails */
  unsigned scp_bad_rmac;            /* the next n answers in the channel carry a wrong R-MAC */
  bool scp_bad_pad;                 /* answers in the channel have their data padded wrongly, under a good R-MAC */

  /* what happened */
  unsigned writes, reads, nacked_reads, nacked_writes;
  unsigned blocks_in, crc_errors_in;
  unsigned wtx_sent, wtx_answers, wtx_bad_answers;
  unsigned resent, i_blocks_in, r_blocks_in, s_blocks_in;
  unsigned soft_resets_in;         /* S(interface soft reset) requests taken */
  uint32_t wtx_answer_ms[64];      /* fake.ms at each WTX answer taken */
  uint32_t ready_ms;               /* fake.ms when the last block it sent became readable */
  unsigned apdus;
  unsigned unknown_apdus;          /* commands it does not know, answered 6D00 */
  unsigned curve_cmds, mem_cmds, idlist_cmds, exist_cmds, attr_cmds;
  unsigned object_cmds, type_cmds, size_cmds, time_cmds; /* those commands taken */
  unsigned gen_cmds, sign_cmds, verify_cmds, ecdh_cmds, delete_cmds;
  unsigned policy_cmds;            /* WriteECKey with a policy set taken */
  unsigned userid_cmds;            /* WriteUserID taken */
  unsigned session_create_cmds;    /* CreateSession taken */
  unsigned session_verify_cmds;    /* VerifySessionUserID taken */
  unsigned session_close_cmds;     /* CloseSession taken */
  unsigned session_cmds;           /* ProcessSessionCmd taken, whatever it carried */
  unsigned session_run;            /* ... of them, commands run in an open session (not verify, not close) */
  unsigned sessions_made;          /* counts up: the next session identifier is made from it */
  unsigned forbidden;              /* blocks written to it that are not on the list of allowed ones */
  uint8_t forbidden_pcb;           /* the PCB of the last of them */
  unsigned midchain_i_blocks;      /* I-blocks that arrived while a chained answer was unfinished */
  unsigned scp_init_updates, scp_ext_auths; /* INITIALIZE UPDATE and EXTERNAL AUTHENTICATE taken */
  unsigned scp_wrapped;            /* commands in the channel whose MAC verified */
  unsigned scp_mac_fails;          /* ... whose MAC did not: the channel closes, 6982 */
  bool scp_open;                   /* the channel is up */
  uint8_t scp_plain[300];          /* the last command in the channel, in the clear */
  size_t scp_plain_len;
  uint8_t last_apdu[300];
  size_t last_apdu_len;
  uint8_t pcb_in[FAKE_SE050_LOG];  /* PCB of every block received, in order */
  unsigned npcb_in;
  uint32_t ms;                     /* delays asked of the bus */

  /* internal */
  uint32_t session_user;  /* while a command of an open session runs: its UserID; 0 outside */
  uint8_t ns, nr;
  uint8_t out[300];
  size_t out_len, out_pos;
  bool have_out;
  uint8_t last_sent[300];
  size_t last_sent_len;
  unsigned busy_left;
  uint8_t pending[1400];  /* the APDU answer still to send, chained */
  size_t pending_len, pending_pos;
  unsigned wtx_left;
  bool awaiting_wtx_answer;
  unsigned s_wtx_left;
  uint8_t s_pending_pcb;  /* the S request whose answer waits for a WTX answer; 0 if none */
  uint32_t ready_at;      /* no block can be read before fake.ms reaches this */
  bool scp_pending;       /* INITIALIZE UPDATE answered, EXTERNAL AUTHENTICATE awaited */
  uint8_t scp_ctx[16];    /* host challenge and card challenge */
  struct se050_aes scp_s_enc, scp_s_mac, scp_s_rmac;
  uint8_t scp_mcv[16];
  uint8_t scp_counter[16];
};

void fake_se050_init(struct fake_se050 *f);
/* Power off and on: the protocol starts afresh (numbers 0, nothing to
 * send, not mute); what the chip holds (ids, and the extension's objects)
 * stays. */
void fake_se050_power_cycle(struct fake_se050 *f);
struct i2c_bus fake_se050_bus(struct fake_se050 *f);

#endif
