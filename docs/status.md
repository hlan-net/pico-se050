# What has run on a part

Every function of pico-se050 that reaches the chip, and whether a real
chip has answered it. `CONTRIBUTING.md`, "Verified and unverified",
says what the two levels mean and how a function moves from one to the
other.

- **Verified**: run on a real part, and `docs/se050.md` records what the
  chip answered.
- **Unverified**: written from the sources and tested against the model
  (`test/fake_se050.c`) only. The model is written from the same sources
  as the code, so this shows that the code does what it intends, not
  that the chip agrees. Unverified commands are declared in
  `src/se050_unverified.h` and are left out of the build unless
  `SE050_UNVERIFIED` is defined (CMake: `PICO_SE050_UNVERIFIED=ON`). No
  command sent in the clear and outside a session is unverified now;
  sessions opened with a UserID are, and that header declares them; and
  so are paths of the transport and the channel.

A row is verified for the parts it names, not for every SE050. A report
from another part, another applet version or another microcontroller is
as welcome as a first one: use the "Ran on a part" issue form.

## Commands

| Function | Changes the chip | Level | Part, applet | Since | Seen |
|---|---|---|---|---|---|
| `se050_select` | no | verified | SE050E2, 7.2.0 | 0.1.0 | 2026-12-13, `docs/se050.md`, "The commands" |
| `se050_get_version` | no | verified | SE050E2, 7.2.0 | 0.1.0 | 2026-12-13, same |
| `se050_get_random` | no | verified | SE050E2, 7.2.0 | 0.1.0 | 2026-12-13, same |
| `se050_read_ec_curve_list` | no | verified | SE050E2, 7.2.0 | 0.1.0 | 2026-12-13, same |
| `se050_get_free_memory` | no | verified | SE050E2, 7.2.0 | 0.1.0 | 2026-12-13, same |
| `se050_read_id_list` | no | verified | SE050E2, 7.2.0 | 0.1.0 | 2026-12-13, same; MoreIndicator 02 (more follows) not seen |
| `se050_check_object_exists` | no | verified | SE050E2, 7.2.0 | 0.1.0 | 2026-12-13, same |
| `se050_read_attributes` | no | verified | SE050E2, 7.2.0 | 0.1.0 | 2026-12-13, same, attributes without policy bytes; with a policy set on 2026-12-29, #29: the set is given back as it was sent |

## More reads, and the P-256 key commands

The first five are in `src/se050_apdu.h`, the others in
`src/se050_p256.h`. All were run in the clear, with
`examples/pico_verify` of 0.4.0
([#23](https://github.com/hlan-net/pico-se050/issues/23)); they were then
built only with `SE050_UNVERIFIED`, and moved into the default build
afterwards with no change of logic. From there they answered the same on
the same part ([#27](https://github.com/hlan-net/pico-se050/issues/27),
[#28](https://github.com/hlan-net/pico-se050/issues/28),
[#29](https://github.com/hlan-net/pico-se050/issues/29)), and again
at 0.5.0 ([#36](https://github.com/hlan-net/pico-se050/issues/36)).

| Function | Changes the chip | Level | Part, applet | Since | Seen |
|---|---|---|---|---|---|
| `se050_read_object` | no | verified | SE050E2, 7.2.0 | 0.4.0 | 2026-12-28, #23, `docs/se050.md`, "More reads, and the P-256 key commands"; answers up to 549 bytes |
| `se050_read_unique_id` | no | verified | SE050E2, 7.2.0 | 0.4.0 | 2026-12-28, same |
| `se050_read_type` | no | verified | SE050E2, 7.2.0 | 0.4.0 | 2026-12-28, same |
| `se050_read_size` | no | verified | SE050E2, 7.2.0 | 0.4.0 | 2026-12-28, same; 32 for an EC key on P-256; whether the answer is two, four or eight bytes long not seen |
| `se050_get_timestamp` | no | verified | SE050E2, 7.2.0 | 0.4.0 | 2026-12-28, same; what the bytes count is not known |
| `se050_p256_generate` | **yes**: creates a key pair | verified | SE050E2, 7.2.0 | 0.4.0 | 2026-12-28, same; over an object that exists not tried |
| `se050_p256_public_key` | no | verified | SE050E2, 7.2.0 | 0.4.0 | 2026-12-28, same |
| `se050_p256_sign` | uses a key | verified | SE050E2, 7.2.0 | 0.4.0 | 2026-12-28, same; the signature verified off the chip |
| `se050_p256_verify` | uses a key | verified | SE050E2, 7.2.0 | 0.4.0 | 2026-12-28, same; a good signature and a wrong digest |
| `se050_p256_ecdh` | uses a key | verified | SE050E2, 7.2.0 | 0.4.0 | 2026-12-28, same; with the curve's base point |
| `se050_delete_object` | **yes**: deletes an object | verified | SE050E2, 7.2.0 | 0.4.0 | 2026-12-28, same |

## A key pair with a policy set

In `src/se050_p256.h` too. The command is verified, for one policy set.
It was run in the clear, with `examples/pico_verify` built with
`-DVERIFY_POLICY=ON`
([#29](https://github.com/hlan-net/pico-se050/issues/29)). At that
time it was built only with `SE050_UNVERIFIED`. It has since moved into
the default build with no change of logic, and answered the same from
there on the same part, at 0.5.0
([#36](https://github.com/hlan-net/pico-se050/issues/36)). What is still open is in `docs/se050.md`, "Policies".

| Function | Changes the chip | Level | Part, applet | Since | Seen |
|---|---|---|---|---|---|
| `se050_p256_generate_with_policy` | **yes**: creates a key pair with a policy set, which stays with it | verified | SE050E2, 7.2.0 | 0.5.0 | 2026-12-29, #29, and from the default build #36, `docs/se050.md`, "Policies"; one set only: all other users may agree on a key, read and delete. ReadAttributes gave the set back, and signing was refused. Any other rule or set, a named user and an identifier in use not tried |

## Sessions opened with a UserID

Declared in `src/se050_unverified.h` and built only with
`SE050_UNVERIFIED`. **None has run on a part.** `docs/se050.md`,
"Sessions", has the bytes, what could stay on a chip for good and what
the library does about it, and what is to be checked.
`examples/pico_verify` built with `-DVERIFY_SESSION=ON` runs them.

| Function | Changes the chip | Level | Part, applet | Since | Seen |
|---|---|---|---|---|---|
| `se050_userid_create` | **yes**: writes a UserID, always with the policy "all other users may delete" | unverified | | Unreleased | |
| `se050_session_open` | opens a session: CreateSession, then VerifySessionUserID in it | unverified | | Unreleased | |
| `se050_session_close` | closes the session | unverified | | Unreleased | |
| The other commands in a session (ProcessSessionCmd) | as the command | unverified | | Unreleased | |

A sensible order on another part: the ones that only read first; then
generate, public key, sign, verify, ECDH and delete, with one identifier
of your own, checking with `se050_check_object_exists` before and after;
then a pair with a policy set, which builds on all of them; and only
then a session, which builds on that.

## Platform SCP03

| Function | Changes the chip | Level | Part, applet | Since | Seen |
|---|---|---|---|---|---|
| `se050_scp03_open` | opens a session | verified | SE050E2, 7.2.0 | 0.2.0 | 2026-12-19, `docs/se050.md`, "Platform SCP03": default keys, key information `0B 03 00` |
| GetVersion, GetFreeMemory, ReadIDList and GetRandom through the channel | no | verified | SE050E2, 7.2.0 | 0.2.0 | 2026-12-19, same |
| The other commands through the channel | no | unverified | | 0.2.0 | |
| A command whose MAC does not verify | not known | not tried | | | `docs/se050.md`, "Open questions": the chip may count it |

## Transport

| Function | Level | Part | Since | Seen |
|---|---|---|---|---|
| `se050_t1_transceive`, one block each way | verified | SE050E2 | 0.1.0 | 2026-12-13, `docs/se050.md`, "The blocks" |
| `se050_t1_resync` | verified | SE050E2 | 0.1.0 | 2026-12-13 |
| `se050_t1_get_atr` | verified | SE050E2 | 0.1.0 | 2026-12-13, "The ATR" |
| `se050_t1_soft_reset` | unverified | | 0.1.0 | |
| Chained answers (M bit) | unverified | | 0.1.0 | the blocks not seen; `se050_read_object` returned up to 549 bytes whole on 2026-12-28, more than one block holds |
| R-blocks and retransmission | unverified | | 0.1.0 | no block was damaged on the part |
| Waiting time extensions | unverified | | 0.1.0 | the part asked for none |
| A write refused while the chip is busy | unverified | | 0.1.0 | |

These transport paths are in the default build although no part has
taken them: the chip decides when they happen, and the library cannot
leave them out.

## Working through the list

To verify a row: run it on your part and open a "Ran on a part" issue
with the output. `examples/pico_verify` does that for the commands of
"More reads, and the P-256 key commands" and "A key pair with a policy set" on a
Pico and prints the report to paste: the commands that only read by default, the key commands when
built with `-DVERIFY_KEYS=ON` (that image generates a key pair, uses it
and deletes it again; read the top of its `main.c` first), a pair
with a policy set when built with `-DVERIFY_POLICY=ON`, and a UserID, a
session and a pair only the session may use when built with
`-DVERIFY_SESSION=ON`; the last alone
builds in the commands of `src/se050_unverified.h`. The release's files include the
images `pico_se050_verify`, `pico_se050_verify_keys`,
`pico_se050_verify_policy` and `pico_se050_verify_session`, and
`pico_se050_verify_cleanup`, which deletes what a run that stopped
early left. A pull request then
records what the chip answered in `docs/se050.md`, changes the row here
to verified with the part, applet version and date, and, once every
function of a group is verified, moves its declarations from
`src/se050_unverified.h` to the group's own header.
