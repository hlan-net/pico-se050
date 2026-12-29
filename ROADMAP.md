# Roadmap

What is planned for pico-se050. New commands join the library
unverified, out of the default build, and are marked verified once they
have run on a part; `docs/status.md` lists the level of each, and
`CONTRIBUTING.md` has the rules. Commands that cannot be undone wait
for a run on a part.

## The goal of 1.0.0

1.0.0 is the version that is enough for key wrapping by compartment: an
application keeps its data in compartments, each encrypted under its own
key, and stores those keys wrapped. The master keys that wrap them are
created by the chip and never leave it, each has its own conditions of
use, and everything the application relies on has run on a real part.

A master key is an EC P-256 key pair, one for each compartment. The
chip generates it, so its private half has never been outside the chip.
To open a compartment the application asks the chip for an ECDH shared
secret with that key, derives the wrapping key from it, and unwraps the
compartment's key with AES in the microcontroller. AES on the chip is
not part of the goal: the applet does not generate AES keys, it takes
the value of one from outside (WriteSymmKey), so such a key would have
existed off the chip once.

That takes:

- **Keys.** EC P-256 keys from creation to deletion: generated on the
  chip, used for ECDH there, and deleted.
- **Conditions of use.** A policy given when a key is created (the
  applet fixes it at creation; it cannot be changed afterwards), and a
  key that can be used only in a session opened with a PIN.
- **A protected bus.** Platform SCP03 with the application's own keys
  in place of the published default keys.
- **Evidence.** Every command of the stable interface has run on a
  part. The others stay apart as unverified, out of the default build.
- **A stable interface.** No breaking change from 1.0.0 until 2.0.0
  (`RELEASING.md`).

## The versions on the way

A version before 1.0.0 may be released before its commands have run on
a part: they are then unverified, out of the default build, and the
changelog says so. 1.0.0 is not released that way: every command of its
interface has run on a part by then. The numbers are the plan, not a
promise: a version may be split, or two joined.

| Version | What it brings |
|---|---|
| 0.4.0 | The tidied interface (the caller's answer buffer, a clock on the bus), the read commands, and the EC P-256 key commands (generate, public key, sign, verify, ECDH, delete). |
| 0.5.0 | Conditions of use: a policy given when a key is created, and generating an EC P-256 key with one. |
| 0.6.0 | Sessions opened with a PIN, and keys whose policy asks for one. |
| 0.7.0 | The application's own Platform SCP03 keys (PUT KEY). |
| 1.0.0 | No new features: what is left of verifying, the documentation, a security review, and the interface declared stable. |

## The largest risk: changing the SCP03 keys

PUT KEY cannot be undone, and a change that goes wrong can leave a part
whose platform channel no longer opens with any key that is known. With
a single part that risks everything verified so far, so the command is
best tried first on a second part that may be lost. Whether that happens
before 1.0.0 is open. If it does not, PUT KEY moves to after 1.0.0, and
1.0.0 then says plainly what the README says today: a channel opened
with the published default keys protects nothing against someone on the
bus.

## Where each piece stands

1. **Platform SCP03**: an encrypted and authenticated channel to the chip
   (GlobalPlatform SCP03), so that the bus no longer has to be trusted.
   Written, tested against the model and run once on an SE050E2
   (`src/se050_scp03.c`). Next: changing the platform keys to the
   application's own (PUT KEY), planned for 0.7.0.
2. **EC key commands**: generate an EC P-256 key pair, read its public
   key, sign and verify a digest, ECDH, and delete the key. Released
   as unverified commands in 0.4.0, run on an SE050E2 on 2026-12-28
   (`docs/status.md`), and since in the default build
   (`src/se050_p256.h`).
3. **Policies**, and generating an EC P-256 key with one: released in
   0.5.0, in the default build (`src/se050_p256.h`). Run on an SE050E2
   on 2026-12-29 with one policy set (`docs/status.md`), before the
   command moved there. Only a policy that leaves the key deletable by
   anyone is sent. Still to be run on a part: the command from its new
   place, and the other sets and cases
   ([#33](https://github.com/hlan-net/pico-se050/issues/33)).
4. **PIN sessions**, for 0.6.0: written and tested against the model,
   unverified, out of the default build (`src/se050_unverified.h`,
   "Sessions"): a UserID, a session opened with it, and the commands in
   the session, so that a key's policy can name the user. Not run on a
   part. The UserID is written so that anyone may delete it, which keeps
   the part safe and does not yet keep out someone on the bus
   (`docs/se050.md`, "Sessions"). Next: a run on a part, then a UserID
   that only its own session may delete, as a choice for each UserID: an
   application starts with the first kind and writes the UserID again
   as the second once the value has been in use for a while.
5. **Command chaining**, for commands longer than one block (254 bytes).
   Not tied to a version: it is done when a command of the versions
   above needs it.
