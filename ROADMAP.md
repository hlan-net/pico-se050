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
kept by the chip and cannot be read out of it, each has its own
conditions of use, and everything the application relies on has run on
a real part.

Whether the master keys are EC or AES keys is open. The applet generates
EC keys itself, so such a key has never been outside the chip. It does
not generate AES keys: the value of an AES key is written to the chip
from outside (WriteSymmKey), so it has existed off the chip once.

That takes:

- **Keys.** EC P-256 keys generated on the chip and AES keys written
  to it, each from creation to deletion, and wrapping and unwrapping
  other keys with a key that stays on the chip.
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

Each version is released once its commands have run on a part. The
numbers are the plan, not a promise: a version may be split, or two
joined.

| Version | What it brings |
|---|---|
| 0.4.0 | What is on `main` now, run on a part: the tidied interface (the caller's answer buffer, a clock on the bus), the read commands, and the EC P-256 key commands (generate, public key, sign, verify, ECDH, delete). |
| 0.5.0 | AES keys: write one to the chip, encrypt and decrypt with it, delete it. Policies given at creation, for AES and EC keys alike. |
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
   key, sign and verify a digest, ECDH, and delete the key. Written and
   tested against the model, as unverified commands
   (`src/se050_unverified.h`). Next: a run on a part, command by
   command (`docs/status.md`), for 0.4.0.
3. **AES keys and policies**: not started. Next, for 0.5.0.
4. **PIN sessions**: not started. For 0.6.0.
5. **Command chaining**, for commands longer than one block (254 bytes).
   Not tied to a version: it is done when a command of the versions
   above needs it.
