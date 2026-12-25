# Roadmap

What is planned for pico-se050. New commands join the library
unverified, out of the default build, and are marked verified once they
have run on a part; `docs/status.md` lists the level of each, and
`CONTRIBUTING.md` has the rules. Commands that cannot be undone wait
for a run on a part.

1. **Platform SCP03**: an encrypted and authenticated channel to the chip
   (GlobalPlatform SCP03), so that the bus no longer has to be trusted.
   Written, tested against the model and run once on an SE050E2
   (`src/se050_scp03.c`). Next: changing the platform keys to the
   application's own (PUT KEY), since the defaults are published.
2. **Key commands**: generate an EC P-256 key pair, read its public key,
   sign and verify a digest, ECDH, and delete the key. Written and
   tested against the model, as unverified commands
   (`src/se050_unverified.h`). Next: a run on a part, command by
   command (`docs/status.md`).
3. **Command chaining**, for commands longer than one block (254 bytes).
