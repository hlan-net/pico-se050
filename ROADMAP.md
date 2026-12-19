# Roadmap

What is planned for pico-se050. Commands that change the chip
join the library only once they have run on a part.

1. **Platform SCP03**: an encrypted and authenticated channel to the chip
   (GlobalPlatform SCP03), so that the bus no longer has to be trusted.
   Written and tested against the model (`src/se050_scp03.c`); next, run
   on a part with `examples/pico_scp03`. Then changing the platform keys
   to the application's own (PUT KEY), since the defaults are published.
2. **Key commands**: generate an EC P-256 key pair, read its public key,
   sign a digest and delete the key, once they have run on a part.
3. **Command chaining**, for commands longer than one block (254 bytes).
