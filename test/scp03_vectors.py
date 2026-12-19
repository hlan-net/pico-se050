#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
The expected bytes of test_scp03_vectors() in test_se050.c, computed apart
from the C code: here with the AES and CMAC of the Python package
"cryptography", from the same description of SCP03 (se050_scp03.c, items
B to G). Run it to see where the constants in the test come from:

    python3 test/scp03_vectors.py

It is not run by "make test".
"""
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

ENC = bytes(range(0x40, 0x50))
MAC = bytes(range(0x50, 0x60))
KVN = 0x0B
HOST = bytes(range(0x01, 0x09))
CARD = bytes(range(0xA1, 0xA9))
VERSION = bytes([7, 2, 0, 0x6F, 0xFF, 0x01, 0x0B])  # what the model's SELECT reports


def cmac(key, data):
    c = CMAC(algorithms.AES(key))
    c.update(data)
    return c.finalize()


def ecb(key, block):
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(block) + e.finalize()


def cbc(key, iv, data, decrypt=False):
    c = Cipher(algorithms.AES(key), modes.CBC(iv))
    x = c.decryptor() if decrypt else c.encryptor()
    return x.update(data) + x.finalize()


def kdf(key, const, bits, ctx):
    return cmac(key, bytes(11) + bytes([const, 0x00]) + bits.to_bytes(2, "big") + b"\x01" + ctx)


def pad(d):
    d = d + b"\x80"
    return d + bytes((16 - len(d) % 16) % 16)


def hexs(b):
    return ", ".join("0x%02x" % x for x in b)


ctx = HOST + CARD
s_enc = kdf(ENC, 0x04, 0x80, ctx)
s_mac = kdf(MAC, 0x06, 0x80, ctx)
s_rmac = kdf(MAC, 0x07, 0x80, ctx)
card_crypt = kdf(s_mac, 0x00, 0x40, ctx)[:8]
host_crypt = kdf(s_mac, 0x01, 0x40, ctx)[:8]
print("card cryptogram:", hexs(card_crypt))

# EXTERNAL AUTHENTICATE
head = bytes([0x84, 0x82, 0x33, 0x00, 0x10]) + host_crypt
mcv = cmac(s_mac, bytes(16) + head)
print("EXTERNAL AUTHENTICATE:", hexs(head + mcv[:8]))

counter = 0


def wrap(cla, ins, p1, p2, data, le):
    """A command in the channel, applet 4.3 or later: the counter steps every time."""
    global counter, mcv
    counter += 1
    enc = b""
    if data:
        enc = cbc(s_enc, ecb(s_enc, counter.to_bytes(16, "big")), pad(data))
    lc = len(enc) + 8
    lcb = bytes([lc]) if lc < 0xFF and not le else bytes([0, lc >> 8, lc & 0xFF])
    body = bytes([cla | 0x04, ins, p1, p2]) + lcb + enc
    mcv = cmac(s_mac, mcv + body)
    return body + mcv[:8] + (b"\x00\x00" if le else b"")


def answer(data):
    """The chip's answer, 9000, to the last command."""
    enc = b""
    if data:
        icv = ecb(s_enc, b"\x80" + counter.to_bytes(16, "big")[1:])
        enc = cbc(s_enc, icv, pad(data))
    rmac = cmac(s_rmac, mcv + enc + b"\x90\x00")[:8]
    return enc + rmac + b"\x90\x00"


print("GetVersion:", hexs(wrap(0x80, 0x04, 0x00, 0x20, b"", False)))
print("its answer:", hexs(answer(bytes([0x41, 0x07]) + VERSION)))
print("GetRandom of 16:", hexs(wrap(0x80, 0x04, 0x00, 0x49, bytes([0x41, 0x02, 0x00, 0x10]), True)))
print("its answer:", hexs(answer(bytes([0x41, 0x10]) + bytes(range(0x10, 0x20)))))
