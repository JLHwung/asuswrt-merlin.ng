#!/usr/bin/env python3
"""Fix a use-after-free in Broadcom's prebuilt ctf.o (bcm6, no source).

Usage: fix-bridge-unregister.py ctf.o        (rewrites the file in place)

_ctf_dev_unregister(ci, dev) leaves ipc entries behind whose txbif is the
bridge being deleted, and _ctf_forward() keeps sending through them. This
replaces the ipc loop of that function. See the commit that added this file
for the full analysis.

The input and the result are both checked against a SHA-256, so a different
ctf.o stops the build instead of being patched blindly.
"""
import hashlib
import sys

SHA_ORIGINAL = "ef460a8904e7508d525f6ee91034df1638f1d9141ddd2639fe8409e0c64990c5"
SHA_FIXED = "8da01574012a1b395eb3462c7afda86f5f507b293fb9db04409a49c921397ca8"

TEXT = 0x34     # file offset of .text
START = 0xCE4   # .text offset of the first replaced instruction

# Registers: r4 = dev, r6 = driver state, sl = hash bucket * 4, r8 = ipc entry.
# struct ctf_ipc: 0 next, 60 txif, 64 txbif, 68 action, 100 ppp_ifp.

# r7 = previous entry, or 0 at the head of the list
ORIGINAL = [
    0xE596309C,  # ce4  ldr   r3, [r6, #156]    ipc hash table
    0xE793800A,  # ce8  ldr   r8, [r3, sl]      first entry of the bucket
    0xE3580000,  # cec  cmp   r8, #0
    0x0A00001C,  # cf0  beq   d68
    0xE3A07000,  # cf4  mov   r7, #0
    0xEA000008,  # cf8  b     d20
    0xE5983064,  # cfc  ldr   r3, [r8, #100]    ppp_ifp
    0xE3530000,  # d00  cmp   r3, #0
    0x0A000001,  # d04  beq   d10
    0xE1540003,  # d08  cmp   r4, r3
    0x0A000006,  # d0c  beq   d2c               match: remove
    0xE1A07008,  # d10  mov   r7, r8
    0xE5988000,  # d14  ldr   r8, [r8]
    0xE3580000,  # d18  cmp   r8, #0
    0x0A000011,  # d1c  beq   d68
    0xE598303C,  # d20  ldr   r3, [r8, #60]     txif
    0xE1540003,  # d24  cmp   r4, r3
    0x1AFFFFF3,  # d28  bne   cfc
    0xE3570000,  # d2c  cmp   r7, #0            remove: unlink the entry
    0xE1A01008,  # d30  mov   r1, r8
    0x15983000,  # d34  ldrne r3, [r8]
    0x05982000,  # d38  ldreq r2, [r8]
    0x0596309C,  # d3c  ldreq r3, [r6, #156]
    0x15873000,  # d40  strne r3, [r7]
    0x0783200A,  # d44  streq r2, [r3, sl]
    0xE3A02088,  # d48  mov   r2, #136
    0xE59630AC,  # d4c  ldr   r3, [r6, #172]    number of entries
    0xE5988000,  # d50  ldr   r8, [r8]
    0xE5960088,  # d54  ldr   r0, [r6, #136]    osh
    0xE2433001,  # d58  sub   r3, r3, #1
    0xE58630AC,  # d5c  str   r3, [r6, #172]
    0xEBFFFFFE,  # d60  bl    osl_mfree         (relocated)
    0xEAFFFFEB,  # d64  b     d18
]

# r7 = address of the pointer to this entry (next is the first field)
FIXED = [
    0xE596709C,  # ce4  ldr   r7, [r6, #156]    ipc hash table
    0xE7B7800A,  # ce8  ldr   r8, [r7, sl]!     r7 = &bucket, r8 = *r7
    0xE3580000,  # cec  cmp   r8, #0
    0x0A00001C,  # cf0  beq   d68
    0xE598303C,  # cf4  ldr   r3, [r8, #60]     txif
    0xE1540003,  # cf8  cmp   r4, r3
    0x15983064,  # cfc  ldrne r3, [r8, #100]    ppp_ifp
    0x11540003,  # d00  cmpne r4, r3
    0x0A00000D,  # d04  beq   d40               match: remove, as before
    0xE5983040,  # d08  ldr   r3, [r8, #64]     NEW: txbif
    0xE1540003,  # d0c  cmp   r4, r3
    0x1A000003,  # d10  bne   d24               not this bridge: keep
    0xE5983044,  # d14  ldr   r3, [r8, #68]     action
    0xE2133B01,  # d18  ands  r3, r3, #0x400    CTF_ACTION_BR_AS_TXIF
    0x1A000007,  # d1c  bne   d40               sends through it: remove
    0xE5883040,  # d20  str   r3, [r8, #64]     else keep it, txbif = NULL
    0xE1A07008,  # d24  mov   r7, r8            keep: go to the next entry
    0xE5988000,  # d28  ldr   r8, [r8]
    0xE3580000,  # d2c  cmp   r8, #0
    0x1AFFFFEF,  # d30  bne   cf4
    0xEA00000B,  # d34  b     d68
    0xE320F000,  # d38  nop
    0xE320F000,  # d3c  nop
    0xE1A01008,  # d40  mov   r1, r8            remove: unlink the entry
    0xE5988000,  # d44  ldr   r8, [r8]
    0xE5878000,  # d48  str   r8, [r7]
    0xE3A02088,  # d4c  mov   r2, #136
    0xE59630AC,  # d50  ldr   r3, [r6, #172]    number of entries
    0xE5960088,  # d54  ldr   r0, [r6, #136]    osh
    0xE2433001,  # d58  sub   r3, r3, #1
    0xE58630AC,  # d5c  str   r3, [r6, #172]
    0xEBFFFFFE,  # d60  bl    osl_mfree         (relocated, same place)
    0xEAFFFFF0,  # d64  b     d2c
]


def words(values):
    return b"".join(v.to_bytes(4, "little") for v in values)


def main():
    path = sys.argv[1]
    with open(path, "rb") as f:
        data = f.read()

    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA_ORIGINAL:
        sys.exit("%s: unknown ctf.o (sha256 %s); the bridge fix must be "
                 "checked again for it" % (path, digest))

    old, new = words(ORIGINAL), words(FIXED)
    at = TEXT + START
    if len(old) != len(new) or data[at:at + len(old)] != old:
        sys.exit("%s: _ctf_dev_unregister is not where it should be" % path)

    data = data[:at] + new + data[at + len(new):]
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA_FIXED:
        sys.exit("%s: unexpected result (sha256 %s)" % (path, digest))

    with open(path, "wb") as f:
        f.write(data)
    print("%s: bridge fix applied" % path)


if __name__ == "__main__":
    main()
