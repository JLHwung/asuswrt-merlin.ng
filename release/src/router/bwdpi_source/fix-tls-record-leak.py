#!/usr/bin/env python3
"""Fix a memory leak in Trend Micro's prebuilt tdts.ko (RT-AC87U, no source).

Usage: fix-tls-record-leak.py tdts.ko        (rewrites the file in place)

The engine allocates two 40-byte TLS records for a connection to port 443 and
frees them only when it sees the connection's tenth packet. Connections that
end earlier, or that it stops inspecting earlier, never give them back. This
frees them when the connection is released. See the commit that added this
file for the full analysis.

The input and the result are both checked against a SHA-256, so a different
tdts.ko stops the build instead of being patched blindly.
"""
import hashlib
import sys

SHA_ORIGINAL = "69b495f473def86d083bb667627b32dd9a77d5c0f3b17acbea03f7e864ed7f91"
SHA_FIXED = "8f99736cfc4ee11bfeeeb0a931f41ca95be9f92cf06d0a55004666fbf8c0c4d7"

TEXT = 0x34     # file offset of .text

# struct of a TCP connection (names are ours, the module has none for them):
#   20 in use, 60 flags, 67 number of packets using it,
#   72 slot client->server, 88 slot server->client
# struct of a slot: 0 table of decoder functions, 4 TLS record

# Both functions are static and have no symbol. Offsets are within .text.
PATCHES = [
    # release(r0 = connection, r1 = reason), which starts at 0xdd64 with
    #   push {r3-r7, lr};  mov r4, r0
    (0xDD6C, [
        0xE5D00014,  # dd6c  ldrb  r0, [r0, #20]    in use?
        0xE1A07001,  # dd70  mov   r7, r1           never read again
        0xE3500000,  # dd74  cmp   r0, #0
        0x08BD80F8,  # dd78  popeq {r3-r7, pc}      no: nothing to do
        0xE5D46043,  # dd7c  ldrb  r6, [r4, #67]    used by a packet?
        0xE3560000,  # dd80  cmp   r6, #0
        0x1A000023,  # dd84  bne   de18             yes: release it later
        0xE59F509C,  # dd88  ldr   r5, [pc, #156]   (de2c) free list
        0xE5C46014,  # dd8c  strb  r6, [r4, #20]    in use = 0
    ], [
        0xE5D03014,  # dd6c  ldrb  r3, [r0, #20]    r0 stays the connection
        0xE3530000,  # dd70  cmp   r3, #0
        0x08BD80F8,  # dd74  popeq {r3-r7, pc}
        0xE5D46043,  # dd78  ldrb  r6, [r4, #67]
        0xE3560000,  # dd7c  cmp   r6, #0
        0x1A000024,  # dd80  bne   de18
        0xE59F50A0,  # dd84  ldr   r5, [pc, #160]   (de2c)
        0xE5C46014,  # dd88  strb  r6, [r4, #20]
        0xEB002414,  # dd8c  bl    16de4            NEW: close_pair(connection)
    ]),
    # close(r0 = slot). It is followed at 0x16dfc by "b 16dcc", the function
    # tls_s2c_dec_close, which stays as it is.
    (0x16DCC, [
        0xE92D4008,  # 16dcc push  {r3, lr}
        0xE2503000,  # 16dd0 subs  r3, r0, #0
        0x0A000006,  # 16dd4 beq   16df4
        0xE5930004,  # 16dd8 ldr   r0, [r3, #4]     TLS record
        0xE3500000,  # 16ddc cmp   r0, #0
        0x0A000003,  # 16de0 beq   16df4
        0xE3A02000,  # 16de4 mov   r2, #0
        0xE5832004,  # 16de8 str   r2, [r3, #4]
        0xE5832000,  # 16dec str   r2, [r3]
        0xEBFFFFF2,  # 16df0 bl    16dc0            my_kfree(record)
        0xE3A00000,  # 16df4 mov   r0, #0
        0xE8BD8008,  # 16df8 pop   {r3, pc}
    ], [
        0xE1A03000,  # 16dcc mov   r3, r0           close(slot)
        0xE5930004,  # 16dd0 ldr   r0, [r3, #4]
        0xE3A02000,  # 16dd4 mov   r2, #0
        0xE5832004,  # 16dd8 str   r2, [r3, #4]
        0xE5832000,  # 16ddc str   r2, [r3]
        0xEAFFFFF6,  # 16de0 b     16dc0            my_kfree(record) unless NULL
        0xE92D4010,  # 16de4 push  {r4, lr}         NEW: close_pair(connection)
        0xE2804058,  # 16de8 add   r4, r0, #88
        0xE2800048,  # 16dec add   r0, r0, #72
        0xEBFFFFF5,  # 16df0 bl    16dcc            close(connection + 72)
        0xE1A00004,  # 16df4 mov   r0, r4
        0xE8BD4010,  # 16df8 pop   {r4, lr}         on to 16dfc: b 16dcc,
                     #                              close(connection + 88)
    ]),
]


def words(values):
    return b"".join(v.to_bytes(4, "little") for v in values)


def main():
    path = sys.argv[1]
    with open(path, "rb") as f:
        data = f.read()

    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA_ORIGINAL:
        sys.exit("%s: unknown tdts.ko (sha256 %s); the TLS record fix must be "
                 "checked again for it" % (path, digest))

    for start, original, fixed in PATCHES:
        old, new = words(original), words(fixed)
        at = TEXT + start
        if len(old) != len(new) or data[at:at + len(old)] != old:
            sys.exit("%s: unexpected code at .text+%#x" % (path, start))
        data = data[:at] + new + data[at + len(new):]

    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA_FIXED:
        sys.exit("%s: unexpected result (sha256 %s)" % (path, digest))

    with open(path, "wb") as f:
        f.write(data)
    print("%s: TLS record fix applied" % path)


if __name__ == "__main__":
    main()
