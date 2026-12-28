#!/usr/bin/env python3
"""Converts Realtek's Windows XP driver rtwlanu.sys (1021.3.0912.2012) for Windows 98 SE.

usage: convert.py rtwlanu.sys RTWLANU.SYS

Needs clang, ld.lld, objcopy and nm. The input file is not part of this repository.
"""
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = 0x10000

# Exported by ntoskrnl.exe/ndis.sys on XP, but not on Windows 98 SE. Implemented in shim.S.
MISSING = {'IoReuseIrp', 'KeTickCount', 'MmMapLockedPagesSpecifyCache', 'NdisGetVersion',
           'NdisMRegisterUnloadHandler', 'NdisInitializeString'}
# Exported, but they behave differently. shim.S wraps them.
WRAPPED = {'KeWaitForSingleObject', 'PsTerminateSystemThread', 'NdisScheduleWorkItem', 'NdisAllocatePacketPoolEx',
           'NdisAllocateBufferPool', 'NdisMInitializeTimer', 'NdisMRegisterMiniport'}
# Callbacks the driver hands out directly. shim.S runs them on a private stack (Shutdown is replaced completely).
CALLBACKS = {'Complete1': 0x19570, 'Complete2': 0x1bf3e, 'Complete3': 0x1dfe0, 'Complete4': 0x1e208,
             'Complete5': 0x1e402, 'Thread': 0xd339f, 'Shutdown': 0x19c70}
# Additional imports used by shim.S.
EXTRA = {b'ntoskrnl.exe': ('IoInitializeIrp', 'MmMapLockedPages'), b'ndis.sys': ('NdisInitializeTimer',)}
SHIM_IMPORTS = ('IoInitializeIrp', 'MmMapLockedPages', 'NdisAllocateMemoryWithTag', 'KfRaiseIrql', 'KfLowerIrql',
                'NdisInitializeTimer', 'KeStallExecutionProcessor', *sorted(WRAPPED))
# Windows 98's usbd.sys exports these with decorated names only.
USBD = {'USBD_ParseConfigurationDescriptorEx': '_USBD_ParseConfigurationDescriptorEx@28',
        'USBD_CreateConfigurationRequestEx': '_USBD_CreateConfigurationRequestEx@8'}

if len(sys.argv) != 3:
    sys.exit(__doc__)
b = bytearray(open(sys.argv[1], 'rb').read())


def u(fmt, offset):
    return struct.unpack_from(fmt, b, offset)


def pad(buf, n):
    while len(buf) % n:
        buf.append(0)


# The receive path passes the packet pool to NdisAllocateBuffer. XP ignores the pool, Windows 98 does not.
pattern = bytes.fromhex('8d45f0ffb7a404000050 8d45fc50')
if b.count(pattern) != 1:
    sys.exit('Unexpected input file. Driver version 1021.3.0912.2012 for Windows XP is required.')
b[b.index(pattern) + 5] = 0xa8

pe = u('<I', 0x3c)[0]
opt = pe + 24
dirs = opt + 96
nsec = u('<H', pe + 6)[0]
sec = opt + u('<H', pe + 20)[0]
sections = [u('<8sIIII', sec + 40 * i) for i in range(nsec)]
assert all(s[2] == s[4] for s in sections), 'section RVA and file offset differ'

# Existing relocations
rel = []
start, size = u('<II', dirs + 5 * 8)
o = start
while o < start + size:
    page, n = u('<II', o)
    if not n:
        break
    rel += [page + (e & 0xfff) for e in u('<%dH' % ((n - 8) // 2), o + 8) if e >> 12 == 3]
    o += n

# Drop the signature, everything new goes into one section at the end
end = u('<I', dirs + 4 * 8)[0] or u('<I', opt + 56)[0]
del b[end:]
pad(b, 128)
S = len(b)

# Existing imports
slots, local, old, dlls = {}, {}, {}, []
o = u('<I', dirs + 8)[0]
while True:
    lookup, _, _, name, iat = u('<5I', o)
    if not name:
        break
    dll = bytes(b[name:b.index(b'\0', name)])
    funcs = []
    dlls.append((dll, funcs))
    i = 0
    while True:
        t = u('<I', lookup + 4 * i)[0]
        if not t:
            break
        n = bytes(b[t + 2:b.index(b'\0', t + 2)]).decode()
        old[iat + 4 * i] = n
        i += 1
        if n in MISSING | WRAPPED:
            local[n] = 0
        if n not in MISSING:
            funcs.append(n)
    o += 20
assert set(local) == MISSING | WRAPPED, 'unexpected imports'
for dll, funcs in dlls:
    funcs += [n for n in EXTRA.get(dll.lower(), ()) if n not in funcs]

new = bytearray()


def pos():
    return S + len(new)


# Pointer table for shim.S, then one contiguous, zero terminated import table per DLL.
# The Windows 98 loader needs the tables that way.
for n in local:
    local[n] = pos()
    new += bytes(4)
new += bytes(4)
runs = []
for dll, funcs in dlls:
    if not funcs:
        continue
    runs.append((dll, pos(), [USBD.get(n, n) for n in funcs]))
    for n in funcs:
        slots[n] = pos()
        new += bytes(4)
    new += bytes(4)

# Point all code references to the new tables
lo, hi = min(old), max(old) + 4
for r in rel:
    v = u('<I', r)[0] - BASE
    if lo <= v < hi:
        struct.pack_into('<I', b, r, BASE + (local.get(old[v]) or slots[old[v]]))
for v in old:
    struct.pack_into('<I', b, v, 0)
pad(new, 16)
code = pos()

with tempfile.TemporaryDirectory() as tmp:
    obj, elf, raw = (os.path.join(tmp, n) for n in ('shim.o', 'shim.elf', 'shim.bin'))
    subprocess.check_call(['clang', '-target', 'i386-linux-gnu', '-c', os.path.join(HERE, 'shim.S'), '-o', obj])

    def link(base):
        subprocess.check_call(['ld.lld', '-m', 'elf_i386', '--image-base=0x1000', '-Ttext=%#x' % (base + code), '-o', elf, obj]
                              + ['--defsym=i_%s=%#x' % (n, base + slots[n]) for n in SHIM_IMPORTS]
                              + ['--defsym=o_%s=%#x' % (n, base + a - BASE) for n, a in CALLBACKS.items()])
        subprocess.check_call(['objcopy', '-O', 'binary', '-j', '.text', elf, raw])
        table = subprocess.check_output(['nm', elf], text=True).split('\n')
        return open(raw, 'rb').read(), {f[2]: int(f[0], 16) for f in map(str.split, table) if len(f) == 3}

    # Linking at two addresses reveals which words need a relocation
    text, symbols = link(BASE)
    moved, _ = link(BASE + 0x01000000)
for n, a in CALLBACKS.items():
    places = [r for r in rel if u('<I', r)[0] == a]
    assert places, n
    for r in places:
        struct.pack_into('<I', b, r, symbols['t_' + n])
for k in range(len(text)):
    if text[k] != moved[k]:
        assert struct.unpack_from('<I', moved, k - 3)[0] - struct.unpack_from('<I', text, k - 3)[0] == 0x01000000
        rel.append(code + k - 3)
new += text
pad(new, 4)
for n, slot in local.items():
    struct.pack_into('<I', new, slot - S, symbols['s_' + n])
    rel.append(slot)

# Import names, lookup tables and descriptors
desc = []
for dll, iat, names in runs:
    hints = []
    for n in names:
        pad(new, 2)
        hints.append(pos())
        new += b'\0\0' + n.encode() + b'\0'
    dllname = pos()
    new += dll + b'\0'
    pad(new, 4)
    lookup = pos()
    new += struct.pack('<%dI' % (len(hints) + 1), *hints, 0)
    struct.pack_into('<%dI' % len(hints), new, iat - S, *hints)
    desc.append(struct.pack('<5I', lookup, 0, 0, dllname, iat))
imports = pos()
new += b''.join(desc) + bytes(20)

# Relocations
rel = sorted(set(rel))
relocs = pos()
pages = {}
for r in rel:
    pages.setdefault(r & ~0xfff, []).append(0x3000 | r & 0xfff)
for page, e in sorted(pages.items()):
    if len(e) % 2:
        e.append(0)
    new += struct.pack('<II%dH' % len(e), page, 8 + 2 * len(e), *e)
relocsize = pos() - relocs
virtual = len(new)
pad(new, 128)

# Headers
assert sec + 40 * (nsec + 1) <= sections[0][2], 'no room for another section header'
struct.pack_into('<8sIIIIIIHHI', b, sec + 40 * nsec, b'.w98', virtual, S, len(new), S, 0, 0, 0, 0, 0xE8000020)
struct.pack_into('<H', b, pe + 6, nsec + 1)
struct.pack_into('<I', b, opt + 56, S + len(new))
struct.pack_into('<II', b, dirs + 1 * 8, imports, 20 * (len(desc) + 1))
struct.pack_into('<II', b, dirs + 4 * 8, 0, 0)
struct.pack_into('<II', b, dirs + 5 * 8, relocs, relocsize)
struct.pack_into('<II', b, dirs + 12 * 8, 0, 0)
struct.pack_into('<HHHHHH', b, opt + 40, 5, 0, 5, 0, 5, 0)
b += new
struct.pack_into('<I', b, opt + 64, 0)
if pe > 0x80:       # Windows 98 only finds the PE header near the start of the file
    n = 24 + u('<H', pe + 20)[0] + 40 * u('<H', pe + 6)[0]
    header = bytes(b[pe:pe + n])
    b[0x80:pe + n] = bytes(pe + n - 0x80)
    b[0x80:0x80 + n] = header
    struct.pack_into('<I', b, 0x3c, 0x80)
    opt = 0x80 + 24

checksum = 0
for (word,) in struct.iter_unpack('<H', b):
    checksum += word
    checksum = (checksum & 0xffff) + (checksum >> 16)
struct.pack_into('<I', b, opt + 64, checksum + len(b))
open(sys.argv[2], 'wb').write(b)
print('%s: %d bytes' % (sys.argv[2], len(b)))
