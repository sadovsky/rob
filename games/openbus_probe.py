"""Build a tiny test ROM per mapper and ask FCEUmm what reads of $6000-$7FFF return."""
import sys, numpy as np
import stable_retro as retro
code = bytes([
    0x78, 0xd8,                         # sei cld
    0xa9, 0xf2, 0x85, 0x10, 0xa9, 0x7f, 0x85, 0x11,   # ptr $10 = $7ff2
    0xa0, 0x00, 0xb1, 0x10, 0x8d, 0x00, 0x03,         # lda ($10),y -> $0300
    0xad, 0x23, 0x61, 0x8d, 0x01, 0x03,               # lda $6123 -> $0301
    0xa9, 0x5a, 0x8d, 0x23, 0x61,                     # sta $6123 (#$5a)
    0xad, 0x23, 0x61, 0x8d, 0x02, 0x03,               # lda $6123 -> $0302
    0xa2, 0x10, 0xbd, 0xf8, 0x60, 0x8d, 0x03, 0x03,   # lda $60f8,x (page cross) -> $0303
    0xa0, 0x20, 0xb1, 0x10, 0x8d, 0x04, 0x03,         # lda ($10),y y=$20 (page cross -> $8012 ROM) -> $0304
    0xad, 0x00, 0x50, 0x8d, 0x05, 0x03,               # lda $5000 -> $0305
    0xa9, 0xa5, 0x8d, 0x06, 0x03,                     # marker
])
loop = 0xe000 + len(code)
code += bytes([0x4c, loop & 0xff, loop >> 8])
block = bytearray(b'\xea' * 0x2000)
block[:len(code)] = code
block[0x1ffa:0x2000] = bytes([loop & 0xff, loop >> 8, 0x00, 0xe0, loop & 0xff, loop >> 8])
for m in (int(a) for a in sys.argv[1:]):
    hdr = bytes([0x4e, 0x45, 0x53, 0x1a, 2, 1, (m & 15) << 4, m & 0xf0]) + bytes(8)
    path = f'testrom/ob{m}.nes'
    open(path, 'wb').write(hdr + bytes(block) * 4 + bytes(0x2000))
    try:
        em = retro.RetroEmulator(path)
        data = retro.data.GameData(); em.configure_data(data)
        for i in range(8):
            em.step()
        data.update_ram()
        b = bytes(data.memory.blocks[0])
        print(f'mapper {m:3d}: ' + ' '.join(f'{v:02x}' for v in b[0x300:0x307]), flush=True)
        del em
    except Exception as e:
        print(f'mapper {m}: {e!r}', flush=True)
