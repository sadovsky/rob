"""SNES ROM images: copier header, LoROM / HiROM detection, address mapping."""
import hashlib
import zlib

MAPPINGS = {0: 'LoROM', 1: 'HiROM', 2: 'LoROM', 3: 'LoROM', 5: 'ExHiROM'}

VECTOR_NAMES = [
    (0xffe4, 'COP'), (0xffe6, 'BRK'), (0xffe8, 'ABORT'), (0xffea, 'NMI'),
    (0xffee, 'IRQ'), (0xfff4, 'COP (emulation)'), (0xfff8, 'ABORT (emulation)'),
    (0xfffa, 'NMI (emulation)'), (0xfffc, 'RESET'), (0xfffe, 'IRQ/BRK (emulation)'),
]


class Rom:
    def __init__(self, data, hirom, path=None):
        self.data = data
        self.hirom = hirom
        self.path = path
        self.size = len(data)
        h = self.header_offset()
        raw = data[h:h + 0x20]
        self.title = raw[:21].decode('ascii', 'replace').rstrip()
        self.map_mode = raw[0x15]
        self.cart_type = raw[0x16]
        self.rom_size_code = raw[0x17]
        self.sram_size_code = raw[0x18]
        self.region = raw[0x19]
        self.version = raw[0x1b]
        self.complement = raw[0x1c] | raw[0x1d] << 8
        self.checksum = raw[0x1e] | raw[0x1f] << 8
        self.fast = bool(self.map_mode & 0x10)
        self.low = False               # name LoROM addresses by the mirror below $80 (set for a game that runs there)

    def header_offset(self):
        return 0xffc0 if self.hirom else 0x7fc0

    # -- address mapping -------------------------------------------------
    def offset(self, addr):
        """File offset of 24-bit SNES address, or None when it is not ROM."""
        bank, a = addr >> 16 & 0xff, addr & 0xffff
        if self.hirom:
            if bank in (0x7e, 0x7f):
                return None
            if a < 0x8000 and (bank & 0x7f) < 0x40:
                return None
            o = (bank & 0x3f) << 16 | a
        else:
            if bank in (0x7e, 0x7f) or a < 0x8000:
                return None
            o = (bank & 0x7f) << 15 | (a & 0x7fff)
        return o if o < self.size else None

    def addr(self, off):
        """Canonical SNES address of a file offset (the fast, $80+ mirror)."""
        if self.hirom:
            return 0xc00000 | off
        bank = off >> 15
        if not self.low or bank >= 0x7e:
            bank |= 0x80
        return bank << 16 | 0x8000 | (off & 0x7fff)

    def sram_size(self):
        return (1 << self.sram_size_code) * 1024 if self.sram_size_code else 0

    def area(self, addr):
        """What a 24-bit address is: 'rom', 'wram', 'sram', 'hw' (PPU, CPU and DMA registers), or None."""
        bank, a = addr >> 16 & 0xff, addr & 0xffff
        if self.offset(addr) is not None:
            return 'rom'
        if bank in (0x7e, 0x7f) or (a < 0x2000 and (bank & 0x7f) < 0x40):
            return 'wram'
        if a < 0x6000 and (bank & 0x7f) < 0x40:
            return 'hw'
        if self.sram_size():
            if self.hirom:
                if 0x6000 <= a < 0x8000 and 0x20 <= (bank & 0x7f) < 0x40:
                    return 'sram'
            elif a < 0x8000 and 0x70 <= (bank & 0x7f) < 0x7e:
                return 'sram'
        return None

    def canon(self, addr):
        """Fold mirrors: ROM addresses to the $80+ image, low RAM to bank $7E."""
        bank, a = addr >> 16 & 0xff, addr & 0xffff
        if self.offset(addr) is not None:
            return self.addr(self.offset(addr))
        if bank in (0x7e, 0x7f):
            return addr
        if a < 0x2000 and (bank & 0x7f) < 0x40:
            return 0x7e0000 | a
        if a < 0x8000 and (bank & 0x7f) < 0x40:
            return a                      # hardware registers, bank 0 image
        return addr

    def bank_size(self):
        return 0x10000 if self.hirom else 0x8000

    def banks(self):
        """[(bank number, file offset, length)] for every bank in the image."""
        bs = self.bank_size()
        return [(self.addr(o) >> 16, o, min(bs, self.size - o))
                for o in range(0, self.size, bs)]

    def byte(self, addr):
        o = self.offset(addr)
        return None if o is None else self.data[o]

    def word(self, addr):
        o = self.offset(addr)
        if o is None or o + 1 >= self.size:
            return None
        return self.data[o] | self.data[o + 1] << 8

    def vectors(self):
        """{name: 24-bit address} of the interrupt vectors (they live in bank 0,
        which mirrors the first ROM bank)."""
        out = {}
        for a, name in VECTOR_NAMES:
            w = self.word(a)
            if w is not None and w >= 0x8000:
                out[name] = self.canon(w)
        return out

    def compute_checksum(self):
        """Sum of all bytes; an image that is not a power of two in size has
        its tail repeated to fill the address space (3 MB counts as 2 + 1 + 1)."""
        size = self.size
        base = 1 << (size.bit_length() - 1)
        total = sum(self.data[:base])
        rest = size - base
        if rest:
            total += sum(self.data[base:]) * (base // rest)
        return total & 0xffff

    def describe(self):
        return {
            'title': self.title,
            'mapping': 'HiROM' if self.hirom else 'LoROM',
            'speed': 'FastROM' if self.fast else 'SlowROM',
            'size': self.size,
            'cart_type': self.cart_type,
            'sram_kb': (1 << self.sram_size_code) if self.sram_size_code else 0,
            'region': self.region,
            'version': self.version,
            'checksum': self.checksum,
            'checksum_ok': self.checksum == self.compute_checksum(),
            'crc32': f'{zlib.crc32(self.data) & 0xffffffff:08x}',
            'sha1': hashlib.sha1(self.data).hexdigest(),
        }


def _score(data, h):
    """How much the 32 bytes at `h` look like an internal header."""
    if h + 0x40 > len(data):
        return -100
    raw = data[h:h + 0x40]
    s = 0
    chk = raw[0x1e] | raw[0x1f] << 8
    cmp_ = raw[0x1c] | raw[0x1d] << 8
    if chk ^ cmp_ == 0xffff and chk not in (0, 0xffff):
        s += 8
    if all(32 <= b < 127 for b in raw[:21]):
        s += 3
    want_hi = h >= 0xffc0
    if (raw[0x15] & 0x0f) in ((1, 5) if want_hi else (0, 2, 3)):
        s += 2
    if raw[0x17] in range(7, 14):
        s += 1
    reset = raw[0x3c] | raw[0x3d] << 8
    if reset >= 0x8000:
        s += 2
    else:
        s -= 4
    return s


def load(path):
    with open(path, 'rb') as f:
        data = f.read()
    if len(data) % 0x8000 == 512:        # copier header
        data = data[512:]
    lo, hi = _score(data, 0x7fc0), _score(data, 0xffc0)
    return Rom(data, hi > lo, path)
