"""Famicom Disk System images (.fds): parse a disk into its sides and
files, and build the image back byte for byte.

An .fds image is an optional 16-byte fwNES header ("FDS\\x1a", the side
count, eleven zero bytes) and then 65,500 bytes per disk side. A side
holds its blocks one after another, with the gaps and CRCs the drive
sees on the real disk left out:

    block 1  disk info     56 bytes: $01 "*NINTENDO-HVC*" maker, name, ...
    block 2  file count     2 bytes: $02 n
    block 3  file header   16 bytes: $03 number, id, name (8), load address,
                                     size, kind (0 PRG, 1 CHR, 2 nametable)
    block 4  file data   1+size bytes: $04 data

and the rest of the side, usually zeros. The BIOS loads only the first
n files (the count in block 2); some disks carry more after them, which
a game reads itself. Every block 3/4 pair that follows is kept here as a
file, the ones past the count marked hidden; whatever is left after them
is kept as the side's tail.
"""

SIDE = 65500
HEADER = b'FDS\x1a'
KINDS = {0: 'PRG', 1: 'CHR', 2: 'NT'}


class FdsError(Exception):
    pass


def parse_side(raw, index=0):
    """One 65,500-byte side -> dict (info, count, files, tail)."""
    if len(raw) != SIDE:
        raise FdsError(f'side {index}: {len(raw)} bytes, not {SIDE}')
    if raw[0] != 1 or raw[1:15] != b'*NINTENDO-HVC*':
        raise FdsError(f'side {index}: no disk info block')
    info = bytes(raw[:0x38])
    if raw[0x38] != 2:
        raise FdsError(f'side {index}: no file count block')
    count = raw[0x39]
    pos = 0x3a
    files = []
    while pos + 17 <= SIDE and raw[pos] == 3:
        hdr = bytes(raw[pos:pos + 16])
        size = hdr[13] | hdr[14] << 8
        d = pos + 16
        if d + 1 + size > SIDE or raw[d] != 4:
            break
        files.append({
            'number': hdr[1], 'id': hdr[2],
            'name': hdr[3:11].decode('latin-1'),
            'load': hdr[11] | hdr[12] << 8, 'size': size, 'kind': hdr[15],
            'header': hdr, 'data': bytes(raw[d + 1:d + 1 + size]),
            'offset': d + 1, 'hidden': len(files) >= count,
        })
        pos = d + 1 + size
    return {'info': info, 'count': count, 'files': files, 'tail': bytes(raw[pos:]),
            'tail_at': pos}


def build_side(side):
    out = bytearray(side['info'])
    out += bytes((2, side['count']))
    for f in side['files']:
        out += f['header']
        out += b'\x04' + f['data']
    out += side['tail']
    if len(out) != SIDE:
        raise FdsError(f'side rebuilds to {len(out)} bytes')
    return bytes(out)


def parse(data):
    """An .fds image -> {'header': bytes or None, 'sides': [...]}."""
    header = None
    if data[:4] == HEADER:
        header, data = bytes(data[:16]), data[16:]
    if len(data) % SIDE:
        raise FdsError(f'{len(data)} bytes of disk data is not a whole number of sides')
    sides = [parse_side(data[k:k + SIDE], k // SIDE) for k in range(0, len(data), SIDE)]
    return {'header': header, 'sides': sides}


def build(disk):
    return (disk['header'] or b'') + b''.join(build_side(s) for s in disk['sides'])


def sides_raw(data):
    """The sides of an image as bytearrays (what the drive reads)."""
    if data[:4] == HEADER:
        data = data[16:]
    return [bytearray(data[k:k + SIDE]) for k in range(0, len(data) - SIDE + 1, SIDE)]


def side_label(info):
    """'disk 1 side A' from a disk info block ($15 side, $16 disk)."""
    return f'disk {info[0x16] + 1} side {"AB"[info[0x15] & 1]}'


def describe(disk):
    """Lines describing each side and its files."""
    out = []
    for k, s in enumerate(disk['sides']):
        info = s['info']
        out.append(f'side {k} ({side_label(info)}): game {info[0x10:0x13].decode("latin-1")!r}'
                   f' maker ${info[0x0f]:02x}, {s["count"]} files'
                   f' (+{sum(f["hidden"] for f in s["files"])} hidden), tail {len(s["tail"])} bytes'
                   f' at ${s["tail_at"]:04x}{" (not blank)" if any(s["tail"]) else ""}')
        for f in s['files']:
            out.append(f'  {f["number"]:3d} id ${f["id"]:02x} {f["name"]!r:12} '
                       f'{KINDS.get(f["kind"], f["kind"]):>3} ${f["load"]:04x} +${f["size"]:04x}'
                       f'{" hidden" if f["hidden"] else ""}')
    return out


# ---------------------------------------------------------------------
# The RAM adapter and drive, for cdl.Tracer
# ---------------------------------------------------------------------
# Modelled on FCEUmm's fds.c (libretro-fceumm, 2025), which is what rob is
# checked against; where it and the hardware disagree it is FCEUmm's
# behaviour that is copied, and the differences are noted:
# - The disk is read a block at a time, with no gaps, no CRC bytes and no
#   head travel: after $4025 starts a block, $4031 gives its bytes one
#   by one, then 0 past the block's end (where the CRC would be). The
#   transfer IRQ comes 150 CPU cycles after each $4031 read or $4025
#   write that starts or resets a transfer (the console: one byte every
#   ~149 cycles, gaps between blocks, ~6 s to reach the end of a side).
# - $4030 gives only the two IRQ bits (no CRC, end-of-head or byte-
#   transfer flags) and reading it acknowledges both IRQs.
# - The timer IRQ counts the cycles between the CPU's opcode fetches: it
#   is raised one instruction after the count runs out, then reloads
#   from the latch (and stops unless $4022 bit 0 asked to repeat).
# - Disk swaps take as long as the script says: an ejected disk reads
#   as ejected until it is inserted again, with no settling time.
# - Sound ($4040-$4092): writes are taken, nothing is played. The two
#   envelopes run, since games read their gains back ($4090, $4092), and
#   step as FCEUmm steps them with its "High" sound quality, once every
#   8 x $408a cycles. (With its default "Low" quality FCEUmm steps them
#   per output sample, so what a game reads there depends on the sample
#   rate.) Reads of the wave table give what was written, not the
#   sample the carrier is at.

class Drive:
    """The disk drive and the RAM adapter's registers ($4020-$4033).
    Cycle arguments are the tracer's absolute CPU cycle counts."""

    def __init__(self, sides):
        self.sides = [bytearray(s) for s in sides]   # written to as the game writes
        self.original = [bytes(s) for s in sides]
        self.power()

    def power(self):
        self.regs = [0] * 6             # $4020-$4025 as last written
        self.latch = 0                  # timer reload value
        self.irqa = 0                   # $4022 bits 0 (repeat) and 1 (run)
        self.t_ref = 0                  # timer: count t_cnt at cycle t_ref
        self.t_cnt = 0
        self.t_armed = None             # cycle the count ran out at, IRQ next instruction
        self.irq_t = False              # timer IRQ pending
        self.irq_d = False              # disk transfer IRQ pending
        self.d_due = None               # cycle of the next transfer IRQ
        self.inserted = 0               # side in the drive, None: ejected
        self.selected = 0
        self.control = 0                # $4025
        self.filesize = 0
        self.block = 0                  # 0 start, 1 info, 2 count, 3 header, 4 data
        self.blockstart = 0
        self.blocklen = 0
        self.diskaddr = 0
        self.diskaccess = 0
        self.wave = bytearray(64)       # sound: wave table, registers (not played)
        self.snd = bytearray(16)
        # The volume and modulator envelopes, which games can read back
        # ($4090, $4092): [speed, control, counter, gain] each, stepped
        # every 8 * master speed ($408a) cycles as FCEUmm does with its
        # "High" sound quality (per CPU cycle). The state is what the
        # BIOS-style reset in FCEUmm's FDSSoundReset leaves.
        self.env = [[0, 0x80, 1, 0], [0, 0x80, 1, 0]]
        self.env_div = 0
        self.env_ts = 0
        for r, v in ((0, 0x80), (3, 0x80), (4, 0x80), (7, 0x80), (0x0a, 0xe8)):
            self.snd[r] = v
        self.trace = None               # list: (cycle, side, offset, kind) of disk bytes moved

    # -- IRQs --------------------------------------------------------
    def running(self):
        return self.irqa & 2 and self.regs[3] & 1

    def sync(self, now, ts=None):
        """Bring the IRQ sources up to cycle `now`. `ts`: `now` is an
        instruction boundary, and ts is when FCEUmm's IRQ hook saw that
        instruction (its start plus its base cycles: page crossings,
        taken branches and DMA count towards the next one). Without it
        (a register access part-way through a slice) `now` is taken."""
        boundary = ts is not None
        if ts is None:
            ts = now
        if self.d_due is not None and ts >= self.d_due:
            self.d_due = None
            if self.regs[5] & 0x80:
                self.irq_d = True
        if not self.running():
            self.t_armed = None
            return
        if self.t_armed is not None:
            if boundary or now > self.t_armed + 4:
                # The hook of the instruction after the count ran out: IRQ,
                # and the count starts again from the latch.
                self.irq_t = True
                self.t_armed = None
                self.t_ref, self.t_cnt = ts, self.latch
                if not self.irqa & 1:
                    self.irqa &= ~2
            return
        if boundary and ts - self.t_ref >= self.t_cnt:
            self.t_armed = now
        elif not boundary and now - 4 - self.t_ref >= self.t_cnt:
            self.irq_t = True               # (between boundaries: about then)
            self.t_ref, self.t_cnt = now, self.latch
            if not self.irqa & 1:
                self.irqa &= ~2

    def due(self, now):
        """Cycles from `now` to the next point an IRQ source needs the
        CPU to stop at (an instruction boundary), or None."""
        best = None
        if self.d_due is not None and self.regs[5] & 0x80 and not self.irq_d:
            best = max(1, self.d_due - now)
        if self.running():
            if self.t_armed is not None:
                k = 1
            else:
                k = max(1, self.t_ref + self.t_cnt - now)
            best = k if best is None else min(best, k)
        return best

    @property
    def irq(self):
        return self.irq_t or self.irq_d

    # -- sound envelopes ---------------------------------------------
    def env_sync(self, now):
        n = now - self.env_ts
        self.env_ts = now
        m = self.snd[0x0a] * 8
        if not m or n <= 0:
            return
        div = self.env_div
        while n > 0:
            k = div if div > 1 else 1
            if k > n:
                div -= n
                break
            n -= k
            div = div - k + m
            if not self.snd[3] & 0x40:
                for e in self.env:
                    if not e[1] & 0x80:
                        e[2] -= 1
                        if e[2] <= 0:
                            e[2] = e[0] + 1
                            if e[1] & 0x40:
                                if e[3] < 32:
                                    e[3] += 1
                            elif e[3] > 0:
                                e[3] -= 1
        self.env_div = div

    # -- registers ---------------------------------------------------
    def read(self, addr, now, bus):
        if addr == 0x4030:
            self.sync(now)
            val = (1 if self.irq_t else 0) | (2 if self.irq_d else 0)
            self.irq_t = self.irq_d = False
            return val
        if addr == 0x4031:
            if self.inserted is None or not self.control & 4:
                return 0xff
            self.sync(now)
            self.diskaccess = 1
            val = 0
            if self.diskaddr < self.blocklen:
                at = self.blockstart + self.diskaddr
                val = self.sides[self.inserted][at] if at < SIDE else 0
                if self.block == 3:
                    if self.diskaddr == 13:
                        self.filesize = val
                    elif self.diskaddr == 14:
                        self.filesize |= val << 8
                if self.trace is not None:
                    self.trace.append((now, self.inserted, at, 'r'))
                self.diskaddr += 1
            self.d_due = now + 150
            self.irq_d = False
            return val
        if addr == 0x4032:
            val = bus & 0xf8
            if self.inserted is None:
                val |= 5
            if self.inserted is None or not self.regs[5] & 1 or self.regs[5] & 2:
                val |= 2
            return val
        if addr == 0x4033:
            return 0x80                 # battery good
        if 0x4040 <= addr < 0x4080:
            return self.wave[addr & 0x3f] | (bus & 0xc0)
        if addr == 0x4090 or addr == 0x4092:
            self.env_sync(now)
            return self.env[(addr >> 1) & 1][3] | (bus & 0xc0)
        return bus

    def write(self, addr, val, now):
        """Returns True when an IRQ's timing changed (the CPU must stop
        at the end of this instruction to look again)."""
        if addr >= 0x4040:
            if addr < 0x4080:
                if self.snd[9] & 0x80:      # $4089 bit 7: wave table writable
                    self.wave[addr & 0x3f] = val & 0x3f
            elif addr < 0x4090:
                self.env_sync(now)
                self.snd[addr - 0x4080] = val
                if addr == 0x4080 or addr == 0x4084:
                    e = self.env[(addr >> 2) & 1]
                    e[0], e[1] = val & 0x3f, val & 0xc0
                    e[2] = e[0] + 1
                    if e[1] & 0x80:
                        e[3] = e[0]
            return False
        self.sync(now)
        recut = False
        if addr == 0x4020:
            self.latch = (self.latch & 0xff00) | val
        elif addr == 0x4021:
            self.latch = (self.latch & 0xff) | val << 8
        elif addr == 0x4022:
            if self.regs[3] & 1:
                self.irqa = val & 3
                if self.irqa & 2:
                    self.t_ref, self.t_cnt, self.t_armed = now, self.latch, None
                else:
                    self.irq_t = self.irq_d = False
                recut = True
        elif addr == 0x4023:
            if not val & 1:
                self.irq_t = self.irq_d = False
            recut = True
        elif addr == 0x4024:
            if self.inserted is not None and not self.control & 4:
                if not self.diskaccess:
                    self.diskaccess = 1
                elif self.diskaddr < self.blocklen:
                    at = self.blockstart + self.diskaddr
                    if at < SIDE:
                        self.sides[self.inserted][at] = val
                        if self.trace is not None:
                            self.trace.append((now, self.inserted, at, 'w'))
                    if self.block == 3:
                        if self.diskaddr == 13:
                            self.filesize = val
                        elif self.diskaddr == 14:
                            self.filesize |= val << 8
                    self.diskaddr += 1
        elif addr == 0x4025:
            self.irq_d = False
            if self.inserted is not None:
                if val & 0x40 and not self.control & 0x40:
                    self.diskaccess = 0
                    self.blockstart += self.diskaddr
                    self.diskaddr = 0
                    self.block += 1
                    if self.block > 4:
                        self.block = 3
                    self.blocklen = (0, 0x38, 2, 0x10, 1 + self.filesize)[self.block]
                    if self.trace is not None:
                        self.trace.append((now, self.inserted, self.blockstart, 'b%d' % self.block))
                if val & 2:
                    self.block = self.blockstart = self.blocklen = self.diskaddr = 0
                if val & 0x42:
                    self.d_due = now + 150
            self.control = val
            recut = True
        if addr <= 0x4025:
            self.regs[addr - 0x4020] = val
        return recut

    # -- the disk ----------------------------------------------------
    def eject(self):
        self.inserted = None

    def insert(self, side):
        """Put side `side` (0-based, in the image's order) in the drive."""
        if not 0 <= side < len(self.sides):
            raise ValueError(f'no side {side}: the disk has {len(self.sides)}')
        self.selected = side
        self.inserted = side

    _KEYS = ('regs', 'latch', 'irqa', 't_ref', 't_cnt', 't_armed', 'irq_t', 'irq_d',
             'd_due', 'inserted', 'selected', 'control', 'filesize', 'block',
             'blockstart', 'blocklen', 'diskaddr', 'diskaccess', 'env_div', 'env_ts')

    def snapshot(self):
        st = {k: getattr(self, k) for k in self._KEYS}
        st['regs'] = list(self.regs)
        st['wave'], st['snd'] = bytes(self.wave), bytes(self.snd)
        st['env'] = [list(e) for e in self.env]
        # Only the bytes the game has written differ from the image.
        st['written'] = [bytes(a ^ b for a, b in zip(s, o)) if s != o else None
                         for s, o in zip(self.sides, self.original)]
        return st

    def restore(self, st):
        for k in self._KEYS:
            setattr(self, k, st.get(k, 0))
        self.regs = list(st['regs'])
        self.wave[:], self.snd[:] = st['wave'], st['snd']
        self.env = [list(e) for e in st.get('env', ([0, 0x80, 1, 0], [0, 0x80, 1, 0]))]
        for s, o, w in zip(self.sides, self.original, st['written']):
            s[:] = o if w is None else bytes(a ^ b for a, b in zip(o, w))


def load_bios(path=None):
    """The 8 KB FDS BIOS (DISKSYS.ROM): from `path`, else $ROB_FDS_BIOS.
    It is not part of rob and must be supplied."""
    import os
    path = path or os.environ.get('ROB_FDS_BIOS')
    if not path:
        raise FdsError('the FDS BIOS is needed: set ROB_FDS_BIOS to a DISKSYS.ROM (8 KB)')
    data = open(os.path.expanduser(path), 'rb').read()
    if len(data) == 0x2010 and data[:4] == b'NES\x1a':
        data = data[16:]                # (some copies come with an iNES header)
    if len(data) != 0x2000:
        raise FdsError(f'{path}: {len(data)} bytes; the FDS BIOS is 8192')
    return data


if __name__ == '__main__':
    import sys
    for p in sys.argv[1:]:
        raw = open(p, 'rb').read()
        d = parse(raw)
        print(p)
        print('\n'.join(describe(d)))
        print('round trip:', 'same' if build(d) == raw else 'DIFFERENT')
