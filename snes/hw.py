"""SNES hardware register names (bank-0 image of the memory-mapped I/O)."""

_PPU = """
2100 INIDISP Screen display: forced blank, brightness
2101 OBSEL Sprite size and sprite tile base
2102 OAMADDL OAM address low
2103 OAMADDH OAM address high, priority rotation
2104 OAMDATA OAM data write
2105 BGMODE BG mode and tile sizes
2106 MOSAIC Mosaic size and enable
2107 BG1SC BG1 tilemap base and size
2108 BG2SC BG2 tilemap base and size
2109 BG3SC BG3 tilemap base and size
210A BG4SC BG4 tilemap base and size
210B BG12NBA BG1/BG2 tile base
210C BG34NBA BG3/BG4 tile base
210D BG1HOFS BG1 horizontal scroll (also mode 7)
210E BG1VOFS BG1 vertical scroll (also mode 7)
210F BG2HOFS BG2 horizontal scroll
2110 BG2VOFS BG2 vertical scroll
2111 BG3HOFS BG3 horizontal scroll
2112 BG3VOFS BG3 vertical scroll
2113 BG4HOFS BG4 horizontal scroll
2114 BG4VOFS BG4 vertical scroll
2115 VMAIN VRAM address increment mode
2116 VMADDL VRAM address low
2117 VMADDH VRAM address high
2118 VMDATAL VRAM data write low
2119 VMDATAH VRAM data write high
211A M7SEL Mode 7 settings
211B M7A Mode 7 matrix A (also multiplicand)
211C M7B Mode 7 matrix B (also multiplier)
211D M7C Mode 7 matrix C
211E M7D Mode 7 matrix D
211F M7X Mode 7 centre X
2120 M7Y Mode 7 centre Y
2121 CGADD Palette (CGRAM) address
2122 CGDATA Palette (CGRAM) data write
2123 W12SEL Window mask settings BG1/BG2
2124 W34SEL Window mask settings BG3/BG4
2125 WOBJSEL Window mask settings sprites/colour
2126 WH0 Window 1 left
2127 WH1 Window 1 right
2128 WH2 Window 2 left
2129 WH3 Window 2 right
212A WBGLOG Window mask logic, BGs
212B WOBJLOG Window mask logic, sprites/colour
212C TM Main screen layers
212D TS Subscreen layers
212E TMW Window area main screen disable
212F TSW Window area subscreen disable
2130 CGWSEL Colour math control A
2131 CGADSUB Colour math control B
2132 COLDATA Colour math fixed colour
2133 SETINI Display control 2 (interlace, overscan)
2134 MPYL Multiplication result low
2135 MPYM Multiplication result middle
2136 MPYH Multiplication result high
2137 SLHV Latch H/V counters
2138 OAMDATAREAD OAM data read
2139 VMDATALREAD VRAM data read low
213A VMDATAHREAD VRAM data read high
213B CGDATAREAD Palette data read
213C OPHCT Horizontal counter latch
213D OPVCT Vertical counter latch
213E STAT77 PPU status 1
213F STAT78 PPU status 2
2140 APUIO0 Sound CPU port 0
2141 APUIO1 Sound CPU port 1
2142 APUIO2 Sound CPU port 2
2143 APUIO3 Sound CPU port 3
2180 WMDATA WRAM data read/write
2181 WMADDL WRAM address low
2182 WMADDM WRAM address middle
2183 WMADDH WRAM address high
4016 JOYSER0 Controller port 1 serial data / latch
4017 JOYSER1 Controller port 2 serial data
4200 NMITIMEN Interrupt enable and joypad auto-read
4201 WRIO Programmable I/O port (out)
4202 WRMPYA Multiplicand
4203 WRMPYB Multiplier (starts multiplication)
4204 WRDIVL Dividend low
4205 WRDIVH Dividend high
4206 WRDIVB Divisor (starts division)
4207 HTIMEL H-count timer low
4208 HTIMEH H-count timer high
4209 VTIMEL V-count timer low
420A VTIMEH V-count timer high
420B MDMAEN General DMA enable
420C HDMAEN HDMA enable
420D MEMSEL ROM access speed
4210 RDNMI NMI flag and CPU version
4211 TIMEUP IRQ flag
4212 HVBJOY V-blank, H-blank and joypad status
4213 RDIO Programmable I/O port (in)
4214 RDDIVL Division quotient low
4215 RDDIVH Division quotient high
4216 RDMPYL Multiplication product / division remainder low
4217 RDMPYH Multiplication product / division remainder high
4218 JOY1L Controller 1 data low
4219 JOY1H Controller 1 data high
421A JOY2L Controller 2 data low
421B JOY2H Controller 2 data high
421C JOY3L Controller 3 data low
421D JOY3H Controller 3 data high
421E JOY4L Controller 4 data low
421F JOY4H Controller 4 data high
"""

_DMA = [
    ('DMAP', 'DMA control'), ('BBAD', 'DMA B-bus address ($21xx)'),
    ('A1TL', 'DMA source address low'), ('A1TH', 'DMA source address high'),
    ('A1B', 'DMA source bank'), ('DASL', 'DMA size low / HDMA indirect address low'),
    ('DASH', 'DMA size high / HDMA indirect address high'), ('DASB', 'HDMA indirect bank'),
    ('A2AL', 'HDMA table address low'), ('A2AH', 'HDMA table address high'),
    ('NTRL', 'HDMA line counter'),
]

REGISTERS = {}
for _line in _PPU.strip().splitlines():
    _a, _n, _d = _line.split(' ', 2)
    REGISTERS[int(_a, 16)] = (_n, _d)
for _ch in range(8):
    for _i, (_n, _d) in enumerate(_DMA):
        REGISTERS[0x4300 | _ch << 4 | _i] = (f'{_n}{_ch}', f'{_d}, channel {_ch}')


def lookup(addr):
    """(name, description) for a register address in any bank that maps I/O."""
    bank, a = addr >> 16 & 0xff, addr & 0xffff
    if (bank & 0x7f) < 0x40:
        return REGISTERS.get(a)
    return None
