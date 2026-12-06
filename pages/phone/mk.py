#!/usr/bin/env python3
"""mk.py LISTING.html OUT.html: re-lay a rob listing page for a phone."""
import re, sys, html

src = open(sys.argv[1]).read()
head, rest = src.split('<pre>\n', 1)
body, _ = rest.rsplit('</pre>', 1)
title = re.search(r'<h1>(.*?) — disassembly</h1>', head).group(1)
pre = re.search(r'<div class="preamble">(.*?)</div>', head, re.S).group(1).strip()
paras = re.findall(r'<p>.*?</p>', pre, re.S)
lines = body.split('\n')

CODE = re.compile(r'^([0-9a-f]{4}): ((?:[0-9a-f]{2} )*(?:\.\. )?)\s*'
                  r'(?:<span id="([^"]+)" class="l">[^<]*</span>)?\s*(.*)$')
LONE = re.compile(r'^\s+<span id="([^"]+)" class="l">[^<]*</span>:\s*$')
EQ = re.compile(r'^(?:<span id="([^"]+)" class="l">([^<]*)</span>|(\w+))\s+= (\$[0-9a-f]+)\s*(.*)$')
CMT = re.compile(r'^\s*<span class="c">;( *)(.*)</span>$')
BANK = re.compile(r'^<span id="(bank[0-9a-f]+)" class="l">; =+</span>$')
G = re.compile(r'^<span class="g" title="[^"]*">(.*)</span>$')
KEYED = re.compile(r'^(called from|jumped to from|read by|written by|entry point|hardware|'
                   r'referenced by|used by|table of|pointer table)\b[^:]{0,24}:')

out = []
banks = []            # (id, text, named count)
para = None           # open comment paragraph [text, ...]
run = []              # pending unlabelled data rows
cur_bank = None
sect_open = False


def flush_para():
    global para
    if para:
        out.append('<p class="c">' + re.sub(r'(\w)- (?=\w)', r'\1-', ' '.join(para)) + '</p>')
    para = None


def flush_run():
    global run
    if not run:
        return
    if len(run) <= 3:
        out.extend(r[1] for r in run)
    else:
        out.append(run[0][1])
        out.append(f'<details class="d"><summary>{len(run) - 1} more rows of data, to ${run[-1][0]}</summary>')
        out.extend(r[1] for r in run[1:])
        out.append('</details>')
    run = []


def flush():
    flush_para()
    flush_run()


def tidy(ins):
    """mnemonic + operand with the column padding removed."""
    m = re.match(r'^(\.?\w+)\s+(.*)$', ins)
    if not m:
        return re.sub(r'^(\.?\w+)', r'<b>\1</b>', ins)
    op, arg = m.groups()
    arg = re.sub(r'\s{2,}(;|<span class="c">;)', r'  \1', arg)
    return f'<b>{op}</b> {arg}'


def close_bank():
    global cur_bank
    flush()
    if cur_bank:
        out.append('</details>')
        cur_bank = None


def close_sect():
    global sect_open
    flush()
    if sect_open:
        out.append('</details>')
        sect_open = False


i = 0
while i < len(lines):
    ln = lines[i]
    i += 1
    g = ''
    m = G.match(ln)
    if m:
        ln, g = m.group(1), ' g'
    if not ln.strip():
        flush()
        continue
    m = BANK.match(ln)
    if m:
        close_sect()
        close_bank()
        info = []
        while i < len(lines) and lines[i].startswith(';') and '====' not in lines[i]:
            info.append(lines[i][1:].strip())
            i += 1
        i += 1                              # closing rule
        name = info[0].split('(')[0].strip()
        rng = re.search(r'at (\$[0-9a-f]+-\$[0-9a-f]+)', info[1]).group(1) if len(info) > 1 else ''
        cur_bank = m.group(1)
        banks.append([cur_bank, name, rng, 0, 0])
        out.append(f'<details class="bank" id="{cur_bank}"><summary><span class="bn">{name}</span> '
                   f'<span class="br">{rng}</span></summary>')
        out.append('<p class="bi">' + '<br>'.join(info[1:]) + '</p>')
        continue
    if ln.startswith('*'):
        continue
    if ln.startswith('; -----'):
        close_sect()
        t = ln.strip('; -')
        if t.startswith('PRG banks'):
            while i < len(lines) and lines[i].startswith('; <a'):
                i += 1                      # rebuilt as the bank index
            continue
        op = ' open' if t.startswith('RAM map') else ''
        out.append(f'<details class="sect"{op}><summary>{t}</summary>')
        sect_open = True
        continue
    m = CMT.match(ln)
    if m:
        flush_run()
        sp, text = m.groups()
        if para is not None and len(sp) >= 2 and not KEYED.match(text):
            para.append(text)
        else:
            flush_para()
            para = [text]
        continue
    if ln.startswith(';'):
        flush()
        out.append(f'<p class="c">{ln[1:].strip()}</p>')
        continue
    m = LONE.match(ln)
    if m:
        flush()
        out.append(f'<div class="lb" id="{m.group(1)}">{m.group(1)}</div>')
        if cur_bank and not re.match(r'^[LD][0-9a-f]{0,2}_', m.group(1)):
            banks[-1][3] += 1
        continue
    m = EQ.match(ln)
    if m:
        flush()
        lid, lname, plain, val, tail = m.groups()
        name = f'<span class="lb" id="{lid}">{lname}</span>' if lid else f'<span class="hw">{plain}</span>'
        c = CMT.match(tail)
        out.append(f'<div class="eq">{name} <span class="a">{val}</span></div>')
        if c:
            para = [c.group(2)]
        elif tail:
            out.append(f'<p class="c">{tail}</p>')
        continue
    m = CODE.match(ln)
    if m:
        addr, raw, lid, ins = m.groups()
        is_data = ins.startswith('.byte') and not lid
        if not is_data:
            flush()
        else:
            flush_para()
        if lid:
            out.append(f'<div class="lb{g}" id="{lid}">{lid}</div>')
            if cur_bank and not re.match(r'^[LD][0-9a-f]{0,2}_', lid):
                banks[-1][3] += 1
        if cur_bank and not ins.startswith('.'):
            banks[-1][4] += len(raw.split())
        row = f'<div class="i{g}"><span class="a">{addr}</span><span class="b">{raw.strip()} </span>{tidy(ins)}</div>'
        if is_data:
            run.append((addr, row))
        else:
            out.append(row)
        continue
    flush()
    out.append(f'<div class="i">{ln}</div>')
close_sect()
close_bank()

idx = ['<nav class="banks" aria-label="PRG banks">']
for bid, name, rng, named, code in banks:
    idx.append(f'<a href="#{bid}"><span class="bn">{name.replace("Bank ", "")}</span>'
               f'<span class="br">{rng}</span><span class="bk">{code:,} code bytes</span>'
               f'<span class="bm">{named} named</span></a>')
idx.append('</nav>')

CSS = open(sys.argv[0].replace('mk.py', 'phone.css')).read()
JS = open(sys.argv[0].replace('mk.py', 'phone.js')).read()
page = f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{title} disassembly</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
{CSS}
</style>
</head>
<body>
<header>
<p class="eyebrow">NES · mapper 4 (MMC3) · 256 KB PRG</p>
<h1>{title}</h1>
<p class="lede">Annotated 6502 disassembly, laid out for a phone. Machine-generated; names and comments come from emulator experiments.</p>
<div class="find">
<label for="q">Find a name</label>
<input id="q" type="search" placeholder="Player_, Obj_HP, NMI…" autocomplete="off" autocapitalize="off" spellcheck="false">
<ul id="hits"></ul>
</div>
<div class="opts">
<label><input type="checkbox" id="showbytes"> Show raw bytes</label>
<button type="button" id="named">Jump to a named routine</button>
</div>
</header>
<details class="about"><summary>About this listing</summary>
{chr(10).join(paras)}
</details>
<h2>PRG banks</h2>
{chr(10).join(idx)}
<h2>Listing</h2>
<main>
{chr(10).join(out)}
</main>
<script>
{JS}
</script>
</body>
</html>
'''
open(sys.argv[2], 'w').write(page)
print(len(page), 'bytes;', len(out), 'rows;', len(banks), 'banks')
