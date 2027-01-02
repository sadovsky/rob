-- trace.lua: what each processor runs, reads and writes, by MAME's Lua console. Started by trace.py,
-- which puts a table CFG = {out=..., cpus={{tag,mame,pcbits}...}, trace=true} and the play script around it.
if ARC_RUNNING then return end        -- MAME starts the script again after every reset of the machine
ARC_RUNNING = true
do local p = print; function print(...) p(...); io.stdout:flush() end end
local m = manager.machine
local seen, keep = {}, {}
frame = 0
mem = m.devices[CFG.cpus[1].mame].spaces["program"]

local function tap(c)
  local cpu = m.devices[c.mame]
  local pc, full = cpu.state["CURPC"], cpu.state["PC"]
  local ran, edge, rd, wr, pr, pw = {}, {}, {}, {}, {}, {}
  local last, n = 0, 0
  seen[c.tag] = {ran = ran, edge = edge, rd = rd, wr = wr, pr = pr, pw = pw}
  local sp = cpu.spaces["program"]
  local top = sp.address_mask
  if c.wide then                       -- a 68000: 16-bit bus, and it reads ahead. CURPC is right during every access
    local rw = {}
    seen[c.tag].rw = rw
    local function step(p)
      if p ~= last then
        if not ran[p] then ran[p] = frame end
        local k = last << 24 | p
        if not edge[k] then edge[k] = true end
        last = p
      end
    end
    keep[#keep + 1] = sp:install_read_tap(0, top, "r" .. c.tag, function(a, _, mask)
      local p = pc.value
      step(p)
      if a >= p and a < p + 14 then return end
      local k = p << 24 | a
      if mask == 0xffff then if not rw[k] then rw[k] = true end
      else if mask == 0xff then k = k + 1 end; if not rd[k] then rd[k] = true end end
    end)
    keep[#keep + 1] = sp:install_write_tap(0, top, "w" .. c.tag, function(a, _, mask)
      local p = pc.value
      step(p)
      local k = p << 24 | (mask == 0xff and a + 1 or a)
      if not wr[k] then wr[k] = true end
    end)
    -- a board that rearranges its address map while it runs takes the taps away with the old map: put them back
    local taps, busy = {keep[#keep - 1], keep[#keep]}, false
    keep[#keep + 1] = sp:add_change_notifier(function()
      if busy then return end
      busy = true
      for _, t in ipairs(taps) do t:reinstall() end
      busy = false
    end)
    return
  end
  if c.sizes and c.at then             -- a 6800: CURPC stands on the byte being read, operands too. Count them as well
    local at, size, left = 0, 0, 0
    keep[#keep + 1] = sp:install_read_tap(0, top, "r" .. c.tag, function(a, v)
      if left > 0 and a == at + size - left then left = left - 1; return end
      if a ~= pc.value then rd[at << 24 | a] = true; return end
      if not ran[a] then ran[a] = frame end
      edge[at << 24 | a] = true
      at, size = a, c.sizes:byte(v + 1) - 48
      left = size - 1
    end)
    keep[#keep + 1] = sp:install_write_tap(0, top, "w" .. c.tag, function(a) wr[at << 24 | a] = true end)
    return
  end
  if c.sizes then                      -- CURPC is already past the byte read: count the bytes of each instruction instead
    local at, left = 0, 0
    keep[#keep + 1] = sp:install_read_tap(0, top, "r" .. c.tag, function(a, v)
      if a + 1 ~= pc.value then rd[at << 24 | a] = true; return end
      if left > 0 then left = left - 1; return end
      if not ran[a] then ran[a] = frame end
      edge[at << 24 | a] = true
      at, left = a, c.sizes:byte(v + 1) - 49
    end)
    return
  end
  if c.over then                       -- RAM under a ROM (Williams boards): which of the two a read gets is the program's choice
    local o, off = c.over, 0x10000
    keep[#keep + 1] = sp:install_read_tap(0, top, "r" .. c.tag, function(a)
      local p = pc.value
      if a == p then
        if a < o.size and off ~= 0 then return end
        if not ran[p] then ran[p] = frame end
        local k = last << 24 | p
        if not edge[k] then edge[k] = true end
        last = p
      else
        local k = p << 24 | (a < o.size and a + off or a)
        if not rd[k] then rd[k] = true end
      end
    end)
    keep[#keep + 1] = sp:install_write_tap(0, top, "w" .. c.tag, function(a, v)
      local k = pc.value << 24 | (a < o.size and a + 0x10000 or a)
      if not wr[k] then wr[k] = true end
      if a >= o.lo and a <= o.hi then off = v >> o.bit & 1 == 1 and 0 or 0x10000 end
    end)
    return
  end
  if c.banks then                      -- banks of ROM in a window: the number of the bank in front of each address in it
    local b, n = c.banks, 0
    local lo, hi = b.lo, b.hi
    local cur = 0                      -- the instruction at work, with the bank it came from
    keep[#keep + 1] = sp:install_read_tap(0, top, "r" .. c.tag, function(a)
      local p = pc.value
      local q = (a >= lo and a <= hi) and n | a or a
      if a == p then
        if not ran[q] then ran[q] = frame end
        local k = cur << 24 | q
        if not edge[k] then edge[k] = true end
        cur = q
      else
        local k = cur << 24 | q
        if not rd[k] then rd[k] = true end
      end
    end)
    keep[#keep + 1] = sp:install_write_tap(0, top, "w" .. c.tag, function(a, v)
      local k = cur << 24 | a
      if not wr[k] then wr[k] = true end
      if a == b.reg then n = ((v & b.mask) >> b.shift) << 16 end
    end)
    return
  end
  keep[#keep + 1] = sp:install_read_tap(0, top, "r" .. c.tag, function(a)
    local p = pc.value
    if a == p then
      if not ran[p] then ran[p] = frame end
      local k = last << 24 | p
      if not edge[k] then edge[k] = true end
      last = p
    else
      local k = p << 24 | a
      if not rd[k] then rd[k] = true end
    end
  end)
  keep[#keep + 1] = sp:install_write_tap(0, top, "w" .. c.tag, function(a)
    local k = pc.value << 24 | a
    if not wr[k] then wr[k] = true end
  end)
  local op = cpu.spaces["opcodes"]      -- a board that scrambles its opcodes: they are fetched from here
  if op then
    keep[#keep + 1] = op:install_read_tap(0, op.address_mask, "o" .. c.tag, function(a)
      local p = pc.value
      if a == p then
        if not ran[p] then ran[p] = frame end
        local k = last << 24 | p
        if not edge[k] then edge[k] = true end
        last = p
      end
    end)
  end
  local io = cpu.spaces["io"]
  if io then
    keep[#keep + 1] = io:install_read_tap(0, io.address_mask, "pr" .. c.tag, function(a) pr[pc.value << 24 | a] = true end)
    keep[#keep + 1] = io:install_write_tap(0, io.address_mask, "pw" .. c.tag, function(a) pw[pc.value << 24 | a] = true end)
  end
end
if CFG.trace then for _, c in ipairs(CFG.cpus) do tap(c) end end
if CFG.trace then collectgarbage("stop") end   -- see README: MAME crashes in the map change notifier, and less so without collection

-- helpers for play scripts ---------------------------------------------------------------------
local fields = {}
for _, port in pairs(m.ioport.ports) do
  for name, f in pairs(port.fields) do fields[name] = f end
end
local held = {}
function input(names)                 -- input("P1 Right,P1 Button 1"): hold exactly these
  for n in pairs(held) do fields[n]:clear_value() end
  held = {}
  for n in names:gmatch("[^,]+") do
    if not fields[n] then error("no input " .. n) end
    fields[n]:set_value(1); held[n] = true
  end
end
function wait(n) for _ = 1, n do coroutine.yield() end end
function press(names, n) input(names); wait(n or 4); input("") end
function rd(a) return mem:read_u8(a) end
function wr(a, v) mem:write_u8(a, v) end
function snap(name) m.video:snapshot() ; print("snapshot " .. name .. " at frame " .. frame) end
function dumpfile(name, a, b)
  local f = io.open(name, "wb"); for i = a, b do f:write(string.char(rd(i))) end; f:close()
end

local function save()
  if not CFG.trace then return end
  local f = assert(io.open(CFG.out, "w"))
  for tag, t in pairs(seen) do
    for kind, set in pairs(t) do
      for k, v in pairs(set) do f:write(tag, " ", kind, " ", string.format("%x", k), kind == "ran" and " " .. v or "", "\n") end
    end
  end
  f:write("frames ", frame, "\n"); f:close()
end

function start(play)
  local co = coroutine.create(function() play() end)
  local over = false
  keep[#keep + 1] = emu.add_machine_frame_notifier(function()
    frame = frame + 1
    if over then return end
    if CFG.trace and frame % 2000 == 0 then save() end     -- so that a crash costs 2000 frames at most
    local ok, err = coroutine.resume(co)
    if not ok then print("play script: " .. tostring(err)) end
    if not ok or coroutine.status(co) == "dead" then over = true; save(); print("frames " .. frame); m:exit() end
  end)
end
