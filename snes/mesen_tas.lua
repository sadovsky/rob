-- mesen_tas.lua: run a game in Mesen 2 under the control of another program
-- (snes/tas.py): feed it controller values, save and restore the machine,
-- read and write memory. This is the "try some inputs, look, rewind" loop a
-- tool-assisted run is built with.
--
-- Time is counted in controller reads, not video frames. TAS_SITE is the
-- address of the instruction that runs right after the game has loaded the
-- controller register into A (the same address TRACE_INJECT takes in
-- mesen_trace.lua). Each time the game gets there it is handed the next value
-- of the current `run`; when the values run out the emulator stops at that
-- instruction and waits for the next command. Lag and loading frames, where
-- the game does not read the pad, pass by on their own.
--
--   TAS_PORT=5555 TAS_SITE=809468 Mesen --testrunner --timeout=100000 \
--     --debug.scriptWindow.allowIoOsAccess=true \
--     --debug.scriptWindow.allowNetworkAccess=true \
--     --debug.scriptWindow.scriptTimeout=100000 mesen_tas.lua game.sfc
--
-- The script connects to 127.0.0.1:TAS_PORT and answers one line per command:
--   watch 7E0998:2,7E05E5:2   values to report (hex address:size)
--   run 0080 0080 0000        hand out these controller words (hex), stop at
--                             the next read; answer "ok frame reads w1 w2 .."
--   trace 0080 0080           the same, with one "t frame reads w1 .." line
--                             for every read before the "ok" line
--   save                      keep the machine state; answer "ok id"
--   load id                   go back to a kept state
--   drop id                   forget a kept state
--   status                    answer "ok frame reads w1 w2 .." for where it is
--   store id path             write a kept state to a file
--   fetch path                read a state from a file; answer "ok id"
--   r 7E0AF6 2                read bytes; answer "ok hex"
--   w 7E0AF6 3412             write bytes
--   stall 1200                frames without a controller read before a run
--                             is given up ("stall frame reads ..."); only
--                             load and fetch+load make sense after that
--   shot path                 save the picture as PNG
--   film path                 from now on append every frame's picture (PNG) to
--                             path, for a video (ffmpeg -f image2pipe -c:v png)
--   film                      stop that
--   cdl path                  save the code/data log
--   quit
-- States can only be taken where the emulator stops, so "load" always lands
-- at a controller read. At one stop, save before writing memory: Mesen gives
-- only one state per stop.

local socket = require("socket.core")
local conn = socket.tcp()
assert(conn:connect("127.0.0.1", tonumber(os.getenv("TAS_PORT"))))
conn:settimeout(nil)
conn:setoption("tcp-nodelay", true)

local SITE = tonumber(os.getenv("TAS_SITE"), 16)
local MEM = emu.memType.snesMemory
local names = {"b", "y", "select", "start", "up", "down", "left", "right", "a", "x", "l", "r"}
local bits = {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4}

local watch = {}
local states, counters, nstates = {}, {}, 0
local queue, qi, tracing = {}, 0, false
local frame, reads, idle, stallAfter = 0, 0, 0, 1200
local stalled, pad = false, 0
local here, dirty = nil, false     -- the state taken at the current stop
local created, hop = false, nil     -- see "load"
local film = nil                    -- see "film"

local function send(s) conn:send(s .. "\n") end

local function status(tag)
  local parts = {tag, frame, reads}
  for _, w in ipairs(watch) do
    parts[#parts + 1] = string.format("%X", w[2] == 2 and emu.readWord(w[1], MEM) or emu.read(w[1], MEM))
  end
  return table.concat(parts, " ")
end

-- answer commands until one starts the emulator again
local function serve()
  while true do
    local line = conn:receive("*l")
    if not line then emu.stop(0); return false end
    local cmd, rest = line:match("^(%S+)%s*(.*)$")
    if cmd == "run" or cmd == "trace" then
      if stalled then
        send("err load a state first")
      else
        queue, qi, tracing = {}, 0, cmd == "trace"
        for v in rest:gmatch("%x+") do queue[#queue + 1] = tonumber(v, 16) end
        if #queue == 0 then send("err no values") else return true end
      end
    elseif cmd == "watch" then
      watch = {}
      for addr, size in rest:gmatch("(%x+):(%d)") do watch[#watch + 1] = {tonumber(addr, 16), tonumber(size)} end
      send("ok")
    elseif cmd == "save" then
      -- Mesen gives one state per stop (a second createSavestate in the
      -- same callback ends the callback), so further saves share the first
      if created and dirty then
        send("err memory was written after a save at this stop")
      else
        if not here or dirty then here = emu.createSavestate(); created, dirty = true, false end
        nstates = nstates + 1
        states[nstates] = here
        counters[nstates] = {frame, reads}
        send("ok " .. nstates)
      end
    elseif cmd == "load" then
      local id = tonumber(rest)
      if not states[id] then
        send("err no such state")
      elseif created then
        -- Mesen refuses to load in a callback that has created a state (the
        -- callback just ends). Let this one end and load from the callback
        -- of the bytes that follow, which is a new one.
        hop = id
        return false
      else
        emu.loadSavestate(states[id])
        here, dirty = states[id], false
        frame, reads = counters[id][1], counters[id][2]
        stalled, idle = false, 0
        send("ok")
      end
    elseif cmd == "status" then
      send(status("ok"))
    elseif cmd == "drop" then
      states[tonumber(rest)] = nil
      send("ok")
    elseif cmd == "store" then
      local id, path = rest:match("^(%d+)%s+(.+)$")
      id = tonumber(id)
      if states[id] then
        local f = assert(io.open(path, "wb"))
        f:write(counters[id][1] .. " " .. counters[id][2] .. "\n")
        f:write(states[id])
        f:close()
        send("ok")
      else
        send("err no such state")
      end
    elseif cmd == "fetch" then
      local f = io.open(rest, "rb")
      if f then
        local fr, rd = f:read("*l"):match("(%d+) (%d+)")
        nstates = nstates + 1
        states[nstates] = f:read("*a")
        counters[nstates] = {tonumber(fr), tonumber(rd)}
        f:close()
        send("ok " .. nstates)
      else
        send("err cannot open")
      end
    elseif cmd == "r" then
      local addr, n = rest:match("(%x+)%s+(%d+)")
      addr, n = tonumber(addr, 16), tonumber(n)
      local t = {}
      for i = 0, n - 1 do t[#t + 1] = string.format("%02X", emu.read(addr + i, MEM)) end
      send("ok " .. table.concat(t))
    elseif cmd == "w" then
      local addr, hex = rest:match("(%x+)%s+(%x+)")
      addr = tonumber(addr, 16)
      local i = 0
      for b in hex:gmatch("%x%x") do emu.write(addr + i, tonumber(b, 16), MEM); i = i + 1 end
      dirty = true
      send("ok")
    elseif cmd == "stall" then
      stallAfter = tonumber(rest)
      send("ok")
    elseif cmd == "shot" then
      local f = assert(io.open(rest, "wb"))
      f:write(emu.takeScreenshot())
      f:close()
      send("ok")
    elseif cmd == "film" then
      if film then film:close(); film = nil end
      if rest ~= "" then film = assert(io.open(rest, "wb")) end
      send("ok")
    elseif cmd == "cdl" then
      local cdl = emu.getCdlData(emu.memType.snesPrgRom)
      local f = assert(io.open(rest, "wb"))
      local buf = {}
      for i = 0, #cdl do
        buf[#buf + 1] = string.char(cdl[i])
        if #buf == 65536 then f:write(table.concat(buf)); buf = {} end
      end
      f:write(table.concat(buf))
      f:close()
      send("ok")
    elseif cmd == "quit" then
      send("ok")
      emu.stop(0)
      return false
    else
      send("err unknown command")
    end
  end
end

local function give()
  here, dirty = nil, false
  qi = qi + 1
  pad = queue[qi]
  reads = reads + 1
  emu.setState({["cpu.a"] = pad})
end

-- the game has just read the controller
emu.addMemoryCallback(function()
  idle = 0
  created = false
  if stalled then return end
  if qi > 0 and qi < #queue then
    if tracing then send(status("t")) end
    give()
    return
  end
  send(status(qi == 0 and "ready" or "ok"))
  if serve() then give() end
end, emu.callbackType.exec, SITE, SITE, emu.cpuType.snes, emu.memType.snesMemory)

-- a load put off by "load": this runs for the bytes after the read site
emu.addMemoryCallback(function()
  if not hop then return end
  local id = hop
  hop, created = nil, false
  emu.loadSavestate(states[id])
  here, dirty = states[id], false
  frame, reads = counters[id][1], counters[id][2]
  stalled, idle = false, 0
  send("ok")
  if serve() then give() end
end, emu.callbackType.exec, SITE + 1, SITE + 4, emu.cpuType.snes, emu.memType.snesMemory)

-- between reads the pad is held in the state of the next value (or the last
-- one), for code that polls the register somewhere else
emu.addEventCallback(function()
  local v = queue[qi + 1] or pad
  local t = {}
  for i = 1, 12 do t[names[i]] = (v >> bits[i]) & 1 == 1 end
  emu.setInput(t, 0)
end, emu.eventType.inputPolled)

emu.addEventCallback(function()
  frame = frame + 1
  idle = idle + 1
  if film then film:write(emu.takeScreenshot()) end
  if not stalled and idle > stallAfter then
    stalled = true
    send(status("stall"))
  end
end, emu.eventType.endFrame)

-- a stalled run can only be left by loading a state, which Mesen allows here
emu.addEventCallback(function()
  if stalled then
    if serve() then give() end
  end
end, emu.eventType.startFrame)
