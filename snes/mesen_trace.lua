-- mesen_trace.lua: play a per-frame input file in Mesen 2 (headless) and save
-- the code/data log that snes/cdl.py reads.
--
--   TRACE_DIR=/abs/out TRACE_INPUT=inputs.txt TRACE_FRAMES=20000 \
--   Mesen --testrunner --timeout=600 --debug.scriptWindow.allowIoOsAccess=true \
--         /abs/path/mesen_trace.lua /abs/path/game.sfc
--
-- Mesen needs a controller plugged in: put
--   {"Snes":{"RamPowerOnState":"AllZeros","Port1":{"Type":"SnesController"},
--            "Port2":{"Type":"SnesController"}}}
-- in settings.json next to the Mesen binary (that also keeps its files out of
-- the home folder; the RAM setting makes two runs give the same log). Delete Saves/<rom>.srm first when the run must start
-- without a save file.
--
-- Environment:
--   TRACE_DIR     folder for the outputs (required)
--   TRACE_INPUT   input file inside TRACE_DIR: one line per frame, pads
--                 separated by "|", twelve characters per pad in the order
--                 B Y Select Start Up Down Left Right A X L R, "." = released.
--                 This is the body of an lsnes movie's `input` member with
--                 everything up to the first "|" removed. Leave it unset to
--                 run with no input (many games then play their own demos).
--   TRACE_FRAMES  frames to run (default: the length of the input file)
--   TRACE_DELAY   "1" or "0:1,8400:60": from emulator frame 8400 on, the
--                 movie runs 60 frames behind the emulator. A movie recorded
--                 on another emulator drifts at loading screens; this is the
--                 manual correction.
--   TRACE_INJECT  "809468,values.txt": replace what the game reads from the
--                 controller. The address (hex) is the instruction that runs
--                 right after the game has loaded the controller register
--                 into A; values.txt (in TRACE_DIR) has one hex value per
--                 line, the value the n-th such read returned on the
--                 emulator the movie was recorded on. The n-th read here is
--                 given the same value, whatever frame it falls on, so
--                 loading and lag frames of different length cannot shift
--                 the movie. TRACE_INPUT is then not used, and the run ends
--                 when the values run out. Between reads the pad itself is
--                 held in the state the next read will return, for code that
--                 polls the register elsewhere and only waits for a button.
--   TRACE_AT      "80946A": with TRACE_WATCH, write one line to <tag>.sync
--                 every time this address is executed (count, frame, the
--                 watched values in hex), to compare two emulators at the
--                 same point of the program.
--   TRACE_WATCH   "7E0010:2,7E0100:1": addresses (hex) and sizes to log to
--                 <tag>.log whenever any of them changes
--   TRACE_TAG     output name (default "trace"): <tag>.cdl, <tag>.log

local DIR = os.getenv("TRACE_DIR")
local TAG = os.getenv("TRACE_TAG") or "trace"
local names = {"b", "y", "select", "start", "up", "down", "left", "right", "a", "x", "l", "r"}

local frames = {}
if os.getenv("TRACE_INPUT") then
  for line in io.lines(DIR .. "/" .. os.getenv("TRACE_INPUT")) do frames[#frames + 1] = line end
end
local total = tonumber(os.getenv("TRACE_FRAMES") or "0")
if total == 0 then total = #frames end

local segs = {}
local spec = os.getenv("TRACE_DELAY") or "0"
if not spec:find(":") then spec = "0:" .. spec end
for at, d in spec:gmatch("(%d+):(-?%d+)") do segs[#segs + 1] = {tonumber(at), tonumber(d)} end
local function delay(f)
  local d = 0
  for _, s in ipairs(segs) do if f >= s[1] then d = s[2] end end
  return d
end

local watch = {}
for addr, size in (os.getenv("TRACE_WATCH") or ""):gmatch("(%x+):(%d)") do
  watch[#watch + 1] = {tonumber(addr, 16), tonumber(size)}
end

-- controller reads replaced by recorded values
local inject, injected = nil, 0
if os.getenv("TRACE_INJECT") then
  local addr, file = os.getenv("TRACE_INJECT"):match("^(%x+),(.+)$")
  inject = {}
  for line in io.lines(DIR .. "/" .. file) do inject[#inject + 1] = tonumber(line:match("%x+"), 16) end
  local a = tonumber(addr, 16)
  emu.addMemoryCallback(function()
    injected = injected + 1
    local v = inject[injected]
    if v then emu.setState({["cpu.a"] = v}) end
  end, emu.callbackType.exec, a, a, emu.cpuType.snes, emu.memType.snesMemory)
end

local log = io.open(DIR .. "/" .. TAG .. ".log", "w")
local frame, last = 0, ""
local MEM = emu.memType.snesMemory

local synclog, hits = nil, 0
if os.getenv("TRACE_AT") then
  synclog = io.open(DIR .. "/" .. TAG .. ".sync", "w")
  local a = tonumber(os.getenv("TRACE_AT"), 16)
  emu.addMemoryCallback(function()
    hits = hits + 1
    local parts = {hits, frame}
    for _, w in ipairs(watch) do
      parts[#parts + 1] = string.format("%X", w[2] == 2 and emu.readWord(w[1], MEM) or emu.read(w[1], MEM))
    end
    synclog:write(table.concat(parts, " ") .. "\n")
    if hits % 2000 == 0 then synclog:flush() end
  end, emu.callbackType.exec, a, a, emu.cpuType.snes, emu.memType.snesMemory)
end

-- bit of the controller word for each button, in the order of `names`
local bits = {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4}

emu.addEventCallback(function()
  if inject then
    -- hold the pad in the state the next recorded read will return, so code
    -- that polls the register somewhere else (a "press any button" loop)
    -- sees it too
    local v = inject[injected + 1] or 0
    local t = {}
    for i = 1, 12 do t[names[i]] = (v >> bits[i]) & 1 == 1 end
    emu.setInput(t, 0)
    return
  end
  local line = frames[frame + 1 - delay(frame)]
  local col = 1
  for port = 0, 1 do
    -- a pad the movie has no column for is left alone
    if port == 0 or (line ~= nil and #line >= col + 11) then
      local t = {}
      for i = 1, 12 do
        local c = line ~= nil and line:sub(col + i - 1, col + i - 1) or "."
        t[names[i]] = c ~= "." and c ~= ""
      end
      emu.setInput(t, port)
    end
    col = col + 13
  end
end, emu.eventType.inputPolled)

emu.addEventCallback(function()
  frame = frame + 1
  if #watch > 0 then
    local parts = {}
    for _, w in ipairs(watch) do
      local v = w[2] == 2 and emu.readWord(w[1], MEM) or emu.read(w[1], MEM)
      parts[#parts + 1] = string.format("%06X=%0" .. (w[2] * 2) .. "X", w[1], v)
    end
    local s = table.concat(parts, " ")
    if s ~= last then log:write(frame .. " " .. s .. "\n"); log:flush(); last = s end
  end
  if (total > 0 and frame >= total) or (inject and injected >= #inject) then
    local cdl = emu.getCdlData(emu.memType.snesPrgRom)
    local f = io.open(DIR .. "/" .. TAG .. ".cdl", "wb")
    local buf = {}
    for i = 0, #cdl do
      buf[#buf + 1] = string.char(cdl[i])
      if #buf == 65536 then f:write(table.concat(buf)); buf = {} end
    end
    f:write(table.concat(buf)); f:close()
    log:write("end " .. frame .. " frames\n"); log:close()
    if synclog then synclog:close() end
    emu.stop(0)
  end
end, emu.eventType.endFrame)
