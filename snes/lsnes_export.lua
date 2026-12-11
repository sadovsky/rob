-- lsnes_export.lua: turn a list of controller reads (what snes/tas.py works
-- in) into an lsnes movie, the format TAS movies for the SNES are published
-- in. The opposite direction of lsnes_reads.lua.
--
-- lsnes records a new movie from power-on while this script holds the pad,
-- every frame, in the state the game's next controller read should return.
-- A frame where the game does not read the pad just repeats the value. Every
-- read is checked against the list as it happens.
--
-- One read can still be on its way when a frame starts: lsnes ends its frame
-- a little after the console has latched the pad, and a game whose interrupt
-- handler is busy reads that latch only in the next frame. The pad then has
-- to be set one value further on. The script sees this case two ways: the
-- interrupt handler (found through the vector in the ROM) is still running
-- and has not read yet, or the previous frame's read came before its latch
-- outside the handler. Both are guesses about what the game will do next, so
-- look at the summary line: wrong reads mean a guess failed.
--
--   set EXPORT_VALUES=values.txt   one hex controller word per read
--   set EXPORT_AT=80946A           address (hex, on the bus) of the instruction
--                                  that runs right after the game has stored
--                                  the controller word
--   set EXPORT_PAD=008B            where it stored it (hex offset in WRAM)
--   set EXPORT_FORCE=8584AA=0080   optional: while the game executes this
--                                  address (a loop that polls the controller
--                                  itself, waiting for any button), hold this
--                                  controller word instead
--   set EXPORT_OUT=out.lsmv        movie to write
--   lsnes-bsnes.exe --rom=game.sfc --lua=lsnes_export.lua
--
-- Output: the movie, and export.txt: one line per read that did not return
-- the wanted value (read number, frame, wanted, got), then a summary line.
-- From WSL, list the variables in WSLENV so they reach the Windows program.

local function env(name, default)
  local v = os.getenv(name)
  if v == nil or v == "" then return default end
  return v
end

local values = {}
for line in io.lines(env("EXPORT_VALUES")) do
  local v = line:match("%x+")
  if v then values[#values + 1] = tonumber(v, 16) end
end
local AT = tonumber(env("EXPORT_AT"), 16)
local PAD = tonumber(env("EXPORT_PAD"), 16)
local OUT = env("EXPORT_OUT", "out.lsmv")
local report = io.open("export.txt", "w")
local reads, bad, frames, done = 0, 0, 0, false
local forced, forcedFor = nil, 0

-- bit of the controller word for lsnes's gamepad buttons 0..11
-- (B Y select start up down left right A X L R)
local bits = {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4}

-- where the read of the frame stands (see the note at the top)
local nmiOpen, nmiRead, nmiS = false, false, 0
local latched, early, earlyBefore = false, false, false

memory.registerexec("BUS", memory.readword("BUS", 0x00FFEA), function()
  nmiOpen, nmiRead, nmiS = true, false, memory.getregister("s")
end)

function on_latch() latched = true end

local function pending()
  if nmiOpen and memory.getregister("s") > nmiS then nmiOpen = false end
  if nmiOpen then return not nmiRead end
  return earlyBefore
end

memory.registerexec("BUS", AT, function()
  if done then return end
  if nmiOpen and memory.getregister("s") <= nmiS then nmiRead = true
  elseif not latched then early = true end
  reads = reads + 1
  local got = memory.readword("WRAM", PAD)
  if got ~= values[reads] then
    bad = bad + 1
    if bad <= 200 then
      report:write(string.format("%d %d %04X %04X\n", reads, movie.currentframe(), values[reads], got))
    end
  end
  if reads >= #values then done = true end
end)

local force = env("EXPORT_FORCE")
if force then
  local a, v = force:match("^(%x+)=(%x+)$")
  local value = tonumber(v, 16)
  memory.registerexec("BUS", tonumber(a, 16), function() forced = value; forcedFor = 2 end)
end

function on_input(subframe)
  if subframe or done then return end
  local v = values[reads + (pending() and 2 or 1)] or 0
  earlyBefore, early, latched = early, false, false
  if forcedFor > 0 then v = forced; forcedFor = forcedFor - 1 end
  for i = 1, 12 do
    input.set2(1, 0, i - 1, math.floor(v / 2 ^ bits[i]) % 2)
  end
end

function on_frame_emulated()
  frames = frames + 1
  if done then
    report:write(string.format("%d reads, %d frames, %d wrong\n", reads, frames, bad))
    report:close()
    exec("save-movie " .. OUT)
    exec("quit-emulator")
  end
end

-- lsnes may come up paused; unpause if nothing has run after three seconds
function on_timer()
  if frames == 0 then exec("pause-emulator"); set_timer_timeout(3000000) end
end

exec("enable-sound off")
exec("set-speed turbo")
set_timer_timeout(3000000)
