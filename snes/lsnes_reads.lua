-- lsnes_reads.lua: play a movie in lsnes (the emulator most SNES TAS movies
-- are recorded on) and write down what every controller read returned, so
-- snes/mesen_trace.lua can replay the run exactly with TRACE_INJECT.
--
-- A movie only plays back on the emulator it was made on: other emulators
-- take a different number of frames over loads, and the inputs slip. What the
-- game saw at each controller read does carry over, because the game's own
-- logic is the same everywhere.
--
--   set READS_MOVIE=movie.lsmv          (in the folder lsnes is started from)
--   set READS_AT=80946A                 address (hex, on the bus) of the
--                                       instruction that runs right after the
--                                       game has stored the controller word
--   set READS_PAD=008B                  where it stored it (hex offset in WRAM)
--   set READS_WATCH=0998,079B           optional: more WRAM words to log
--   set READS_FRAMES=222788             frames to play (the movie's length)
--   lsnes-bsnes.exe --rom=game.sfc --lua=lsnes_reads.lua
--
-- Output: reads.txt, one line per read: read number, movie frame, the value
-- read, then the watched words (all hex but the first two). lsnes opens its
-- window and closes it when done. From WSL, list the variables in WSLENV so
-- they reach the Windows program.

local function env(name, default)
  local v = os.getenv(name)
  if v == nil or v == "" then return default end
  return v
end

local AT = tonumber(env("READS_AT"), 16)
local PAD = tonumber(env("READS_PAD"), 16)
local FRAMES = tonumber(env("READS_FRAMES", "0"))
local watch = {}
for a in env("READS_WATCH", ""):gmatch("%x+") do watch[#watch + 1] = tonumber(a, 16) end

local out = io.open("reads.txt", "w")
local frames, reads = 0, 0

memory.registerexec("BUS", AT, function()
  reads = reads + 1
  local parts = {reads, movie.currentframe(), string.format("%04X", memory.readword("WRAM", PAD))}
  for _, a in ipairs(watch) do parts[#parts + 1] = string.format("%04X", memory.readword("WRAM", a)) end
  out:write(table.concat(parts, " ") .. "\n")
end)

function on_frame_emulated()
  frames = frames + 1
  if frames % 500 == 0 then out:flush() end
  if FRAMES > 0 and frames >= FRAMES then out:close(); exec("quit-emulator") end
end

-- a movie loaded from a script starts paused; unpause once it is in
function on_timer()
  if frames == 0 then exec("pause-emulator"); set_timer_timeout(3000000) end
end

exec("load-movie " .. env("READS_MOVIE"))
exec("enable-sound off")
exec("set-speed turbo")
set_timer_timeout(3000000)
