# Writing a "How GAME runs" overview page

One page per deeply annotated game. It sets what players are told about the
game beside what the annotated disassembly shows, and draws how the game
runs. The model to follow is an existing overview page in the output
repo (any page in `~/code/dissassembly/NES/overview/`): read it
first, whole, and reuse its CSS, structure and tone.

## Inputs for game SLUG

- `games/annotated/SLUG.labels.json`: the annotation. Keys are RAM
  (`$00xx`) or ROM (`bb:aaaa` or `$aaaa`) addresses, values `[name, comment]`.
  Keys listed under `_auto` are pipeline guesses: do not rely on them.
  `_meta.annotation` says how the pass was done. **This file is the only
  source of claims about the code.** Read all of it.
- `~/code/dissassembly/NES/json/SLUG.json`: `title`, `rom`, `stats`,
  `notes` (use `python3 -c` to print those keys; never read the whole file).
- `~/code/dissassembly/NES/analysis/shared/relatives.json`: for SLUG, the family it shares code with
  and its eight closest relatives by number of shared routines.
- Wikipedia, for how the game is described to players:
  `curl -s -A "listing-tool/1.0" "https://en.wikipedia.org/w/api.php?action=query&prop=extracts&explaintext=1&redirects=1&format=json&titles=ARTICLE"`
  Send nothing else in the request. If the article cannot be found, say so
  on the page and describe the game from the annotation alone.

## Output

`~/code/dissassembly/NES/overview/SLUG.html`, one self-contained HTML file
(inline CSS, inline SVG, no scripts needed, no external resources). It must
read well on a desktop and on a phone (the model page already does).

Sections, in this order:

1. Header: eyebrow (platform, publisher/year if Wikipedia gives it, mapper,
   PRG size), `<h1>How TITLE runs</h1>`, one-sentence lede, four fact tiles
   from `stats` and the annotation notes, link `../html/SLUG.html` ("Open
   the full listing").
2. **The game, as players know it**: one short quoted passage from the
   Wikipedia lead (a `<blockquote>`), then your own two-to-four sentence
   summary of the gameplay section, then the attribution line with a link
   to the article and "CC BY-SA 4.0".
3. **Where the code agrees**: six to ten cards. Each pairs a statement
   from the Wikipedia text (quoted exactly) with what the annotation shows
   about it, naming the routine or RAM byte and the observation. Say
   "Almost" or "Not quite" when the code differs from the description. End
   with one sentence listing described features not yet found in the code.
4. **From power-on to game over**: a hand-authored vertical SVG flow of
   the game's top-level states, using real routine names from the labels,
   with labelled loops. Caption says what it shows and anything the
   drawing leaves out.
5. **One sixtieth of a second**: the order of work in a frame as numbered
   lanes (game logic, vertical blank/NMI, IRQ if the game uses one). Some
   games run everything inside NMI, or have no IRQ: draw what this game does.
6. A table of **numbers that define the play** (speeds, health, damage,
   timers, per character or per weapon or per level, whichever the
   annotation has). Convert fixed-point to pixels per frame. Skip the
   section if the annotation has too little.
7. **Where things live in the cartridge**: the bank grid coloured by role
   with a legend that lists the banks of each role, for bank-switched
   games; for a single-bank game, a short list of address ranges instead.
8. Game-specific structure worth a picture (object table, slot map,
   random-number generator, password, encounter table...). One or two.
9. **Related games**: from relatives.json: the family, and the closest
   relatives with their shared-routine counts as a small table. One
   sentence on what that suggests. Note that prototypes and revisions
   count as separate games.
10. **What is not known**: honest gaps, taken from the annotation notes
    and from what you could not find.
11. The research-project note, copied verbatim from the model page.

## Rules

- Every statement about the code must come from a label comment. Do not
  add facts from memory about how the game works internally. If the
  annotation does not say it, it goes under "not known" or is left out.
  Keep "probably" where the comment says probably.
- Wikipedia is quoted and attributed; it is the only outside source.
- No screenshots, no game graphics, no sprite or tile data.
- Plain, direct sentences. No em-dash asides, no rhetorical questions.
  Numbers get units. Hex values keep the `$`.
- SVG: `viewBox` sized to content, `currentColor` strokes and text, text
  11-13 px, short labels, arrowhead marker with an id unique in the page.
  Leave room for labels: check that no label crosses a box edge.
- Check your page once: render it with
  `~/.cache/ms-playwright/chromium_headless_shell-1254/chrome-headless-shell-linux64/chrome-headless-shell --no-sandbox --hide-scrollbars --window-size=390,6000 --screenshot=/tmp/claude-1000/s/289083141510/scratchpad/ov-SLUG.png file://PATH`
  crop the figure regions with PIL, look at them with the Read tool, fix
  overlaps, and stop. Do not loop.
- Do not run emulators, do not edit any file other than your output pages,
  do not commit.

Report back, per game: the output path, the eight statements you paired,
and anything in the annotation that looked wrong or contradictory.
