; Skyfall: a small original NES game written as the example for this
; repository. Catch the falling stars, avoid the rocks. MIT licensed like
; the rest of the repo, so the ROM built from it can be shared freely.
;
; Build: python3 example/build.py   (writes example/skyfall.nes)

; ---- hardware ----
PPUCTRL   = $2000
PPUMASK   = $2001
PPUSTATUS = $2002
OAMADDR   = $2003
PPUSCROLL = $2005
PPUADDR   = $2006
PPUDATA   = $2007
SQ1_VOL   = $4000
SQ1_SWEEP = $4001
SQ1_LO    = $4002
SQ1_HI    = $4003
NOISE_VOL = $400c
NOISE_LO  = $400e
NOISE_HI  = $400f
DMC_FREQ  = $4010
OAMDMA    = $4014
SND_CHN   = $4015
JOY1      = $4016
JOY2      = $4017

; ---- zero page ----
Frame      = $00
NmiFlag    = $01
GameState  = $02      ; 0 title, 1 play, 2 game over
Pad        = $03      ; A B Select Start Up Down Left Right, A in bit 7
PadPrev    = $04
PadNew     = $05
Rng        = $06      ; two bytes
PlayerX    = $08
Lives      = $09
Score      = $0a      ; three decimal digits, hundreds first
SpawnTimer = $0d
FallSpeed  = $0e      ; pixels per frame, 1 to 4
HurtTimer  = $0f
HudDirty   = $10
Ptr        = $11      ; two bytes
StateTimer = $13
Caught     = $14      ; stars since the last speed-up

; ---- other RAM ----
Oam      = $0200
Obj_Type = $0300      ; 6 slots: 0 empty, 1 star, 2 rock
Obj_X    = $0306
Obj_Y    = $030c

PLAYER_Y = $c8
SLOTS    = 6

.org $c000

Reset:
  sei
  cld
  ldx #$40
  stx JOY2
  ldx #$ff
  txs
  inx
  stx PPUCTRL
  stx PPUMASK
  stx DMC_FREQ
  bit PPUSTATUS
Reset_Wait1:
  bit PPUSTATUS
  bpl Reset_Wait1
  lda #0
  tax
Reset_Clear:
  sta $00,x
  sta $0300,x
  inx
  bne Reset_Clear
Reset_Wait2:
  bit PPUSTATUS
  bpl Reset_Wait2
  jsr LoadPalette
  lda #$a5
  sta Rng
  sta Rng+1
  lda #$0f
  sta SND_CHN
  jsr Title_Enter

MainLoop:
  lda NmiFlag
  beq MainLoop
  lda #0
  sta NmiFlag
  jsr ReadPad
  jsr Rng_Step
  lda GameState
  asl a
  tax
  lda StateTable,x
  sta Ptr
  lda StateTable+1,x
  sta Ptr+1
  jmp (Ptr)

StateTable:
  .word State_Title, State_Play, State_Over

; ---- title ----
Title_Enter:
  jsr ScreenOff
  jsr ClearNametable
  lda #0
  jsr DrawString
  lda #1
  jsr DrawString
  jsr HideSprites
  lda #0
  sta GameState
  jmp ScreenOn

State_Title:
  lda PadNew
  and #$10
  beq State_Title_Done
  jsr Play_Enter
State_Title_Done:
  jmp MainLoop

; ---- play ----
Play_Enter:
  jsr ScreenOff
  jsr ClearNametable
  lda #2
  jsr DrawString
  lda #3
  jsr DrawString
  lda #$78
  sta PlayerX
  lda #3
  sta Lives
  lda #0
  sta Score
  sta Score+1
  sta Score+2
  sta Caught
  sta HurtTimer
  ldx #SLOTS-1
Play_Enter_Clear:
  sta Obj_Type,x
  dex
  bpl Play_Enter_Clear
  lda #1
  sta FallSpeed
  sta HudDirty
  sta GameState
  lda #30
  sta SpawnTimer
  jmp ScreenOn

State_Play:
  jsr Player_Move
  jsr Spawn_Tick
  jsr Objects_Update
  jsr Draw_Sprites
  lda Lives
  bne State_Play_Done
  jsr Over_Enter
State_Play_Done:
  jmp MainLoop

Player_Move:
  lda Pad
  and #$02
  beq Player_Move_Right
  lda PlayerX
  cmp #$0a
  bcc Player_Move_Right
  sbc #2
  sta PlayerX
Player_Move_Right:
  lda Pad
  and #$01
  beq Player_Move_Timer
  lda PlayerX
  cmp #$e6
  bcs Player_Move_Timer
  adc #2
  sta PlayerX
Player_Move_Timer:
  lda HurtTimer
  beq Player_Move_Done
  dec HurtTimer
Player_Move_Done:
  rts

; A new object appears when SpawnTimer runs out, if a slot is free.
Spawn_Tick:
  dec SpawnTimer
  bne Spawn_Done
  ldx FallSpeed
  lda Spawn_Delay,x
  sta SpawnTimer
  ldx #SLOTS-1
Spawn_Find:
  lda Obj_Type,x
  beq Spawn_Here
  dex
  bpl Spawn_Find
Spawn_Done:
  rts
Spawn_Here:
  ldy #1                ; star
  lda Rng+1
  and #$07
  cmp #3
  bcs Spawn_Kind
  iny                   ; three times in eight: rock
Spawn_Kind:
  tya
  sta Obj_Type,x
  lda Rng
  cmp #$e8
  bcc Spawn_NotRight
  sbc #$40
Spawn_NotRight:
  cmp #$08
  bcs Spawn_NotLeft
  adc #$10
Spawn_NotLeft:
  sta Obj_X,x
  lda #$10
  sta Obj_Y,x
  rts

Spawn_Delay:
  .byte 0, 40, 30, 22, 16

; Move every object down; at the player's height test for a catch or a hit.
Objects_Update:
  ldx #SLOTS-1
Objects_Loop:
  lda Obj_Type,x
  beq Objects_Next
  lda Obj_Y,x
  clc
  adc FallSpeed
  sta Obj_Y,x
  cmp #$d8
  bcs Objects_Remove
  cmp #PLAYER_Y-8
  bcc Objects_Next
  lda Obj_X,x
  sec
  sbc PlayerX
  clc
  adc #8
  cmp #$18
  bcs Objects_Next
  lda Obj_Type,x
  cmp #2
  beq Objects_Rock
  jsr Score_Add
  jmp Objects_Remove
Objects_Rock:
  jsr Player_Hit
Objects_Remove:
  lda #0
  sta Obj_Type,x
Objects_Next:
  dex
  bpl Objects_Loop
  rts

; One point; every ten stars the fall speed goes up, to a limit of 4.
Score_Add:
  inc Score+2
  lda Score+2
  cmp #10
  bcc Score_Counted
  lda #0
  sta Score+2
  inc Score+1
  lda Score+1
  cmp #10
  bcc Score_Counted
  lda #0
  sta Score+1
  inc Score
  lda Score
  cmp #10
  bcc Score_Counted
  lda #9
  sta Score
  sta Score+1
  sta Score+2
Score_Counted:
  lda #1
  sta HudDirty
  inc Caught
  lda Caught
  cmp #10
  bcc Score_Beep
  lda #0
  sta Caught
  lda FallSpeed
  cmp #4
  bcs Score_Beep
  inc FallSpeed
Score_Beep:
  lda #$9f
  sta SQ1_VOL
  lda #$08
  sta SQ1_SWEEP
  lda #$70
  sta SQ1_LO
  lda #$00
  sta SQ1_HI
  rts

; A rock costs a life unless the player was hit in the last second.
Player_Hit:
  lda HurtTimer
  bne Player_Hit_Done
  dec Lives
  lda #60
  sta HurtTimer
  lda #1
  sta HudDirty
  lda #$1f
  sta NOISE_VOL
  lda #$0a
  sta NOISE_LO
  lda #$00
  sta NOISE_HI
Player_Hit_Done:
  rts

Draw_Sprites:
  lda HurtTimer
  and #$04
  beq Draw_PlayerShown
  lda #$f8              ; blink while hurt
  bne Draw_PlayerY
Draw_PlayerShown:
  lda #PLAYER_Y
Draw_PlayerY:
  sta Oam
  sta Oam+4
  lda #1
  sta Oam+1
  lda #2
  sta Oam+5
  lda #0
  sta Oam+2
  sta Oam+6
  lda PlayerX
  sta Oam+3
  clc
  adc #8
  sta Oam+7
  ldx #SLOTS-1
  ldy #8
Draw_Loop:
  lda Obj_Type,x
  bne Draw_Object
  lda #$f8
  sta Oam,y
  bne Draw_Next
Draw_Object:
  clc
  adc #2
  sta Oam+1,y
  lda Obj_Type,x
  sec
  sbc #1
  sta Oam+2,y
  lda Obj_Y,x
  sta Oam,y
  lda Obj_X,x
  sta Oam+3,y
Draw_Next:
  iny
  iny
  iny
  iny
  dex
  bpl Draw_Loop
  rts

; ---- game over ----
Over_Enter:
  jsr ScreenOff
  lda #4
  jsr DrawString
  jsr HideSprites
  lda #2
  sta GameState
  lda #90
  sta StateTimer
  jmp ScreenOn

State_Over:
  lda StateTimer
  beq State_Over_Wait
  dec StateTimer
  jmp MainLoop
State_Over_Wait:
  lda PadNew
  and #$10
  beq State_Over_Done
  jsr Title_Enter
State_Over_Done:
  jmp MainLoop

; ---- shared routines ----
ReadPad:
  lda Pad
  sta PadPrev
  lda #1
  sta JOY1
  lsr a
  sta JOY1
  ldx #8
ReadPad_Loop:
  lda JOY1
  lsr a
  rol Pad
  dex
  bne ReadPad_Loop
  lda PadPrev
  eor #$ff
  and Pad
  sta PadNew
  rts

; 16-bit shift register, stepped once a frame.
Rng_Step:
  lsr Rng+1
  ror Rng
  bcc Rng_Done
  lda Rng+1
  eor #$b4
  sta Rng+1
Rng_Done:
  rts

ScreenOff:
  lda #0
  sta PPUCTRL
  sta PPUMASK
  rts

ScreenOn:
  bit PPUSTATUS
ScreenOn_Wait:
  bit PPUSTATUS
  bpl ScreenOn_Wait
  lda #0
  sta PPUSCROLL
  sta PPUSCROLL
  lda #$80
  sta PPUCTRL
  lda #$1e
  sta PPUMASK
  rts

ClearNametable:
  lda #$20
  sta PPUADDR
  lda #$00
  sta PPUADDR
  ldx #4
  tay
ClearNametable_Loop:
  sta PPUDATA
  iny
  bne ClearNametable_Loop
  dex
  bne ClearNametable_Loop
  rts

; A = string number. A string is a PPU address (high byte first), the
; text, and a zero.
DrawString:
  asl a
  tax
  lda StringTable,x
  sta Ptr
  lda StringTable+1,x
  sta Ptr+1
  ldy #0
  lda (Ptr),y
  sta PPUADDR
  iny
  lda (Ptr),y
  sta PPUADDR
  iny
DrawString_Loop:
  lda (Ptr),y
  beq DrawString_Done
  sta PPUDATA
  iny
  bne DrawString_Loop
DrawString_Done:
  rts

HideSprites:
  lda #$f8
  ldx #0
HideSprites_Loop:
  sta Oam,x
  inx
  inx
  inx
  inx
  bne HideSprites_Loop
  rts

LoadPalette:
  lda #$3f
  sta PPUADDR
  lda #$00
  sta PPUADDR
  ldx #0
LoadPalette_Loop:
  lda Palette,x
  sta PPUDATA
  inx
  cpx #32
  bne LoadPalette_Loop
  rts

; ---- interrupts ----
Nmi:
  pha
  txa
  pha
  tya
  pha
  lda #0
  sta OAMADDR
  lda #>Oam
  sta OAMDMA
  lda HudDirty
  beq Nmi_NoHud
  lda #$20
  sta PPUADDR
  lda #$47
  sta PPUADDR
  ldx #0
Nmi_Score:
  lda Score,x
  clc
  adc #$30
  sta PPUDATA
  inx
  cpx #3
  bne Nmi_Score
  lda #$20
  sta PPUADDR
  lda #$5a
  sta PPUADDR
  lda Lives
  clc
  adc #$30
  sta PPUDATA
  lda #0
  sta HudDirty
Nmi_NoHud:
  lda #0
  sta PPUSCROLL
  sta PPUSCROLL
  lda #$80
  sta PPUCTRL
  inc Frame
  lda #1
  sta NmiFlag
  pla
  tay
  pla
  tax
  pla
Irq:
  rti

; ---- data ----
Palette:
  .byte $0f,$30,$21,$11, $0f,$30,$21,$11, $0f,$30,$21,$11, $0f,$30,$21,$11
  .byte $0f,$30,$28,$11, $0f,$10,$00,$07, $0f,$30,$28,$11, $0f,$30,$28,$11

StringTable:
  .word Str_Title, Str_Press, Str_Score, Str_Lives, Str_Over

Str_Title:
  .byte $21,$0c, "SKYFALL", 0
Str_Press:
  .byte $22,$4a, "PRESS START", 0
Str_Score:
  .byte $20,$41, "SCORE", 0
Str_Lives:
  .byte $20,$54, "LIVES", 0
Str_Over:
  .byte $21,$cb, "GAME OVER", 0

.org $fffa
  .word Nmi, Reset, Irq
