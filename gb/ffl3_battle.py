#!/usr/bin/env python3
"""Print the battle rules of Final Fantasy Legend III (Game Boy, USA).

The rules are a program in the game's own language, in bank 0C (interpreter at
0C:4008), so the listing shows them as data. Final Fantasy Legend II uses the
same language with its code at other addresses: the entry points below and the
two address tables would have to be found for it.

    ffl3_battle.py "Final Fantasy Legend III (USA).gb" [more entry points in hex]
"""
import sys
if len(sys.argv) < 2:
    sys.exit(__doc__)
R=open(sys.argv[1],'rb').read()
if R[0x134:0x139] != b"SAGA3" or len(R) != 0x40000:
    sys.exit("not the Final Fantasy Legend III ROM")
C=lambda a:R[0x30000+a-0x4000]
W=lambda a:C(a)|C(a+1)<<8
CALL=[W(0x40CE+2*i) for i in range(8)]; GO=[W(0x40DE+2*i) for i in range(6)]
SZ=['b','w','t']
XO={0:'=',1:'*',2:'/',3:'+',4:'-',5:'&',6:'|',7:'nand?',8:'^',9:'~',0xA:'>>',0xB:'<<',0xC:'==',0xD:'<',0xE:'>',0xF:'<=',0x10:'>=',0x11:'-sat'}
NM={}
def v(c,x):
    n=NM.get(x,'C9%02X'%x)
    return n+('' if c==0 else '.'+SZ[c]) if c<3 else '[%s].%s'%(n,SZ[c-3])
def operand(a):
    c=C(a)>>5; a+=1
    if c<5: return v(c,C(a)),a+1
    if c==5: return 'rnd(%d)'%C(a) ,a+1
    if c==6: return '%d'%C(a),a+1
    return '$%04X'%W(a),a+2
def expr(a):
    s=''
    while 1:
        o=C(a)&31
        if o==31: return s,a+1
        if o==0x12: s+=' = rnd(%s)'%v(0,C(a+1)); a+=2; continue
        if o==0x13:
            c=C(a)>>5
            s+=' ==[%04X].%s'%(W(a+1),SZ[c]); a+=3; continue
        t,a2=operand(a); s+=' '+XO.get(o,'=?%X'%o)+' '+t; a=a2
def ins(a):
    """text,next,targets,native,ends"""
    b=C(a); o=b&31; c=b>>5
    if b&31==31: return 'end',a+1,[],None,True
    if o in(0,0xB):
        if c<5: d=v(c,C(a+1)); n=a+2
        else: d='[%04X].%s'%(W(a+1),SZ[c-5]); n=a+3
        if o==0xB: return '%s := %d ($%02X)'%(d,C(n),C(n)),n+1,[],None,False
        s,n=expr(n); return d+' :'+s.strip(),n,[],None,False
    if o==1: 
        t,n=operand(a); s,n=expr(n); return 'if '+t+s+' :',n,[],None,False
    if o==2: return 'goto %04X'%W(a+1),a+3,[W(a+1)],None,True
    if o==3: return 'native %04X'%W(a+1),a+3,[],W(a+1),False
    if o==4: return 'nop %02X'%C(a+1),a+2,[],None,False
    if o==5: return 'call %04X'%W(a+1),a+3,[W(a+1)],None,False
    if o==6: return 'ret',a+1,[],None,True
    if o in(7,8): return ('inc ' if b>>0&1 else 'dec ')+v(min(c,2),C(a+1)),a+2,[],None,False
    if o==9: return 'call [%s]'%v(1,C(a+1)),a+2,[],None,False
    if o==0xA: return 'goto [%s]'%v(1,C(a+1)),a+2,[],None,True
    if o==0xC: return 'call %04X'%CALL[c],a+1,[CALL[c]],None,False
    if o==0xD: return 'goto %04X'%GO[c],a+1,[GO[c]],None,True
    return 'bad %02X'%b,a+1,[],None,True
def walk(seeds):
    seen={};q=list(seeds);nat=set();tg=set(seeds)
    while q:
        a=q.pop(); cond=False
        while a not in seen and 0x4000<=a<0x8000:
            t,n,g,na,e=ins(a); seen[a]=(t,n); 
            for x in g: tg.add(x);q.append(x)
            if na: nat.add(na)
            if t.startswith('bad'): print('BAD at %04X'%a); break
            wasc=cond; cond=t.startswith('if ')
            a=n
            if e and not wasc: break
    return seen,nat,tg

if __name__=='__main__':
    seen,nat,tg=walk([0x4A2D,0x4478,0x4483,*CALL,*GO,*[int(x,16) for x in sys.argv[2:]]])
    last=None
    for a in sorted(seen):
        if last is not None and last!=a: print('  -- gap %04X-%04X'%(last,a))
        if a in tg: print('%04X:'%a)
        print('   ',seen[a][0]); last=seen[a][1]
    print(sorted(map(hex,nat)))
