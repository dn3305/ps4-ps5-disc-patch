import struct,os,re,capstone,sys,json
ROOT=r'H:\americana'
OUT=r'H:\ps5dp\table_out.h'
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
KTEXT_VA=0xffffffff80210000

# ---------- SC ----------
def sc_load(fw):
    folder=[x for x in os.listdir(ROOT) if ('Firmware '+fw+'_') in x][0]
    d=open(os.path.join(ROOT,folder,'system_b','vsh','SceShellCore.elf'),'rb').read()
    e_phoff=struct.unpack_from('<Q',d,0x20)[0]; e_phnum=struct.unpack_from('<H',d,0x38)[0]
    segs=[]; text=None
    for i in range(e_phnum):
        off=e_phoff+i*0x38
        t,fl,o,v,_,fs,_,_=struct.unpack_from('<IIQQQQQQ',d,off)
        if t==1:
            segs.append((o,fs,v))
            if fl&1 and text is None: text=(o,fs,v)
    return d,segs,text

def find_prologue_back(img,rva,limit=0x1000):
    i=rva; start=max(0,rva-limit)
    while i>start:
        if img[i]==0x55 and img[i+1:i+4]==b'\x48\x89\xe5' and img[i-1] in (0xcc,0x90):
            return i
        i-=1
    return None

def disasm(img,start,end):
    return list(md.disasm(img[start:end],start))

def find_cdb_sites(img,fn_start,fn_end,ops):
    sites=[]; i=fn_start
    while i<fn_end-9:
        if img[i]==0x66 and img[i+1]==0xc7:
            modrm=img[i+2]
            if (modrm>>6)==1 and (modrm&7)==5:
                op=img[i+4]; hi=img[i+5]
                if hi==0 and op in ops: sites.append((i,op)); i+=6; continue
            elif (modrm>>6)==2 and (modrm&7)==5:
                op=img[i+7]; hi=img[i+8]
                if hi==0 and op in ops: sites.append((i,op)); i+=9; continue
        elif img[i]==0xc6:
            modrm=img[i+1]
            if (modrm>>6)==1 and (modrm&7)==5:
                op=img[i+3]
                if op in ops: sites.append((i,op)); i+=4; continue
            elif (modrm>>6)==2 and (modrm&7)==5:
                op=img[i+6]
                if op in ops: sites.append((i,op)); i+=7; continue
        i+=1
    return sites

def jcc_len(img,addr):
    b=img[addr]
    if 0x70<=b<0x80: return 2
    if b==0x0f and 0x80<=img[addr+1]<0x90: return 6
    return None

def func_end(img,start,cap=0x900):
    i=start
    while i<start+cap:
        if img[i]==0xcc and img[i+1]==0xcc and img[i+2]==0xcc: return i
        i+=1
    return start+cap

def test_jcc_after(insns,ci,cap=0x30):
    j=None; test_ins=None
    n=len(insns)
    for k in range(ci+1,min(ci+cap,n)):
        ins=insns[k]
        if ins.mnemonic=='test':
            for k2 in range(k+1,k+4):
                if k2>=n: break
                if insns[k2].mnemonic.startswith('j') and insns[k2].mnemonic!='jmp':
                    return insns[k2],insns[k]
            return None,None
        elif ins.mnemonic.startswith('j') and ins.mnemonic!='jmp':
            continue
    return None,None

def sc_analyze(fw):
    d,segs,text=sc_load(fw)
    to,tf,tv=text
    img=d[to:to+tf]
    target=None
    for pat in (b'[DRIVEAUTH] disc key registration failure',b'[DRIVEAUTH] disc key registration'):
        fo=d.find(pat)
        if fo>=0:
            for o,fs,v in segs:
                if o<=fo<o+fs: target=v+(fo-o); break
            if target is not None: break
    if target is None: raise Exception('no str')
    refs=[]
    for i in range(tf-8):
        if img[i] in (0x48,0x4c) and img[i+1]==0x8d and (img[i+2]&0xC7)==0x05:
            disp=struct.unpack_from('<i',img,i+3)[0]
            if tv+i+7+disp==target: refs.append(i)
    if not refs: raise Exception('no refs')
    R=min(refs)
    ws=find_prologue_back(img,R)
    insns=disasm(img,ws,R+0x40)
    f2=None
    for j,ins in enumerate(insns):
        if ins.mnemonic=='mov' and ins.op_str.startswith('r8d, 0x68'):
            for k in range(j,min(j+10,len(insns))):
                if insns[k].mnemonic=='call': f2=int(insns[k].op_str,16); break
            if f2: break
    calls=set()
    for ins in insns:
        if ins.mnemonic=='call':
            try: calls.add(int(ins.op_str,16))
            except: pass
    cand=sorted(t for t in calls if ws-0x3000<=t<ws and t!=f2)
    f1=cand[-1] if cand else None
    if f1 is None or f2 is None: raise Exception('no f1/f2')
    e1=func_end(img,f1); e2=func_end(img,f2)
    ins_f2=disasm(img,f2,e2)
    s9=s10=s11=None
    for (a,op) in find_cdb_sites(img,f2,e2,{0xe1,0xe0}):
        ci=next((k for k,ins in enumerate(ins_f2) if ins.address==a),None)
        if ci is None: continue
        call=next((x for x in ins_f2[ci:ci+0x30] if x.mnemonic=='call'),None)
        if call is None: continue
        ci2=next((k for k,ins in enumerate(ins_f2) if ins.address==call.address),None)
        j,ts=test_jcc_after(ins_f2,ci2)
        if j is None: continue
        if op==0xe1 and s9 is None: s9=(j.address,jcc_len(img,j.address))
        if op==0xe0 and s10 is None: s10=(j.address,jcc_len(img,j.address))
    for k,ins in enumerate(ins_f2):
        if ins.bytes[:5]==b'\x66\x0f\x38\xf0\x02':
            for k2 in range(k+1,min(k+0x14,len(ins_f2))):
                x=ins_f2[k2]
                if x.mnemonic.startswith('j') and x.mnemonic!='jmp':
                    s11=(x.address,jcc_len(img,x.address)); break
            if s11: break
    ins_f1=disasm(img,f1,e1)
    cdb=find_cdb_sites(img,f1,e1,{0xa3,0xa4})
    seq=[]; hc={}
    for (a,op) in cdb:
        ci=next((k for k,ins in enumerate(ins_f1) if ins.address==a),None)
        if ci is None: continue
        call=next((x for x in ins_f1[ci:ci+0x30] if x.mnemonic=='call'),None)
        if call is None: continue
        try: t=int(call.op_str,16)
        except: continue
        hc[t]=hc.get(t,0)+1
        seq.append((a,op,t,call.address))
    helper=max(hc,key=hc.get) if hc else None
    scsi=[x for x in seq if x[2]==helper]
    if len(scsi)!=6: raise Exception('scsi %d'%len(scsi))
    sites={}
    for nm,(a,op,t,calladdr) in zip(['S1','S2','S4','S5','S6','S8'],scsi):
        ci=next((k for k,ins in enumerate(ins_f1) if ins.address==calladdr),None)
        j,ts=test_jcc_after(ins_f1,ci)
        if j is None: continue
        if nm=='S8' and ts is not None and ts.size==3:
            sites[nm]=(ts.address,3,'test')
        else:
            sites[nm]=(j.address,jcc_len(img,j.address),'jcc')
    for nm,imm in (('S3',0xe2),('S7',0x42)):
        for i in range(f1,e1-4):
            if img[i]==0x80 and 0x40<=img[i+1]<0x80 and img[i+2]==0x01 and img[i+3]==imm:
                for off in range(4,0x12):
                    L=jcc_len(img,i+off)
                    if L: sites[nm]=(i+off,L,'jcc'); break
                break
    sites['S9']=s9+('jcc',); sites['S10']=s10+('jcc',); sites['S11']=s11+('jcc',)
    # sig rva
    fo=d.find(b'[DDD] The DDD sh')
    sig_rva=None
    for o,fs,v in segs:
        if o<=fo<o+fs: sig_rva=v+(fo-o); break
    if tv!=0: raise Exception('textva!=0')
    out={}
    for nm in ['S1','S2','S3','S4','S5','S6','S7','S8','S9','S10','S11']:
        rva,L,kind=sites[nm]
        out[nm]=(rva,L,img[rva:rva+8].hex())
    return out,hex(sig_rva),{'f1':hex(f1),'f2':hex(f2),'wrap':hex(ws)}

# ---------- Kernel ----------
def k_load(fw):
    folder=[x for x in os.listdir(ROOT) if ('Firmware '+fw+'_') in x][0]
    d=open(os.path.join(ROOT,folder,'decrypted_modules','x86_kernel.elf'),'rb').read()
    e_phoff=struct.unpack_from('<Q',d,0x20)[0]; e_phnum=struct.unpack_from('<H',d,0x38)[0]
    segs=[]
    for i in range(e_phnum):
        off=e_phoff+i*0x38
        t,fl,o,v,_,fs,_,_=struct.unpack_from('<IIQQQQQQ',d,off)
        if t==1: segs.append((o,fs,v))
    return d,segs

def k_str_va(d,segs,pat):
    fo=d.find(pat)
    for o,fs,v in segs:
        if o<=fo<o+fs: return v+(fo-o)
    return None

def k_lea_refs(d,segs,va):
    to,tf,tv=segs[0]; out=[]
    for i in range(tf-8):
        if d[to+i] in (0x48,0x4c) and d[to+i+1]==0x8d and (d[to+i+2]&0xC7)==0x05:
            disp=struct.unpack_from('<i',d,to+i+3)[0]
            if tv+i+7+disp==va: out.append(i)
    return out

def k_prologue_back(d,segs,rva,limit=0x2000):
    to,tf,tv=segs[0]; i=rva; start=max(0,rva-limit)
    while i>start:
        if d[to+i]==0x55 and d[to+i+1:to+i+4]==b'\x48\x89\xe5' and d[to+i-1] in (0xcc,0x90):
            return i
        i-=1
    return None

def k_disasm(d,segs,start,end):
    to,tf,tv=segs[0]
    return list(md.disasm(d[to+start:to+end],tv+start))

def k_func_end(d,segs,start,cap=0x1400):
    to,tf,tv=segs[0]; i=start
    while i<start+cap:
        if d[to+i]==0xcc and d[to+i+1]==0xcc and d[to+i+2]==0xcc: return i
        i+=1
    return start+cap

def k_callers(d,segs,target_va):
    to,tf,tv=segs[0]; out=[]
    for i in range(tf-5):
        if d[to+i]==0xe8:
            rel=struct.unpack_from('<i',d,to+i+1)[0]
            if tv+i+5+rel==target_va: out.append(i)
    return out

def k_analyze(fw):
    d,segs=k_load(fw)
    va=k_str_va(d,segs,b'_sceSblDddSmGetPairingStatus')
    refs=k_lea_refs(d,segs,va)
    if not refs: raise Exception('gps refs')
    ps=k_prologue_back(d,segs,min(refs))
    pe=k_func_end(d,segs,ps)
    gps=k_disasm(d,segs,ps,pe)
    k3=None
    for j,x in enumerate(gps):
        if x.mnemonic=='mov' and x.op_str=='edx, 0x20':
            last=None
            for k in range(j+1,min(j+8,len(gps))):
                y=gps[k]
                if y.mnemonic=='call': break
                if y.mnemonic=='lea' and y.size==7 and ', [rbp -' in y.op_str: last=y
            if last: k3=last.address
    va2=k_str_va(d,segs,b'_sceSblDriveauthSmDriveData')
    refs2=k_lea_refs(d,segs,va2)
    if not refs2: raise Exception('sm refs')
    ss=k_prologue_back(d,segs,min(refs2))
    callers=k_callers(d,segs,ss+KTEXT_VA)
    if len(callers)!=1: raise Exception('callers %d'%len(callers))
    F=k_prologue_back(d,segs,callers[0])
    FE=k_func_end(d,segs,F)
    insF=k_disasm(d,segs,F,FE)
    k1=None
    for j,x in enumerate(insF):
        if x.mnemonic=='call':
            for k in range(j+1,min(j+4,len(insF))):
                y=insF[k]
                if y.mnemonic=='test' and y.op_str=='eax, eax':
                    for k2 in range(k+1,k+3):
                        z=insF[k2]
                        if z.mnemonic=='je' and z.size==6:
                            k1=z.address; break
                    break
                if y.mnemonic not in ('mov','lea'): break
            if k1: break
    lastcall=None
    for j,x in enumerate(insF):
        if x.mnemonic=='call':
            try: t=int(x.op_str,16)
            except: continue
            if t==KTEXT_VA+ss: lastcall=(j,x)
    k4=None
    if lastcall:
        j,x=lastcall
        for k in range(j+1,min(j+6,len(insF))):
            y=insF[k]
            if y.mnemonic=='test' and y.op_str=='eax, eax':
                k4=y.address; break
    k2s=[]
    for j,x in enumerate(insF):
        if x.mnemonic=='mov' and x.op_str.endswith(', 4') and (x.bytes[0] in range(0xb8,0xc0) or (x.bytes[0]==0x41 and x.bytes[1] in range(0xb8,0xc0))):
            for k in range(j+1,min(j+3,len(insF))):
                y=insF[k]
                if y.mnemonic=='cmp' and y.op_str.endswith(', 2'):
                    for k2 in range(k+1,k+3):
                        z=insF[k2]
                        if z.mnemonic.startswith('j') and z.mnemonic!='jmp' and z.size==6:
                            k2s.append(z.address)
                    break
    to,tf,tv=segs[0]
    out={}
    for nm,a in [('K1',k1),('K2',k2s[0] if len(k2s)==1 else None),('K3',k3),('K4',k4)]:
        rva=a-KTEXT_VA
        out[nm]=(rva,d[to+rva:to+rva+8].hex())
    return out,{'F':hex(F),'sm':hex(ss),'gps':hex(ps)}

FWS=['07.00.00','07.01.00','07.01.01','07.20.00','07.40.00','07.60.00','07.61.00',
     '08.00.00','08.20.00','08.20.02','08.40.00','08.60.00',
     '09.00.00','09.20.00','09.40.00','09.60.00',
     '10.00.00','10.01.00','10.20.00','10.40.00','10.60.00',
     '11.00.00','11.20.00','11.40.00','11.60.00',
     '12.00.00','12.02.00','12.20.00','12.40.00','12.60.00','12.70.00',
     '13.00.00','13.20.00','13.40.00','13.42.00','13.60.00']

def main():
    table={}
    for fw in FWS:
        try:
            s,sig,si=sc_analyze(fw)
            k,ki=k_analyze(fw)
            table[fw]={'sc':s,'sig':sig,'k':k,'info':{'sc':si,'k':ki}}
            print(fw,'OK')
        except Exception as ex:
            print(fw,'FAIL',ex)
            table[fw]={'err':str(ex)}
    json.dump(table,open(r'H:\ps5dp\table.json','w'),indent=1)
    # extra checks
    for fw,e in table.items():
        if 'err' in e: continue
        s=e['sc']; k=e['k']
        order=[s[n][0] for n in ['S1','S2','S3','S4','S5','S6','S7','S8','S9','S10','S11']]
        assert order==sorted(order), (fw,'S order')
        korder=[k[n][0] for n in ['K1','K2','K3','K4']]
        assert korder[0]<korder[1] and korder[3]>korder[1], (fw,'K order')
        # jcc sanity: orig bytes must start with 75/0f 85/0f 84
        for n in ['S1','S2','S5','S6','S9','S10']:
            b=bytes.fromhex(s[n][2])
            assert b[0]==0x75 or (b[0]==0x0f and b[1] in (0x85,0x84)), (fw,n,s[n])
        for n in ['S3','S7','S11']:
            b=bytes.fromhex(s[n][2])
            assert b[0]==0x75 or (b[0]==0x0f and b[1] in (0x85,0x84)), (fw,n,s[n])
        b=bytes.fromhex(s['S8'][2]); assert b[0]==0x45 and b[1]==0x85,(fw,'S8',s['S8'])
        for n in ['K1']:
            b=bytes.fromhex(k[n][1]); assert b[0]==0x0f and b[1]==0x84,(fw,n,k[n])
        for n in ['K2']:
            b=bytes.fromhex(k[n][1]); assert b[0]==0x0f and b[1]==0x85,(fw,n,k[n])
        b=bytes.fromhex(k['K4'][1]); assert b[0]==0x85 and b[1]==0xc0,(fw,'K4',k['K4'])
        b=bytes.fromhex(k['K3'][1]); assert b[2] in (0x85,0x9d,0xb5,0xb7,0xb4,0xb6,0xae,0xaf),(fw,'K3',k['K3'])
    print('checks done')

main()
