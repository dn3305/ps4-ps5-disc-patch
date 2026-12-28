import struct,os,capstone,json
ROOT=r'H:\americana'
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
t=json.load(open(r'H:\ps5dp\table.json'))
def scimg(fw):
    folder=[x for x in os.listdir(ROOT) if ('Firmware '+fw+'_') in x][0]
    d=open(os.path.join(ROOT,folder,'system_b','vsh','SceShellCore.elf'),'rb').read()
    e_phoff=struct.unpack_from('<Q',d,0x20)[0]; e_phnum=struct.unpack_from('<H',d,0x38)[0]
    for i in range(e_phnum):
        off=e_phoff+i*0x38
        tt,fl,o,v,_,fs,_,_=struct.unpack_from('<IIQQQQQQ',d,off)
        if tt==1 and fl&1: return d[o:o+fs]
def kimg(fw):
    folder=[x for x in os.listdir(ROOT) if ('Firmware '+fw+'_') in x][0]
    d=open(os.path.join(ROOT,folder,'decrypted_modules','x86_kernel.elf'),'rb').read()
    e_phoff=struct.unpack_from('<Q',d,0x20)[0]; e_phnum=struct.unpack_from('<H',d,0x38)[0]
    for i in range(e_phnum):
        off=e_phoff+i*0x38
        tt,fl,o,v,_,fs,_,_=struct.unpack_from('<IIQQQQQQ',d,off)
        if tt==1 and fl==5: return d[o:o+fs]
bad=0
for fw,e in t.items():
    if 'err' in e: print(fw,'ERR'); bad+=1; continue
    img=scimg(fw)
    for n in ['S1','S2','S4','S5','S6','S9','S10']:
        rva,L,oh=e['sc'][n]
        # find preceding test by scanning back up to 12 bytes for a decodable test ending at rva
        ok=False
        for back in (2,3,4,5,6,7):
            for ins in md.disasm(img[rva-back:rva],rva-back):
                if ins.address+ins.size==rva and ins.mnemonic=='test':
                    ok=True
            if ok: break
        if not ok:
            print(fw,n,'no test before'); bad+=1
    for n in ['S3','S7']:
        rva,L,oh=e['sc'][n]
        ok=False
        for back in range(4,10):
            for ins in md.disasm(img[rva-back:rva],rva-back):
                if ins.address+ins.size==rva and ins.mnemonic=='cmp':
                    ok=True
            if ok: break
        if not ok:
            print(fw,n,'no cmp before'); bad+=1
    for n in ['S11']:
        rva,L,oh=e['sc'][n]
        ok=any(ins.mnemonic=='cmp' for ins in md.disasm(img[max(0,rva-16):rva],max(0,rva-16)))
        if not ok:
            print(fw,n,'no cmp before'); bad+=1
    rva,L,oh=e['sc']['S8']
    if img[rva:rva+3][1]!=0x85:
        print(fw,'S8 not test'); bad+=1
    k=kimg(fw)
    rva,oh=e['k']['K1']
    ok=False
    for back in (2,3):
        for ins in md.disasm(k[rva-back:rva],rva-back):
            if ins.address+ins.size==rva and ins.mnemonic=='test': ok=True
    if not ok: print(fw,'K1 no test before'); bad+=1
    rva,oh=e['k']['K2']
    ok=False
    for back in range(2,8):
        for ins in md.disasm(k[rva-back:rva],rva-back):
            if ins.address+ins.size==rva and ins.mnemonic=='cmp': ok=True
    if not ok: print(fw,'K2 no cmp before'); bad+=1
    rva,oh=e['k']['K3']
    b=bytes.fromhex(oh)
    if not (b[0] in (0x48,0x4c) and b[1]==0x8d and (b[2]&0xC7)==0x85):
        print(fw,'K3 not lea rbp disp32'); bad+=1
    rva,oh=e['k']['K4']
    b=bytes.fromhex(oh)
    if b[0]!=0x85: print(fw,'K4 not test'); bad+=1
print('bad',bad)
