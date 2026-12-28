import struct, sys, capstone

ROOT = r'H:\americana'

def segimg(path, flags=5):
    d = open(path, 'rb').read()
    e_phoff = struct.unpack_from('<Q', d, 0x20)[0]
    e_phnum = struct.unpack_from('<H', d, 0x38)[0]
    for i in range(e_phnum):
        off = e_phoff + i*0x38
        t, fl, o, v, _, fs, _, _ = struct.unpack_from('<IIQQQQQQ', d, off)
        if t == 1 and (fl & 1) and (fl & flags) == flags if flags != 1 else (fl & 1):
            return d[o:o+fs], v
    return None, 0

def main():
    fw = sys.argv[1]           # e.g. 10.00.00
    which = sys.argv[2]        # sc | k
    start = int(sys.argv[3], 16)
    ln = int(sys.argv[4], 16) if len(sys.argv) > 4 else 0x200
    back = int(sys.argv[5], 16) if len(sys.argv) > 5 else 0
    if which == 'sc':
        path = rf'{ROOT}\{fw}_PS5UPDATE\..\{fw}_PS5UPDATE'
        # folder name has extra suffix; find it
        import os
        dn = [x for x in os.listdir(ROOT) if x.startswith(fw[:2]+'_Firmware') and fw.replace('.','.') in x]
        folder = [x for x in os.listdir(ROOT) if ('Firmware ' + fw + '_') in x][0]
        p = os.path.join(ROOT, folder, 'system_b', 'vsh', 'SceShellCore.elf')
        img, va = segimg(p, 1)
        base = va
    else:
        import os
        folder = [x for x in os.listdir(ROOT) if ('Firmware ' + fw + '_') in x][0]
        p = os.path.join(ROOT, folder, 'decrypted_modules', 'x86_kernel.elf')
        img, va = segimg(p, 4)
        base = va
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = False
    code = img[start-back:start+ln]
    for ins in md.disasm(code, base + start - back):
        rva = ins.address - base
        print(f'{rva:#010x}  {ins.bytes.hex():24s} {ins.mnemonic} {ins.op_str}')

main()
