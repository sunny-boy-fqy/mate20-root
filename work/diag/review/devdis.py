#!/usr/bin/env python3
"""Disassemble a range of the device kernel Image by link-time VA.
Image-hma: file offset 0 == _text 0xffffff8008080000 (arm64 Image)."""
import subprocess,sys,os
BASE=0xffffff8008080000
IMG='work/ota/Image-hma'
OBJ='/usr/bin/aarch64-linux-gnu-objdump'
def dis(va,length,follow=False):
    off=va-BASE
    if off<0: raise SystemExit('VA below _text')
    d=open(IMG,'rb').read(off+length)[off:]
    open('work/diag/review/_d.bin','wb').write(d)
    out=subprocess.run([OBJ,'-D','-b','binary','-m','aarch64','-M','no-aliases',
                        '--adjust-vma=%#x'%va,'work/diag/review/_d.bin'],capture_output=True,text=True).stdout
    lines=[l for l in out.splitlines() if l.strip().startswith(tuple('0123456789abcdef'))]
    return lines
if __name__=='__main__':
    va=int(sys.argv[1],16); ln=int(sys.argv[2],16) if len(sys.argv)>2 else 0x80
    for l in dis(va,ln): print(l)
