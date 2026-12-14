import re,sys
lines=open('work/diag/review/gl-dev-unix-nosym.dis',encoding='utf-8',errors='replace').read().splitlines()
target=int(sys.argv[1],16)
before=int(sys.argv[2]) if len(sys.argv)>2 else 12
after=int(sys.argv[3]) if len(sys.argv)>3 else 12
cur={}
for idx,l in enumerate(lines):
    m=re.search(r'^\s*([0-9a-f]+):\tadrp\t(x\d+), ([0-9a-f]+)',l)
    if m: cur[m.group(2)]=int(m.group(3),16)
    m=re.search(r'^\s*([0-9a-f]+):\tadd\t(x\d+), x(\d+), #0x([0-9a-f]+)',l)
    if m:
        src='x'+m.group(3)
        if src in cur and cur[src]+int(m.group(4),16)==target:
            print('=== xref at %s ==='%l.split(':')[0].strip())
            for k in range(max(0,idx-before),min(len(lines),idx+after)): print(lines[k])
