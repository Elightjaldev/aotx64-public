#!/usr/bin/env python3
"""Pinned FEX data stays external. Only counts, hashes and integer indices go in target."""
import collections
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess as sp
import tempfile

REPO = Path(__file__).resolve().parents[3]
STAGE = Path(os.environ.get('AOTX_W63_STAGING_DIR') or Path.home() / 'aotx64_staging/w63').resolve()
ROOT = STAGE / 'fex-asm/unittests/ASM'
OUT = STAGE / 'compiled'
INDEX = REPO / 'target/w63b/fex_bundle.bin'
SHA = '8e471a8be34f38c0a585257e6177caeb2f67a980'
GPRS = 'RAX RCX RDX RBX RSP RBP RSI RDI R8 R9 R10 R11 R12 R13 R14 R15'.split()
REASONS = ('in_scope', '32BIT/Mode32', 'AVX512', 'x87_80bit', '3DNow', 'MMX', 'TSX/HLE/RTM', 'CET',
           'SHA/AES/PCLMUL/VPCLMUL/GFNI', 'NonW63a_ISA_Ext', 'SMC_self_modifying_outside_harness',
           'System/Ring0/Signal_exception_tests', 'Legacy_16_32bit_AddrOrRipOverride',
           'FEX_Harness_Base_Or_Quirk', 'nasm_unsupported_syntax')
NON_W63A_HF = {
    'CMPCCXADD', 'SSE4A', 'AVX_NE_CONVERT', 'AVX_VNNI', 'AVX_VNNI_INT8', 'AVX_VNNI_INT16',
    'AVX_IFMA', 'ADX', 'CLZERO', 'MOVBE', 'RAND', 'SERIALIZE', 'RDPID', 'CLFLOPT', 'CLWB',
    'AFP', 'FSGSBASE', 'LINUX', 'XSAVE'
}


def classify(name, config, body):
    # Policy depends only on the source profile, never decoder or execution outcomes.
    feature = {s.upper() for s in config.get('HostFeatures', [])}
    regkeys = {k.upper() for k in config.get('RegData', {}).keys()}
    text = re.sub(r';[^\n]*', '', body).lower()
    def has(pattern):
        return re.search(r'\b(?:' + pattern + r')\b', text) is not None
    if str(config.get('Mode', '64BIT')).upper() in ('32BIT','MODE32','X86') or has(r'bits\s+32'):
        return 1
    if any(f.startswith('AVX512') for f in feature) or has(r'zmm\d+|k[0-7]'):
        return 2
    if name.startswith(('X87/', 'X87_F64/')) or has(r'f(?:tst|incstp|decstp|ld|st|add|sub|mul|div|com|ucom|ild|ist|ninit|xch|nst|clex|save|rstor|wait|init|scale|sqrt)\w*|st[0-7]'):
        return 3
    if name.startswith('3DNow/') or '3DNOW' in feature or has('femms|pfrcp|pfadd|pfsub|pfmul'):
        return 4
    if name.startswith('MMX/') or 'EMMI' in feature or any(k.startswith('MM') for k in regkeys) or has(r'mm[0-7]|emms'):
        return 5
    if has('xacquire|xrelease|xbegin|xend|xtest|xabort'):
        return 6
    if has('endbr32|endbr64|rdssp[qd]|incssp[qd]|wrss[qd]|rstorssp|saveprevssp'):
        return 7
    if any(re.match('V?(SHA|AES|PCLMUL|GFNI)', f) for f in feature) or has(r'v?(?:sha\d|aes|pclmul|gf2p8)\w*'):
        return 8
    if ((feature & NON_W63A_HF) or name.startswith(('cmpccxadd/', 'SSE4a/')) or
        has(r'rdfsbase|rdgsbase|wrfsbase|wrgsbase|vcvtps2ph|vcvtph2ps|adcx|adox|clzero|movbe|rdrand|rdseed|rdpid|serialize|clflushopt|clwb|extrq|insertq|movntsd|movntss|lzcnt')):
        return 9
    if name.startswith('SelfModifyingCode/'):
        return 10
    # HLT is the test-end marker, not a reason to discard a program.
    if ('SIGBUS' in name or name.startswith('modrm_oob/') or
        has(r'fxsave\w*|fxrstor\w*|syscall|sysret|sysenter|sysexit|ud[012]|int3?|iretq?|cli|sti|invlpg|invd|wbinvd|rdmsr|wrmsr|cr[0-8]|xsave\w*|xrstor\w*|xsetbv|rdtscp?|rdpmc|cpuid|swapgs|lgdt|lidt|sldt|sgdt|sidt|smsw') or
        re.search(r'\bmov\s+(?:[cdefgs]s\s*,|[^,\n]+,\s*[cdefgs]s\b)', text)):
        return 11
    if (has(r'a32|o16|enterw|leavew') or
        re.search(r'\[\s*e(?:ax|bx|cx|dx|si|di|bp|sp)\b', text) or
        re.search(r'\bdb\s+0x66\b.*\bdb\s+0xe[89]\b', text, re.S) or
        re.search(r'\bdb\s+0x67\b', text)):
        return 12
    # FEX harness-specific assertions: hardcoded 0x10000 load base via RIP-relative LEA
    # in RegData, or FEX-only VLDMXCSR sticky-flag masking (0xFFFF -> 0xFFC0 vs hardware 0xFFFF).
    if ((re.search(r'\blea\s+r1[45]\s*,\s*\[\s*rel\b', text) and
         any(str(v).lower().startswith('0x000000000001') for v in config.get('RegData', {}).values() if isinstance(v, str))) or
        (has(r'vldmxcsr') and has(r'vstmxcsr') and str(config.get('RegData', {}).get('RAX', '')).upper() == '0XFFC0')):
        return 13
    return 0


def number(v):
    return (v if isinstance(v,int) else int(v,0)) & ((1<<64)-1)


def metadata(cfg):
    regs = [0]*80
    gprs = low = high = 0
    missing = False
    for name,value in cfg.get('RegData',{}).items():
        key = name.upper()
        values = list(map(number, value if isinstance(value,list) else [value]))
        if key in GPRS and len(values)==1:
            r = GPRS.index(key)
            regs[r] = values[0]
            gprs |= 1<<r
        elif re.fullmatch(r'(?:XMM|YMM)(?:[0-9]|1[0-5])',key) and len(values) in (2,4):
            r = int(key[3:])
            regs[16+4*r:16+4*r+len(values)] = values
            low |= 1<<r
            if len(values)==4:
                high |= 1<<r
        else:
            missing = True  # e.g. MMX: never claim success without checking results
    ranges = [(number(a),number(n)) for a,n in cfg.get('MemoryRegions',{}).items()]
    init = []
    for key,value in cfg.get('MemoryData',{}).items():
        raw = bytes.fromhex(value[2:]) if value.startswith('0x') else bytes.fromhex(value)[::-1]
        if len(raw)>8:
            raise ValueError('unsupported memory initializer')
        init.append((number(key),len(raw),int.from_bytes(raw,'big')))
    if len(ranges)>4 or len(init)>4:
        raise ValueError('region count')
    return (struct.pack('<4I80Q',gprs,low,high,missing,*regs) +
            b''.join(struct.pack('<QQ',*pair) for pair in ranges).ljust(64,b'\0') +
            b''.join(struct.pack('<QQQ',*triple) for triple in init).ljust(96,b'\0'))


def assemble(item):
    i,p = item
    name = p.relative_to(ROOT).as_posix()
    text = p.read_text()
    m = re.search(r'%ifdef\s+CONFIG\s*(.*?)%endif',text,re.I|re.S)
    if not m:
        raise ValueError(name)
    cfg = json.loads(m[1])
    reason = classify(name,cfg,text[:m.start()]+text[m.end():])
    if not reason:
        # Explicit BITS 64; assemble precisely the pinned source with CONFIG undefined.
        cmd = ['nasm','-f','bin','-p','bits.inc','-I',str(ROOT/'Includes')+'/',
               '-o',f'{i}.bin',str(p)]
        proc = sp.run(cmd, capture_output=True, text=True, timeout=30)
        if proc.returncode:
            if proc.returncode!=1 or 'error:' not in proc.stderr or any(e in proc.stderr for e in
                    ('unable to open','No such file','permission denied','write error','internal error')):
                raise RuntimeError(proc.stderr)
            # Record actual NASM diagnostics; unsupported guest code is not an assembly failure.
            Path(f'{i}.err').write_text(proc.stderr)
            reason = 14
    return (name,reason,metadata(cfg) if not reason else None)


def prepare():
    asm = sorted(ROOT.rglob('*.asm'))
    manifest = json.loads((STAGE/'MANIFEST.json').read_text())
    if manifest['commit']!=SHA or manifest['asm_files']!=len(asm) or not asm:
        raise ValueError('checkout mismatch')
    Path('bits.inc').write_text('BITS 64\n')
    counts = collections.Counter({r:0 for r in REASONS})
    rows, refs, index = [], bytearray(), bytearray()
    with concurrent.futures.ThreadPoolExecutor(8) as pool, open('fex.s','w') as pe:
        print('.text\n.globl probe\nprobe:',file=pe)
        for i,(name,reason,record) in enumerate(pool.map(assemble,enumerate(asm))):
            counts[REASONS[reason]]+=1
            fn = len(refs)//816 if not reason else 0xffffffff
            index.extend(struct.pack('<II',reason,fn))
            row = {'file':name,'profile':REASONS[reason]}
            if reason==14:
                row['diagnostic']=Path(f'{i}.err').read_text().replace(str(ROOT),'ASM')
            if not reason:
                if len(record)!=816:
                    raise ValueError('wire layout')
                refs.extend(record)
                row['function']=fn
                print(f'.p2align 12,0\n.seh_proc t{fn}\nt{fn}:\n.seh_endprologue\n.incbin "{i}.bin"\n.seh_endproc',file=pe)
            rows.append(row)
    if len(rows)!=sum(counts.values()) or len(rows)!=len(asm):
        raise ValueError('incomplete classification')
    Path('fex.meta').write_bytes(refs)
    result = dict(total_fex_asm_files=len(asm),in_scope=counts.pop('in_scope'),
                  out_of_scope_skip=sum(counts.values()),reasons=counts)
    print(json.dumps(result),flush=True)
    Path('classification.json').write_text(json.dumps(dict(commit=SHA,**result,tests=rows),indent=2)+'\n')
    sp.run(['clang','--target=x86_64-pc-windows-msvc','-c','fex.s','-o','fex.obj'],check=True)
    sp.run(['lld-link','/machine:x64','/entry:probe','/subsystem:console','/nodefaultlib','/timestamp:0',
            '/fixed','/base:0x40000000','/filealign:4096','/out:fex.exe','fex.obj'],check=True)
    cli = REPO/'target/debug/recomp-cli'
    sp.run([cli,'compile','fex.exe','--compact-map','--preserve-flags','--stats-json','-o','fex.aot'],check=True)
    sp.run([cli,'verify-map','fex.aot','--format','json'],check=True)
    pe=Path('fex.exe').read_bytes()
    aot=Path('fex.aot').read_bytes()
    offset,size,table,n=struct.unpack_from('<QQQI',aot,64)
    if n<result['in_scope'] or aot[16:48]!=hashlib.sha256(pe).digest():
        raise ValueError('bad function directory')
    # Direct CALLs can discover additional entry points. Bind records by RVA,
    # never by ordinal or a compiler-dependent count of discovered functions.
    starts={struct.unpack_from('<I',aot,table+32*k+8)[0]:k for k in range(n)}
    rva=4096
    for i,row in enumerate(rows):
        if 'function' in row:
            raw=Path(f'{i}.bin').read_bytes()
            if rva not in starts or pe[rva:rva+len(raw)]!=raw:
                raise ValueError(f'PE mapping error: {i} rva={rva} size={len(raw)}')
            index.extend(struct.pack('<II',starts[rva],len(raw)))
            rva=(rva+len(raw)+4095)&~4095
    Path('fex.arm').write_bytes(aot[offset:offset+size])
    for name in ('fex.aot','fex.exe','fex.arm','fex.meta','classification.json'):
        os.replace(name,OUT/name)
    INDEX.parent.mkdir(parents=True,exist_ok=True)
    INDEX.write_bytes(struct.pack('<4sIII',b'FXI1',len(rows),result['in_scope'],result['out_of_scope_skip'])+hashlib.sha256(refs).digest()+
                      hashlib.sha256(aot).digest()+index)


if __name__=='__main__':
    if STAGE.is_relative_to(REPO) or OUT.is_symlink():
        raise SystemExit('external staging required')
    sp.run(['bash',Path(__file__).with_name('w6_3b_fex_fetch.sh')],check=True)
    OUT.mkdir(exist_ok=True)
    os.environ['TMPDIR']=str(OUT)
    with tempfile.TemporaryDirectory(dir=OUT) as work:
        os.chdir(work)
        prepare()
