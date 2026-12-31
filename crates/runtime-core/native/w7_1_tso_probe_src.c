/* W7-1 x86-64 TSO litmus & throughput probe (Win64 PE32+, freestanding).
 * All exported functions use explicit .seh_proc bounds and 100% AOT-lifted
 * x86-64 instructions (0 deopts) under --tso-mode off|barrier|lrcpc2. */

#define TSO_FN(name, body) \
    ".globl " #name "\n.seh_proc " #name "\n" #name ":\n.seh_endprologue\n" body "\n.seh_endproc\n.p2align 4\n"

__asm__(
    ".text\n.p2align 4\n"

    /* Entry point: returns magic 0x54534F31 ('TSO1') for HWCAP fallback checks. */
    TSO_FN(tso_probe_entry,
        "movl $0x54534f31, %eax; ret")

    /* 1. Message Passing (MP): stride 128B (data at +0, flag at +64). */
    TSO_FN(mp_writer_batch,
        "testq %rdx, %rdx; jz 2f\n"
        "1: movl %r8d, 0(%rcx); movl %r8d, 64(%rcx)\n"
        "addq $128, %rcx; subq $1, %rdx; jnz 1b\n"
        "2: xorl %eax, %eax; ret")

    TSO_FN(mp_reader_batch,
        "xorl %eax, %eax; testq %rdx, %rdx; jz 3f\n"
        "1: movl 64(%rcx), %r9d; cmpl %r8d, %r9d; jne 1b\n"
        "movl 0(%rcx), %r10d; cmpl %r8d, %r10d; je 2f\n"
        "addq $1, %rax\n"
        "2: addq $128, %rcx; subq $1, %rdx; jnz 1b\n"
        "3: ret")

    /* 2. Load Buffering (LB): stride 128B (x at +0, y at +64). */
    TSO_FN(lb_t0_batch,
        "testq %r8, %r8; jz 2f; movl $1, %r9d\n"
        "1: movl 0(%rcx), %eax; movl %r9d, 64(%rcx); movl %eax, 0(%rdx)\n"
        "addq $128, %rcx; addq $4, %rdx; subq $1, %r8; jnz 1b\n"
        "2: xorl %eax, %eax; ret")

    TSO_FN(lb_t1_batch,
        "testq %r8, %r8; jz 2f; movl $1, %r9d\n"
        "1: movl 64(%rcx), %eax; movl %r9d, 0(%rcx); movl %eax, 0(%rdx)\n"
        "addq $128, %rcx; addq $4, %rdx; subq $1, %r8; jnz 1b\n"
        "2: xorl %eax, %eax; ret")

    /* 3. Coherence Read-Read (CoRR): stride 64B (x at +0). */
    TSO_FN(corr_writer_batch,
        "testq %rdx, %rdx; jz 2f; movl %r8d, %r9d; addl $1, %r9d\n"
        "1: movl %r8d, 0(%rcx); movl %r9d, 0(%rcx)\n"
        "addq $64, %rcx; subq $1, %rdx; jnz 1b\n"
        "2: xorl %eax, %eax; ret")

    TSO_FN(corr_reader_batch,
        "xorl %eax, %eax; testq %rdx, %rdx; jz 3f\n"
        "1: movl 0(%rcx), %r9d; movl 0(%rcx), %r10d\n"
        "cmpl %r10d, %r9d; jbe 2f; addq $1, %rax\n"
        "2: addq $64, %rcx; subq $1, %rdx; jnz 1b\n"
        "3: ret")

    /* 4a. Store Buffering (SB) WITHOUT MFENCE: (0,0) legal in x86-TSO. */
    TSO_FN(sb_nofence_t0_batch,
        "testq %r8, %r8; jz 2f; movl $1, %r9d\n"
        "1: movl %r9d, 0(%rcx); movl 64(%rcx), %eax; movl %eax, 0(%rdx)\n"
        "addq $128, %rcx; addq $4, %rdx; subq $1, %r8; jnz 1b\n"
        "2: xorl %eax, %eax; ret")

    TSO_FN(sb_nofence_t1_batch,
        "testq %r8, %r8; jz 2f; movl $1, %r9d\n"
        "1: movl %r9d, 64(%rcx); movl 0(%rcx), %eax; movl %eax, 0(%rdx)\n"
        "addq $128, %rcx; addq $4, %rdx; subq $1, %r8; jnz 1b\n"
        "2: xorl %eax, %eax; ret")

    /* 4b. Store Buffering (SB) WITH MFENCE: (0,0) strictly forbidden. */
    TSO_FN(sb_mfence_t0_batch,
        "testq %r8, %r8; jz 2f; movl $1, %r9d\n"
        "1: movl %r9d, 0(%rcx); mfence; movl 64(%rcx), %eax; movl %eax, 0(%rdx)\n"
        "addq $128, %rcx; addq $4, %rdx; subq $1, %r8; jnz 1b\n"
        "2: xorl %eax, %eax; ret")

    TSO_FN(sb_mfence_t1_batch,
        "testq %r8, %r8; jz 2f; movl $1, %r9d\n"
        "1: movl %r9d, 64(%rcx); mfence; movl 0(%rcx), %eax; movl %eax, 0(%rdx)\n"
        "addq $128, %rcx; addq $4, %rdx; subq $1, %r8; jnz 1b\n"
        "2: xorl %eax, %eax; ret")

    /* 4c. Store Buffering (SB) WITH implicitly-LOCKed XCHG: (0,0) strictly forbidden. */
    TSO_FN(sb_xchg_t0_batch,
        "testq %r8, %r8; jz 2f\n"
        "1: movl $1, %r9d; xchgl %r9d, 0(%rcx); movl 64(%rcx), %eax; movl %eax, 0(%rdx)\n"
        "addq $128, %rcx; addq $4, %rdx; subq $1, %r8; jnz 1b\n"
        "2: xorl %eax, %eax; ret")

    TSO_FN(sb_xchg_t1_batch,
        "testq %r8, %r8; jz 2f\n"
        "1: movl $1, %r9d; xchgl %r9d, 64(%rcx); movl 0(%rcx), %eax; movl %eax, 0(%rdx)\n"
        "addq $128, %rcx; addq $4, %rdx; subq $1, %r8; jnz 1b\n"
        "2: xorl %eax, %eax; ret")

    /* 5. TSO throughput kernel: 10 shared-memory ops (6 loads + 4 stores) per iter. */
    TSO_FN(tso_bench_kernel,
        "xorl %eax, %eax; testq %rdx, %rdx; jz 2f\n"
        "1: movq 0(%rcx), %r8; movq 8(%rcx), %r9; addq %r8, %r9; movq %r9, 16(%rcx)\n"
        "movq 24(%rcx), %r10; movq 32(%rcx), %r11; addq %r10, %r11; movq %r11, 40(%rcx)\n"
        "movq 16(%rcx), %r8; movq 40(%rcx), %r10; addq %r8, %r10; movq %r10, 0(%rcx)\n"
        "movq %r11, 24(%rcx); addq %r10, %rax; subq $1, %rdx; jnz 1b\n"
        "2: ret")
);
