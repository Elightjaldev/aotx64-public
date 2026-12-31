/* W7-1 x86-64 game FP benchmark probe (Win64 PE32+, freestanding).
 * 4x4 matrix vertex skinning (VEX FMA3 vfmadd231ps) + normalization
 * (rsqrtps/rsqrtss) + rcpss + AABB min/max (minps/maxps/minss/maxss).
 *
 * RCX -> params: +0 matrices(36f), +8 verts_in, +16 weights, +24 verts_out,
 *                +32 aabb_out(12f), +40 count, +48 repeats. */

#define FP_FN(name, body) \
    ".globl " #name "\n.seh_proc " #name "\n" #name ":\n.seh_endprologue\n" body "\n.seh_endproc\n.p2align 4\n"

#define FP_SKIN_STEP \
    "vmovups 0(%rsi), %xmm0\n" \
    "vshufps $0x00, %xmm0, %xmm0, %xmm1; vshufps $0x55, %xmm0, %xmm0, %xmm2\n" \
    "vshufps $0xaa, %xmm0, %xmm0, %xmm3; vshufps $0xff, %xmm0, %xmm0, %xmm4\n" \
    "vmulps %xmm8, %xmm1, %xmm5; vfmadd231ps %xmm9, %xmm2, %xmm5\n" \
    "vfmadd231ps %xmm10, %xmm3, %xmm5; vfmadd231ps %xmm11, %xmm4, %xmm5\n" \
    "vmovups 0(%rdi), %xmm6\n" \
    "vshufps $0x00, %xmm6, %xmm6, %xmm1; vshufps $0x55, %xmm6, %xmm6, %xmm2\n" \
    "vmulps %xmm5, %xmm1, %xmm5; vfmadd231ps %xmm14, %xmm2, %xmm5\n"

__asm__(
    ".text\n.p2align 4\n"

    FP_FN(fp_bench_entry,
        "movl $0x46503731, %eax; ret")

    /* Main game workload: FMA3 skinning + rsqrtps/rsqrtss/rcpss + min/max AABB. */
    FP_FN(fp_skin_aabb_kernel,
        "movq 0(%rcx), %r11; movq 32(%rcx), %r9; movq 48(%rcx), %r10\n"
        "testq %r10, %r10; jz 3f\n"
        "vmovups 0(%r11), %xmm8; vmovups 16(%r11), %xmm9\n"
        "vmovups 32(%r11), %xmm10; vmovups 48(%r11), %xmm11\n"
        "vmovups 64(%r11), %xmm14; movups 80(%r11), %xmm7; movups 96(%r11), %xmm15\n"
        "1: movq 8(%rcx), %rsi; movq 16(%rcx), %rdi; movq 24(%rcx), %r8; movq 40(%rcx), %rdx\n"
        "movups 112(%r11), %xmm12; movups 128(%r11), %xmm13\n"
        "movss %xmm12, 32(%r9); movss %xmm13, 36(%r9); testq %rdx, %rdx; jz 2f\n"
        "4:\n"
        FP_SKIN_STEP
        "movaps %xmm5, %xmm0; mulps %xmm0, %xmm0\n"
        "movaps %xmm0, %xmm1; shufps $0x4e, %xmm1, %xmm1; addps %xmm1, %xmm0\n"
        "movaps %xmm0, %xmm1; shufps $0xb1, %xmm1, %xmm1; addps %xmm1, %xmm0\n"
        "rsqrtps %xmm0, %xmm2; mulps %xmm2, %xmm5\n"
        "rsqrtss %xmm0, %xmm3; minss %xmm15, %xmm3; maxss %xmm7, %xmm3\n"
        "movaps %xmm3, %xmm4; minss 32(%r9), %xmm3; movss %xmm3, 32(%r9)\n"
        "maxss 36(%r9), %xmm4; movss %xmm4, 36(%r9)\n"
        "rcpss %xmm0, %xmm3; movss %xmm3, 40(%r9)\n"
        "minps %xmm5, %xmm12; maxps %xmm5, %xmm13; movups %xmm5, 0(%r8)\n"
        "addq $16, %rsi; addq $16, %rdi; addq $16, %r8; subq $1, %rdx; jnz 4b\n"
        "2: subq $1, %r10; jnz 1b\n"
        "movups %xmm12, 0(%r9); movups %xmm13, 16(%r9); vzeroupper\n"
        "3: movq 40(%rcx), %rax; ret")

    /* Exact finite-normal kernel (FMA3 + minps/maxps/minss/maxss, no approx rsqrt/rcp). */
    FP_FN(fp_exact_mat_aabb_kernel,
        "movq 0(%rcx), %r11; movq 32(%rcx), %r9\n"
        "movq 8(%rcx), %rsi; movq 16(%rcx), %rdi; movq 24(%rcx), %r8; movq 40(%rcx), %rdx\n"
        "vmovups 0(%r11), %xmm8; vmovups 16(%r11), %xmm9\n"
        "vmovups 32(%r11), %xmm10; vmovups 48(%r11), %xmm11; vmovups 64(%r11), %xmm14\n"
        "movups 112(%r11), %xmm12; movups 128(%r11), %xmm13\n"
        "movss %xmm12, 32(%r9); movss %xmm13, 36(%r9); testq %rdx, %rdx; jz 2f\n"
        "1:\n"
        FP_SKIN_STEP
        "minps %xmm5, %xmm12; maxps %xmm5, %xmm13\n"
        "movaps %xmm5, %xmm3; movaps %xmm5, %xmm4\n"
        "minss 32(%r9), %xmm3; movss %xmm3, 32(%r9)\n"
        "maxss 36(%r9), %xmm4; movss %xmm4, 36(%r9)\n"
        "movups %xmm5, 0(%r8)\n"
        "addq $16, %rsi; addq $16, %rdi; addq $16, %r8; subq $1, %rdx; jnz 1b\n"
        "2: movups %xmm12, 0(%r9); movups %xmm13, 16(%r9); vzeroupper\n"
        "movq 40(%rcx), %rax; ret")
);
