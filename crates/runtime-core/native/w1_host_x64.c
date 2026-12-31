/* Only run trusted, locally generated register-only test packets. Not a sandbox.
 * LE input: u32 count, then {u32 bytes, u32 flags, u64 gpr[16], code[bytes]}.
 * LE output: u64 initial test RSP, then {u64 gpr[16], u32 flags, u32 undef}.
 * RET is the snippet delimiter: compare RSP immediately before that RET. */
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>

uint64_t initial[16], result[16], flags_in, flags_out, host_sp;
_Alignas(64) uint64_t test_stack[512];
void *entry;
extern void execute_x64(void);
extern const char after_snippet[];

#define LOAD(reg, off) "movq initial+" #off "(%rip), %" #reg "\n"
#define SAVE(reg, off) "movq %" #reg ", result+" #off "(%rip)\n"
#define GPRS(OP) OP(rax,0) OP(rcx,8) OP(rdx,16) OP(rbx,24) OP(rbp,40) OP(rsi,48) OP(rdi,56) \
                 OP(r8,64) OP(r9,72) OP(r10,80) OP(r11,88) OP(r12,96) OP(r13,104) OP(r14,112) OP(r15,120)
__asm__(
    ".text\n.globl execute_x64\n.type execute_x64,@function\nexecute_x64:\n"
    "pushfq\npush %rbx\npush %rbp\npush %r12\npush %r13\npush %r14\npush %r15\n"
    "movq %rsp, host_sp(%rip)\npushq flags_in(%rip)\npopfq\n"
    GPRS(LOAD)
    "leaq test_stack+2056(%rip), %rsp\ncall *entry(%rip)\n"
    ".globl after_snippet\nafter_snippet:\n"
    GPRS(SAVE)
    "leaq -8(%rsp),%rax\nmovq %rax,result+32(%rip)\n"
    "movq host_sp(%rip),%rsp\npushfq\npopq flags_out(%rip)\n"
    "pop %r15\npop %r14\npop %r13\npop %r12\npop %rbp\npop %rbx\npopfq\nret\n"
    ".size execute_x64,.-execute_x64\n");

int main(void) {
    const struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core)) return 1;
    alarm(60);
    uint32_t count;
    if (fread(&count, 4, 1, stdin) != 1 || count > 100000) return 2;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return 3;
    entry = mmap(NULL, (size_t)page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (entry == MAP_FAILED) return 4;
    uint64_t rsp = (uintptr_t)&test_stack[256];
    for (size_t i = 0; i < 512; ++i) test_stack[i] = (uintptr_t)after_snippet;
    if (fwrite(&rsp, 8, 1, stdout) != 1) return 5;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t size, flags;
        if (fread(&size, 4, 1, stdin) != 1 || !size || size > (size_t)page ||
            fread(&flags, 4, 1, stdin) != 1 || fread(initial, sizeof(initial), 1, stdin) != 1)
            return 6;
        flags_in = (flags & 0x8d5u) | 2;
        if (mprotect(entry, (size_t)page, PROT_READ | PROT_WRITE)) return 7;
        if (fread(entry, size, 1, stdin) != 1 || ((uint8_t *)entry)[size-1] != 0xc3) return 8;
        if (mprotect(entry, (size_t)page, PROT_READ | PROT_EXEC)) return 9;
        execute_x64();
        uint32_t meta[2] = {(uint32_t)flags_out, 0};
        if (fwrite(result, sizeof(result), 1, stdout) != 1 || fwrite(meta, sizeof(meta), 1, stdout) != 1)
            return 10;
    }
    if (munmap(entry, (size_t)page) || fflush(stdout)) return 11;
    return 0;
}
