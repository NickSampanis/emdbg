#include "dwarf.h"
#include "cmd.h"
#include "elf.h"

#include <stdio.h>
#include <string.h>

#define X86_64_XMM_FIRST 17u
#define X86_64_XMM_LAST  32u
#define I386_XMM_FIRST   21u
#define I386_XMM_LAST    28u

static const char *const x86_64_names[] = {
    "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15", "rip",
};

static const char *const i386_names[] = {
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip",
};

static const uint8_t x86_64_gprs[] = { 0, 2, 1, 3, 6, 7, 5, 4, 8, 9, 10, 11, 12, 13, 14, 15 };

const struct reg_def *dwarf_reg(IN uint16_t machine, IN uint64_t number)
{
    char name[8];

    if (machine == ELF_EM_X86_64) {
        if (number < sizeof x86_64_names / sizeof x86_64_names[0])
            return reg_find(x86_64_names[number], strlen(x86_64_names[number]));
        if (number >= X86_64_XMM_FIRST && number <= X86_64_XMM_LAST) {
            snprintf(name, sizeof name, "xmm%u", (unsigned)(number - X86_64_XMM_FIRST));
            return reg_find(name, strlen(name));
        }
        return NULL;
    }
    if (machine == ELF_EM_386) {
        if (number < sizeof i386_names / sizeof i386_names[0])
            return reg_find(i386_names[number], strlen(i386_names[number]));
        if (number >= I386_XMM_FIRST && number <= I386_XMM_LAST) {
            snprintf(name, sizeof name, "xmm%u", (unsigned)(number - I386_XMM_FIRST));
            return reg_find(name, strlen(name));
        }
    }
    return NULL;
}

int dwarf_gpr(IN uint16_t machine, IN uint64_t number)
{
    if (machine == ELF_EM_X86_64 && number < sizeof x86_64_gprs)
        return x86_64_gprs[number];
    if (machine == ELF_EM_386 && number < 8)
        return (int)number;
    return -1;
}
