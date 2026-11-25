#ifndef DBGENG_DISASM_H
#define DBGENG_DISASM_H

#include <stdbool.h>
#include <stdint.h>

#include "emdbg/dbgeng.h"

bool disasm_decode(IN dbg_cpu_mode mode, IN uint64_t addr, IN const uint8_t *buf, IN uint32_t len,
                   OUT dbg_insn *decoded, OPT_OUT bool *step_over);

#define EPILOG_MAX_POPS 16

typedef struct epilog_info {
    const char *base;
    int64_t     caller_sp_offset;
    uint32_t    pop_count;
    const char *pops[EPILOG_MAX_POPS];
    int64_t     pop_offsets[EPILOG_MAX_POPS];
} epilog_info;

bool     disasm_epilog(IN const uint8_t *code, IN uint32_t len, OUT epilog_info *epilog);

#define DISASM_HOME_SLOTS 4

uint8_t  disasm_home_spills(IN const uint8_t *code, IN uint32_t len, IN uint32_t executed);

uint32_t disasm_address_mask(IN dbg_cpu_mode mode, IN const uint8_t *buf, IN uint32_t len,
                             OUT uint8_t *wildcard, OUT uint8_t *starts);

#endif
