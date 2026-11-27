#ifndef DBGENG_CMD_H
#define DBGENG_CMD_H

#include <stddef.h>
#include <stdint.h>

#include "dbg.h"

typedef struct cmd_args {
    const char        *line;
    const char        *cursor;
    const char        *err_at;
    char               err[160];
    const dbg_cpu_set *cpus;
    bool               reported;
} cmd_args;

dbg_status cmd_fail(IN OUT cmd_args *args, OPT_IN const char *at, IN const char *fmt, ...);

void       cmd_skip_ws(IN OUT cmd_args *args);
int        cmd_at_end(IN OUT cmd_args *args);

dbg_status expr_eval(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, OUT uint64_t *number);

typedef struct reg_def {
    const char *name;
    uint8_t     block;
    uint8_t     size;
    uint16_t    offset;
} reg_def;

const reg_def *reg_find(IN const char *name, IN size_t len);

dbg_status     value_dx(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args);
dbg_status     value_dt(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args);
dbg_status     value_dv(IN OUT dbg_ctx *dbg);
dbg_status     value_arg(IN OUT dbg_ctx *dbg, IN OUT cmd_args *args, OUT uint64_t *number);
const char    *value_call_conv_name(IN uint8_t conv);
bool           value_call_conv_find(IN const char *name, IN size_t len, OUT uint8_t *conv);
uint64_t       reg_get(IN const em_x86_regs *regs, IN const reg_def *reg);
void           reg_set(IN OUT em_x86_regs *regs, IN const reg_def *reg, IN uint64_t value);

#endif
