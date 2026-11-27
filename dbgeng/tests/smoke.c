/* End-to-end check of dbgeng against a running fake_target:
 *
 *   emstub_fake_target            (in one terminal)
 *   dbgeng_smoke [host] [port]    (in another)
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "dbg.h"          /* private: force_soft_bp, temp_bp */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
static void sleep_ms(unsigned ms) { Sleep(ms); }
#else
#include <time.h>
static void sleep_ms(unsigned ms)
{
    struct timespec ts;

    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}
#endif

static int            failures;
static int            stops;
static em_stop_reason last_reason;
static uint32_t       last_bp;

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

static char captured[16384];

static void on_output(void *user, dbg_out_kind kind, const char *text)
{
    (void)user;
    printf("%s%s", kind == DBG_OUT_ERROR ? "[error] " : kind == DBG_OUT_TARGET ? "[target] " : "",
           text);
    strncat(captured, text, sizeof captured - strlen(captured) - 1);
}

/* Runs a command line and returns whether it succeeded and printed `want`. */
static bool exec_shows(dbg_ctx *dbg, const char *line, dbg_status want_status, const char *want)
{
    dbg_status status;

    captured[0] = '\0';
    status = dbg_exec(dbg, line);
    return status == want_status && (!want || strstr(captured, want));
}

static bool vmx_in_guest(dbg_ctx *dbg)
{
    em_x86_vmx vmx;

    return dbg_vmx_state(dbg, &vmx) == DBG_OK && (vmx.flags & EM_VMX_F_NON_ROOT);
}

/* Guest memory through fake_target --vmx: its EPT maps gpa g to host phys 0xC0000 + g, and
 * every guest paging mode maps gva 0x400000 + n * 0x1000 to gpa 0x10000 + n * 0x1000. */
static void test_vmx(dbg_ctx *dbg)
{
    static const char *const modes[] = { "32", "pae", "5", "4" };
    char       command[64];
    char       text[16];
    uint64_t   host_pc;
    uint32_t   done;
    int        index;
    int        pass;

    CHECK(exec_shows(dbg, ".monitor vmx root", DBG_OK, NULL));
    CHECK(exec_shows(dbg, ".monitor vmx ept on", DBG_OK, NULL));
    CHECK(exec_shows(dbg, ".monitor vmx guest off", DBG_OK, NULL));
    CHECK(exec_shows(dbg, "vu", DBG_OK, "00011100"));
    CHECK(exec_shows(dbg, "vda 11000", DBG_OK, "guest page 01"));
    CHECK(exec_shows(dbg, ".monitor vmx guest 4", DBG_OK, NULL));

    dbg_set_space(dbg, DBG_SPACE_GUEST);
    memset(text, 0, sizeof text);
    CHECK(dbg_read_mem(dbg, EM_SPACE_VIRT, 0x401000, text, 13, &done) == DBG_OK && done == 13);
    CHECK(!strcmp(text, "guest page 01"));
    memset(text, 0, sizeof text);
    CHECK(dbg_read_mem(dbg, EM_SPACE_PHYS, 0x11000, text, 13, &done) == DBG_OK && done == 13);
    CHECK(!strcmp(text, "guest page 01"));
    CHECK(dbg_read_mem(dbg, EM_SPACE_VIRT, 0x410000, text, 4, &done) == DBG_E_FAULT && !done);
    CHECK(dbg_read_mem(dbg, EM_SPACE_VIRT, 0x40FFFC, text, 8, &done) == DBG_E_PARTIAL &&
          done == 4);
    dbg_set_space(dbg, DBG_SPACE_HOST);
    CHECK(dbg_read_mem(dbg, EM_SPACE_VIRT, 0x401000, text, 2, &done) == DBG_OK &&
          (uint8_t)text[0] == 0x31 && (uint8_t)text[1] == 0xC0);

    CHECK(exec_shows(dbg, "vdb 401000 L10", DBG_OK, "guest page 01"));
    CHECK(exec_shows(dbg, "!vdb 11000 L10", DBG_OK, "guest page 01"));
    CHECK(exec_shows(dbg, "vu 401100 L1", DBG_OK, "xor rax, rax"));
    CHECK(exec_shows(dbg, "v? rip", DBG_OK, "00401100"));
    CHECK(exec_shows(dbg, "v? dr7", DBG_E_BADARG, "not available for the guest"));
    CHECK(exec_shows(dbg, "vdb 410000 L4", DBG_E_FAULT, "not present in the guest page tables"));
    CHECK(exec_shows(dbg, "vdb 412000 L4", DBG_E_FAULT, "gpa 3f000: EPT violation"));
    CHECK(exec_shows(dbg, "veb 411000 52", DBG_OK, "the EPT marks the page read-only"));
    CHECK(exec_shows(dbg, "vda 411000", DBG_OK, "Read-only page"));
    CHECK(exec_shows(dbg, "veb 411000 72", DBG_OK, NULL));
    CHECK(exec_shows(dbg, "!vpte 401000", DBG_OK,
                     "=> gpa 00000000`00011000 -> phys 00000000`000d1000"));
    CHECK(exec_shows(dbg, "db 401000 L2", DBG_OK, "31 c0"));
    CHECK(exec_shows(dbg, "vbogus", DBG_E_BADARG, "unknown command"));

    /* Guest registers and stack from root, and the executing context in non-root. */
    CHECK(exec_shows(dbg, "vr", DBG_OK, "rip=0000000000401100 rsp=000000000040f000"));
    CHECK(exec_shows(dbg, "vr", DBG_OK, "cr3=0000000000001000"));
    CHECK(exec_shows(dbg, "vr rax=5", DBG_E_BADARG, "cannot be changed"));
    CHECK(exec_shows(dbg, "vk 1", DBG_OK, "0x0000000000401100"));
    host_pc = dbg_pc(dbg);
    CHECK(host_pc != 0x401100);
    CHECK(exec_shows(dbg, ".monitor vmx nonroot", DBG_OK, NULL));
    CHECK(exec_shows(dbg, "r rip", DBG_OK, "rip=0000000000401100"));
    CHECK(exec_shows(dbg, "db 401000 L2", DBG_OK, "31 c0"));
    CHECK(exec_shows(dbg, "u 401040 L1", DBG_OK, "call"));
    CHECK(exec_shows(dbg, "u", DBG_OK, "xor rax, rax"));
    CHECK(exec_shows(dbg, "k 1", DBG_OK, "0x0000000000401100"));
    CHECK(exec_shows(dbg, "vdb 401000 L4", DBG_OK, "67 75 65 73"));
    CHECK(exec_shows(dbg, "!pte 401000", DBG_OK, "=> phys 00000000`00011000"));
    CHECK(exec_shows(dbg, ".monitor vmx root", DBG_OK, NULL));
    CHECK(dbg_pc(dbg) == host_pc);

    /* Steps in the guest; its vmcall exits to the host's handler at 0x401080. */
    CHECK(exec_shows(dbg, ".monitor vmx nonroot", DBG_OK, NULL));
    CHECK(exec_shows(dbg, "t", DBG_OK, "inc rax") && dbg_pc(dbg) == 0x401103);
    CHECK(exec_shows(dbg, "t", DBG_OK, "vmcall") && dbg_pc(dbg) == 0x401106);
    CHECK(exec_shows(dbg, "t", DBG_OK, "VM exit 18 (VMCALL) during the step: the hypervisor"));
    CHECK(dbg_pc(dbg) == 0x401109 && dbg_get_state(dbg) == DBG_STATE_STOPPED);
    CHECK(exec_shows(dbg, "r rax", DBG_OK, "rax=0000000000000001"));
    CHECK(exec_shows(dbg, "t", DBG_OK, "xor rax, rax") && dbg_pc(dbg) == 0x401100);
    CHECK(exec_shows(dbg, "t; t", DBG_OK, NULL) && dbg_pc(dbg) == 0x401106);
    CHECK(exec_shows(dbg, "p", DBG_OK, "handled it") && dbg_pc(dbg) == 0x401109);
    CHECK(exec_shows(dbg, "t; t; t", DBG_OK, NULL) && dbg_pc(dbg) == 0x401106);
    CHECK(exec_shows(dbg, "bp 401080", DBG_OK, NULL));
    CHECK(exec_shows(dbg, "t", DBG_OK, "stopped at a breakpoint in the hypervisor"));
    CHECK(dbg_pc(dbg) == 0x401080 && !vmx_in_guest(dbg));
    CHECK(exec_shows(dbg, "vr", DBG_OK, "rip=0000000000401106"));
    CHECK(exec_shows(dbg, "bc *", DBG_OK, NULL));

    /* The host handler is nop; vmresume. Staying in the host, stepping vmresume runs the
     * guest to its next vmcall exit at the host rip; following, it stops in the guest, and a
     * guest step that exits stops at the host rip. */
    for (pass = 0; pass < 2; pass++) {
        dbg->force_soft_bp = pass == 1;
        CHECK(exec_shows(dbg, ".vmstep", DBG_OK, "stay in their space"));
        CHECK(exec_shows(dbg, "t", DBG_OK, "vmresume") && dbg_pc(dbg) == 0x401081);
        CHECK(exec_shows(dbg, "t", DBG_OK, "VM exit 18 (VMCALL): back at the host rip"));
        CHECK(dbg_pc(dbg) == 0x401080 && !vmx_in_guest(dbg));
        CHECK(exec_shows(dbg, "vr", DBG_OK, "rip=0000000000401106"));
        CHECK(exec_shows(dbg, ".vmstep follow", DBG_OK, "follow the cpu"));
        CHECK(exec_shows(dbg, "t; t", DBG_OK, NULL));
        CHECK(dbg_pc(dbg) == 0x401109 && vmx_in_guest(dbg));
        CHECK(exec_shows(dbg, "t; t; t", DBG_OK, NULL) && dbg_pc(dbg) == 0x401106);
        CHECK(exec_shows(dbg, "t", DBG_OK, "VM exit 18 (VMCALL) during the step: stopped at"));
        CHECK(dbg_pc(dbg) == 0x401080 && !vmx_in_guest(dbg));
        CHECK(exec_shows(dbg, ".vmstep stay", DBG_OK, NULL));
        CHECK(exec_shows(dbg, ".vmstep bogus", DBG_E_BADARG, "expected stay or follow"));
    }
    dbg->force_soft_bp = false;
    CHECK(exec_shows(dbg, ".monitor vmx root", DBG_OK, NULL));

    for (index = 0; index < (int)(sizeof modes / sizeof modes[0]); index++) {
        snprintf(command, sizeof command, ".monitor vmx guest %s", modes[index]);
        CHECK(exec_shows(dbg, command, DBG_OK, NULL));
        CHECK(exec_shows(dbg, "vda 401000", DBG_OK, "guest page 01"));
        CHECK(exec_shows(dbg, "vda 40f000", DBG_OK, "guest page 0f"));
    }
}

static void on_event(void *user, const dbg_event *ev)
{
    static const char *names[] = { "connected", "disconnected", "running", "stopped" };

    (void)user;
    if (ev->kind == DBG_EV_STOPPED) {
        stops++;
        last_reason = ev->reason;
        last_bp = ev->bp_id;
        printf("event: stopped, reason %d, pc %016llX\n", (int)ev->reason,
               (unsigned long long)ev->pc);
    } else {
        printf("event: %s\n", names[ev->kind]);
    }
}

/* Poll until the target stops (at most 2 s). */
static int wait_stop(dbg_ctx *dbg)
{
    int i;

    for (i = 0; i < 200 && dbg_get_state(dbg) != DBG_STATE_STOPPED; i++) {
        dbg_poll(dbg);
        sleep_ms(10);
    }
    return dbg_get_state(dbg) == DBG_STATE_STOPPED;
}

/* Byte at a physical address: shows a planted 0xCC, unlike virtual reads. */
static uint8_t phys_byte(dbg_ctx *dbg, uint64_t pa)
{
    uint8_t b = 0;

    mem_read_raw(dbg, EM_SPACE_PHYS, pa, &b, 1, NULL);
    return b;
}

/* Breakpoints by space against fake_target --vmx, with stub breakpoints and then with int3:
 * the guest's loop is at 0x401100 (host phys 0xD1100), its vmcall exits to the host's
 * handler at 0x401080. A host breakpoint at a guest address must not stop the guest. */
static void test_vmx_bps(dbg_ctx *dbg)
{
    uint8_t byte;
    int     pass;

    for (pass = 0; pass < 2; pass++) {
        dbg->force_soft_bp = pass == 1;
        CHECK(exec_shows(dbg, ".monitor vmx nonroot", DBG_OK, NULL));
        CHECK(exec_shows(dbg, "bp 401100", DBG_OK, NULL));
        CHECK(exec_shows(dbg, "vbp 401109", DBG_OK, "] guest"));
        CHECK(exec_shows(dbg, "bl", DBG_OK, "] guest"));
        if (pass == 1) {
            CHECK(phys_byte(dbg, 0xD1109) == 0xCC);
            CHECK(exec_shows(dbg, "vdb 401109 L1", DBG_OK, " eb "));
            CHECK(dbg_read_mem(dbg, EM_SPACE_PHYS, 0xD1109, &byte, 1, NULL) == DBG_OK &&
                  byte == 0xEB);            byte = 0x90;
            CHECK(dbg_write_mem(dbg, EM_SPACE_PHYS, 0xD1109, &byte, 1, NULL) == DBG_OK);
            CHECK(phys_byte(dbg, 0xD1109) == 0xCC);
            CHECK(exec_shows(dbg, "vdb 401109 L1", DBG_OK, " 90 "));
            byte = 0xEB;
            CHECK(dbg_write_mem(dbg, EM_SPACE_PHYS, 0xD1109, &byte, 1, NULL) == DBG_OK);
            CHECK(phys_byte(dbg, 0xD1109) == 0xCC);
            CHECK(exec_shows(dbg, "vdb 401109 L1", DBG_OK, " eb "));
        }
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg));
        CHECK(dbg_pc(dbg) == 0x401109 && vmx_in_guest(dbg));
        CHECK(dbg->last_stop.reason == EM_STOP_BREAKPOINT);
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg));
        CHECK(dbg_pc(dbg) == 0x401109 && vmx_in_guest(dbg));
        CHECK(exec_shows(dbg, "bp 401080", DBG_OK, NULL));
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg));
        CHECK(dbg_pc(dbg) == 0x401080 && !vmx_in_guest(dbg));
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg));
        CHECK(dbg_pc(dbg) == 0x401109 && vmx_in_guest(dbg));
        CHECK(exec_shows(dbg, "bc *", DBG_OK, NULL));
        CHECK(phys_byte(dbg, 0xD1109) == 0xEB);
        CHECK(exec_shows(dbg, "t; t; t", DBG_OK, NULL) && dbg_pc(dbg) == 0x401106);
        CHECK(exec_shows(dbg, "t", DBG_OK, "handled it") && dbg_pc(dbg) == 0x401109);
        CHECK(vmx_in_guest(dbg) && phys_byte(dbg, 0xD1109) == 0xEB);
    }
    dbg->force_soft_bp = false;
    CHECK(exec_shows(dbg, ".monitor vmx root", DBG_OK, NULL));
}

/* A vbp at a gva the guest has not mapped yet (0x800000 is mapped only by the 32-bit guest
 * page tables, to host phys 0xC0000) is kept as pending; be plants it once it is mapped. */
static void test_vmx_pending_bp(dbg_ctx *dbg)
{
    const dbg_bp *bp;
    char          command[32];

    dbg->force_soft_bp = true;
    CHECK(exec_shows(dbg, ".monitor vmx guest 4", DBG_OK, NULL));
    CHECK(exec_shows(dbg, "vbp 800000", DBG_OK, "guest, pending: address not mapped"));
    CHECK(exec_shows(dbg, "bl", DBG_OK, " p "));
    bp = dbg_bp_get(dbg, 0);
    CHECK(bp && !bp->planted && dbg_bp_pending(bp));
    CHECK(phys_byte(dbg, 0xC0000) != 0xCC);

    snprintf(command, sizeof command, "be %u", bp ? bp->id : 0);
    CHECK(exec_shows(dbg, command, DBG_OK, "still pending: address not mapped"));
    CHECK(exec_shows(dbg, ".monitor vmx guest 32", DBG_OK, NULL));
    CHECK(exec_shows(dbg, command, DBG_OK, NULL));
    bp = dbg_bp_get(dbg, 0);
    CHECK(bp && bp->planted && !dbg_bp_pending(bp));
    CHECK(phys_byte(dbg, 0xC0000) == 0xCC);

    CHECK(exec_shows(dbg, "bc *", DBG_OK, NULL));
    CHECK(phys_byte(dbg, 0xC0000) != 0xCC);
    CHECK(exec_shows(dbg, ".monitor vmx guest 4", DBG_OK, NULL));
    dbg->force_soft_bp = false;
}

static void put_le(uint8_t *out, size_t *len, uint64_t value, uint32_t size)
{
    uint32_t i;

    for (i = 0; i < size; i++)
        out[(*len)++] = (uint8_t)(value >> (i * 8));
}

/* .ids with only saver's caller sp rules (rsp + 8, + 0x10 after push rbx, + 8 before ret),
 * so frame_setup takes the caller sp from the .ids and the saved rbx from .pdata. */
static int write_saver_ids(const char *path, uint64_t fingerprint)
{
    static const char strs[] = "\0saver\0rsp";
    static const uint64_t starts[] = { 0x1060, 0x1066, 0x106F };
    static const uint64_t offsets[] = { 8, 0x10, 8 };
    uint8_t  out[512];
    size_t   len;
    size_t   offset;
    uint32_t sections;
    uint32_t i;
    FILE    *file;

    sections = fingerprint ? 5 : 4;
    memcpy(out, "EIDS", 4);
    len = 4;
    put_le(out, &len, 2, 4);
    put_le(out, &len, sections, 4);
    put_le(out, &len, 0, 4);
    put_le(out, &len, 0x10000, 8);
    offset = 24 + sections * 24;
    memcpy(out + len, "STRS", 4); len += 4; put_le(out, &len, 1, 4);
    put_le(out, &len, offset, 8); put_le(out, &len, sizeof strs, 8);
    offset += sizeof strs;
    memcpy(out + len, "TYPE", 4); len += 4; put_le(out, &len, 28, 4);
    put_le(out, &len, offset, 8); put_le(out, &len, 28, 8);
    offset += 28;
    memcpy(out + len, "FUNC", 4); len += 4; put_le(out, &len, 40, 4);
    put_le(out, &len, offset, 8); put_le(out, &len, 40, 8);
    offset += 40;
    memcpy(out + len, "CFA ", 4); len += 4; put_le(out, &len, 24, 4);
    put_le(out, &len, offset, 8); put_le(out, &len, 3 * 24, 8);
    offset += 3 * 24;
    if (fingerprint) {
        memcpy(out + len, "IDNT", 4); len += 4; put_le(out, &len, 48, 4);
        put_le(out, &len, offset, 8); put_le(out, &len, 48, 8);
    }
    memcpy(out + len, strs, sizeof strs);
    len += sizeof strs;
    memset(out + len, 0, 28);
    len += 28;
    put_le(out, &len, 0x1060, 8); put_le(out, &len, 0x1070, 8); put_le(out, &len, 1, 4);
    put_le(out, &len, 0, 4); put_le(out, &len, 0, 4); put_le(out, &len, 0, 4);
    put_le(out, &len, 0, 4); put_le(out, &len, 3, 4);
    for (i = 0; i < 3; i++) {
        put_le(out, &len, starts[i], 8); put_le(out, &len, 7, 4); put_le(out, &len, 0, 4);
        put_le(out, &len, offsets[i], 8);
    }
    if (fingerprint) {
        put_le(out, &len, 1, 4);
        put_le(out, &len, 0, 4);
        put_le(out, &len, fingerprint, 8);
        memset(out + len, 0, 32);
        len += 32;
    }
    file = fopen(path, "wb");
    if (!file)
        return 0;
    fwrite(out, 1, len, file);
    fclose(file);
    return 1;
}

static int frame_reg_value(const dbg_frame_regs *frame_regs, const char *name, bool at_entry,
                           uint64_t *value)
{
    uint32_t i;

    for (i = 0; i < frame_regs->count; i++) {
        if (strcmp(frame_regs->regs[i].name, name) || frame_regs->regs[i].at_entry != at_entry)
            continue;
        *value = frame_regs->regs[i].value;
        return 1;
    }
    return 0;
}

/* saver at 0x40106D, called from main (return 0x401035), main from start (0x401045).
 * saver spilled rcx = 0xC0FFEE and pushed the caller's rbx = 0x5555, then set rbx = 0x1234. */
static void frame_regs_checks(dbg_ctx *dbg)
{
    dbg_frame_regs frame_regs;
    uint64_t       value;
    uint32_t       done;
    int            i;

    value = 0x401035;
    CHECK(dbg_write_mem(dbg, EM_SPACE_VIRT, 0x40FE00, &value, 8, &done) == DBG_OK);
    value = 0x401045;
    CHECK(dbg_write_mem(dbg, EM_SPACE_VIRT, 0x40FE30, &value, 8, &done) == DBG_OK);
    CHECK(dbg_exec(dbg, "r rip=401060; r rsp=40fe00; r rcx=c0ffee; r rbx=5555") == DBG_OK);
    for (i = 0; i < 3; i++)
        CHECK(dbg_step(dbg) == DBG_OK);
    CHECK(dbg_pc(dbg) == 0x40106D && dbg_regs(dbg)->core.rbx == 0x1234);

    CHECK(dbg_get_frame_regs(dbg, &frame_regs) == DBG_OK && frame_regs.number == 0);
    CHECK(frame_reg_value(&frame_regs, "rbx", false, &value) && value == 0x1234);
    CHECK(frame_reg_value(&frame_regs, "rcx", true, &value) && value == 0xC0FFEE);

    CHECK(dbg_set_frame(dbg, 1) == DBG_OK && dbg_get_frame_regs(dbg, &frame_regs) == DBG_OK);
    CHECK(frame_regs.number == 1 && frame_regs.pc == 0x401035);
    CHECK(frame_reg_value(&frame_regs, "rsp", false, &value) && value == 0x40FE08);
    CHECK(frame_reg_value(&frame_regs, "rbx", false, &value) && value == 0x5555);
    CHECK(!frame_reg_value(&frame_regs, "rax", false, &value));
    CHECK(!frame_reg_value(&frame_regs, "rcx", true, &value));
    CHECK(dbg_exec(dbg, ".frame /r 1") == DBG_OK);

    CHECK(dbg_set_frame(dbg, 2) == DBG_OK && dbg_get_frame_regs(dbg, &frame_regs) == DBG_OK);
    CHECK(frame_regs.pc == 0x401045);
    CHECK(frame_reg_value(&frame_regs, "rsp", false, &value) && value == 0x40FE38);
    CHECK(frame_reg_value(&frame_regs, "rbx", false, &value) && value == 0x5555);
    CHECK(dbg_set_frame(dbg, 0) == DBG_OK);
}

static char *dup_text(const char *text)
{
    char *copy;

    copy = malloc(strlen(text) + 1);
    if (copy)
        strcpy(copy, text);
    return copy;
}

static bool add_inline_module(dbg_ctx *dbg)
{
    sym_module  module;
    sym_builder builder;
    sym_module *grown;
    uint32_t    file;
    uint32_t    site;

    memset(&module, 0, sizeof module);
    module.pub.base = 0x401000;
    module.pub.end = 0x401050;
    symbuild_init(&builder, &module);
    file = symbuild_file(&builder, "inline.c", 8);
    symbuild_func(&builder, 0x401020, 0x40103A, "main", 4);
    symbuild_line(&builder, 0x401020, 0x401024, 1, file);
    symbuild_line(&builder, 0x401024, 0x40102B, 2, file);
    symbuild_line(&builder, 0x40102B, 0x401030, 3, file);
    symbuild_line(&builder, 0x401030, 0x401035, 4, file);
    symbuild_line(&builder, 0x401035, 0x40103A, 5, file);
    site = symbuild_inline(&builder, "setup", 5, SYM_NO_INLINE, 1);
    symbuild_inline_range(&builder, site, 0x401024, 0x401030);
    symbuild_inline_line(&builder, 0x401024, 0x40102B, 20, file, 1);
    symbuild_inline_line(&builder, 0x40102B, 0x401030, 21, file, 1);
    if (symbuild_finish(&builder) != DBG_OK)
        return false;
    module.name = dup_text("inline");
    module.symbol_file = dup_text("inline.c");
    module.by_name = malloc(sizeof *module.by_name);
    grown = realloc(dbg->modules, (size_t)(dbg->module_count + 1) * sizeof *grown);
    if (!module.name || !module.symbol_file || !module.by_name || !grown)
        return false;
    module.by_name[0] = &module.funcs[0];
    module.pub.name = module.name;
    module.pub.symbol_file = module.symbol_file;
    dbg->modules = grown;
    dbg->modules[dbg->module_count++] = module;
    return true;
}

static bool first_frames(void *user, const dbg_frame *frame)
{
    dbg_frame *frames;

    frames = user;
    if (frame->number < 2)
        frames[frame->number] = *frame;
    return frame->number < 1;
}

static void inline_step_checks(dbg_ctx *dbg)
{
    dbg_frame  frames[2];
    dbg_source source;
    char       site[96];

    CHECK(add_inline_module(dbg));

    CHECK(dbg_exec(dbg, "r rip=401020; r rsp=40ff00") == DBG_OK);
    CHECK(dbg_step_line(dbg, false) == DBG_OK && dbg_pc(dbg) == 0x401024);
    CHECK(dbg_pc_source(dbg, 0, 0x401024, &source) && source.line == 2 &&
          !strcmp(source.function, "main"));
    memset(frames, 0, sizeof frames);
    CHECK(dbg_stack_walk(dbg, 2, first_frames, frames) == DBG_OK && !frames[0].is_inline);
    CHECK(dbg_step_line(dbg, false) == DBG_OK && dbg_pc(dbg) == 0x401030);

    CHECK(dbg_exec(dbg, "r rip=401020; r rsp=40ff00") == DBG_OK);
    CHECK(dbg_step_line(dbg, false) == DBG_OK && dbg_pc(dbg) == 0x401024);
    CHECK(dbg_step_line(dbg, true) == DBG_OK && dbg_pc(dbg) == 0x401024);
    CHECK(dbg_pc_source(dbg, 0, 0x401024, &source) && source.line == 20 &&
          !strcmp(source.function, "setup"));
    CHECK(dbg_step_line(dbg, false) == DBG_OK && dbg_pc(dbg) == 0x40102B);

    memset(frames, 0, sizeof frames);
    CHECK(dbg_stack_walk(dbg, 2, first_frames, frames) == DBG_OK);
    CHECK(frames[0].is_inline && !frames[1].is_inline && frames[1].inline_level == 1);
    CHECK(dbg_frame_format(dbg, &frames[0], site, sizeof site) && !strcmp(site, "inline!setup [inlined]"));
    CHECK(dbg_frame_source(dbg, &frames[0], &source) && source.line == 21);
    CHECK(dbg_frame_source(dbg, &frames[1], &source) && source.line == 2 &&
          !strcmp(source.function, "main"));

    CHECK(dbg_step_line(dbg, false) == DBG_OK && dbg_pc(dbg) == 0x401030);

    CHECK(dbg_exec(dbg, "r rip=401020; r rsp=40ff00") == DBG_OK);
    CHECK(dbg_step_line(dbg, true) == DBG_OK && dbg_pc(dbg) == 0x401024);
    CHECK(dbg_pc_source(dbg, 0, 0x401024, &source) && source.line == 20);

    CHECK(dbg_exec(dbg, "r rip=401024; r rsp=40ffd8") == DBG_OK);
    CHECK(dbg_step_out(dbg) == DBG_OK && dbg_pc(dbg) == 0x401030);

    CHECK(dbg_exec(dbg, "unload inline") == DBG_OK);
}

int main(int argc, char **argv)
{
    static const uint8_t checksum_start[] = { 0x31, 0xC0, 0x85, 0xF6 };
    dbg_callbacks        cb = { on_output, on_event, NULL };
    const char          *host = argc > 1 ? argv[1] : "127.0.0.1";
    uint16_t             port = (uint16_t)(argc > 2 ? atoi(argv[2]) : 4242);
    const em_x86_regs   *r;
    dbg_ctx             *dbg;
    uint8_t              buf[64];
    uint8_t              pattern[8] = { 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4 };
    uint32_t             done;
    uint32_t             n;
    dbg_insn             insns[3];
    dbg_insn             forward[8];
    dbg_insn             back[7];
    bool                 exact;
    uint32_t             id;
    uint64_t             fingerprint;
    dbg_image            image;
    int                  i;

    dbg = dbg_create(&cb);
    CHECK(dbg != NULL);
    if (!dbg)
        return 1;

    if (dbg_connect(dbg, host, port) != DBG_OK) {
        printf("is emstub_fake_target running?\n");
        return 1;
    }
    CHECK(dbg_get_state(dbg) == DBG_STATE_STOPPED);          /* fake target starts stopped */
    CHECK(dbg_target(dbg) && dbg_target(dbg)->cpu_count == 1);
    CHECK(dbg_target_supports(dbg, EM_CMD_BP_SET));
    CHECK(!dbg_target_supports(dbg, EM_CMD_READ_MSR));

    r = dbg_regs(dbg);
    CHECK(r && r->core.rip == 0x401040 && r->ctrl.cr3 == 0x1000 && r->seg.cs.selector == 0x10);

    /* Virtual read through the stub's page walker. */
    CHECK(dbg_read_mem(dbg, EM_SPACE_VIRT, 0x401000, buf, 4, &done) == DBG_OK && done == 4);
    CHECK(!memcmp(buf, checksum_start, 4));
    CHECK(dbg_read_mem(dbg, EM_SPACE_VIRT, 0x900000, buf, 4, &done) == DBG_E_FAULT);

    /* Write + read back in the data page's spare area. */
    CHECK(dbg_write_mem(dbg, EM_SPACE_VIRT, 0x402100, pattern, sizeof pattern, &done) == DBG_OK);
    CHECK(dbg_read_mem(dbg, EM_SPACE_VIRT, 0x402100, buf, sizeof pattern, &done) == DBG_OK);
    CHECK(!memcmp(buf, pattern, sizeof pattern));

    /* Single steps: start -> main -> sub rsp -> lea rdi. */
    CHECK(dbg_step(dbg) == DBG_OK && (r = dbg_regs(dbg)) && r->core.rip == 0x401020);
    CHECK(dbg_step(dbg) == DBG_OK && (r = dbg_regs(dbg)) && r->core.rip == 0x401024);
    CHECK(dbg_step(dbg) == DBG_OK && (r = dbg_regs(dbg)) && r->core.rip == 0x40102B &&
          r->core.rdi == 0x402000);

    /* Free run, then pause. */
    CHECK(dbg_continue(dbg) == DBG_OK && dbg_get_state(dbg) == DBG_STATE_RUNNING);
    CHECK(dbg_regs(dbg) == NULL);
    CHECK(dbg_step(dbg) == DBG_E_RUNNING);
    for (i = 0; i < 20; i++) {
        dbg_poll(dbg);
        sleep_ms(10);
    }
    CHECK(dbg_read_mem(dbg, EM_SPACE_VIRT, 0x401000, buf, 4, &done) == DBG_OK);  /* while running */
    CHECK(dbg_pause(dbg) == DBG_OK && dbg_get_state(dbg) == DBG_STATE_STOPPED);
    r = dbg_regs(dbg);
    CHECK(r && r->core.rip >= 0x401000 && r->core.rip < 0x401050);

    CHECK(dbg_monitor(dbg, "info") == DBG_OK);

    /* Disassembly of checksum(). */
    CHECK(dbg_get_cpu_mode(dbg) == DBG_MODE_LONG64);
    CHECK(dbg_disasm(dbg, 0x401000, insns, 3, &n) == DBG_OK && n == 3);
    CHECK(!strcmp(insns[0].text, "xor eax, eax") && insns[0].len == 2);
    CHECK(insns[2].flow == DBG_FLOW_JCC && insns[2].has_target && insns[2].target == 0x401017);

    /* Backwards, without symbols: the 7 instructions that end where the 8th starts. */
    CHECK(dbg_disasm(dbg, 0x401000, forward, 8, &n) == DBG_OK && n == 8);
    CHECK(dbg_disasm_back(dbg, forward[7].addr, back, 7, &n, &exact) == DBG_OK && n == 7 && !exact);
    for (i = 0; i < 7; i++)
        CHECK(back[i].addr == forward[i].addr && !strcmp(back[i].text, forward[i].text));
    CHECK(dbg_exec(dbg, "ub 401008 L2") == DBG_OK);

    /* Step over "call main" with the stub's breakpoint, then with a 0xCC in memory. */
    for (i = 0; i < 2; i++) {
        dbg->force_soft_bp = i == 1;
        CHECK(dbg_exec(dbg, "r rip=401040; r rsp=40ff00; r rax=0") == DBG_OK);
        CHECK(dbg_pc(dbg) == 0x401040);
        CHECK(dbg_step_over(dbg) == DBG_OK && dbg_get_state(dbg) == DBG_STATE_STOPPED);
        r = dbg_regs(dbg);
        CHECK(r && r->core.rip == 0x401045 && r->core.rax == 2 && r->core.rsp == 0x40FF00);
        CHECK(dbg_read_mem(dbg, EM_SPACE_VIRT, 0x401045, buf, 1, &done) == DBG_OK && buf[0] == 0xEB);
        CHECK(!dbg->temp_bp.pub.planted);
    }
    /* Step over a plain instruction is a single step. */
    CHECK(dbg_step_over(dbg) == DBG_OK && dbg_pc(dbg) == 0x401040);

    /* User breakpoints, through the stub and then as 0xCC. 0x401008 (loop body) is at
     * physical 0x11008; its first byte is 0x0F. */
    for (i = 0; i < 2; i++) {
        dbg->force_soft_bp = i == 1;
        CHECK(dbg_exec(dbg, "bc *; r rip=401040; r rsp=40ff00") == DBG_OK);
        CHECK(dbg_bp_add_cpu(dbg, EM_BP_EXEC, 0x401008, 1, EM_CPU_ALL, &id) == DBG_OK);
        CHECK(!strcmp(dbg_bp_where(dbg, id), i ? "int3" : "emulator"));
        CHECK(phys_byte(dbg, 0x11008) == (i ? 0xCC : 0x0F));
        CHECK(dbg_read_mem(dbg, EM_SPACE_VIRT, 0x401008, buf, 1, &done) == DBG_OK && buf[0] == 0x0F);
        CHECK(dbg_disasm(dbg, 0x401008, insns, 1, &n) == DBG_OK && !strncmp(insns[0].text, "movzx", 5));

        /* hit, then resume from it: the loop comes round and hits again */
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg));
        CHECK(dbg_pc(dbg) == 0x401008 && last_reason == EM_STOP_BREAKPOINT && last_bp == id);
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg));
        CHECK(dbg_pc(dbg) == 0x401008 && bp_find(dbg, 0x401008, EM_BP_EXEC)->pub.hits == 2);

        /* stepping from a breakpoint runs the instruction and keeps the breakpoint */
        CHECK(dbg_step(dbg) == DBG_OK && dbg_pc(dbg) == 0x40100C);
        CHECK(phys_byte(dbg, 0x11008) == (i ? 0xCC : 0x0F));

        /* step over a call that has a breakpoint on it */
        CHECK(dbg_exec(dbg, "bc *; bp 401030; r rip=401040; r rsp=40ff00") == DBG_OK);
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && dbg_pc(dbg) == 0x401030);
        CHECK(dbg_step_over(dbg) == DBG_OK && dbg_pc(dbg) == 0x401035);
        r = dbg_regs(dbg);
        CHECK(r && r->core.rax == 2 && last_reason == EM_STOP_STEP);
        CHECK(bp_find(dbg, 0x401030, EM_BP_EXEC) && bp_find(dbg, 0x401030, EM_BP_EXEC)->pub.planted);
        CHECK(phys_byte(dbg, 0x11030) == (i ? 0xCC : 0xE8));

        /* writing over a 0xCC breakpoint updates its saved byte, not the 0xCC */
        buf[0] = 0xE8;
        CHECK(dbg_write_mem(dbg, EM_SPACE_VIRT, 0x401030, buf, 1, &done) == DBG_OK);
        CHECK(phys_byte(dbg, 0x11030) == (i ? 0xCC : 0xE8));

        /* removing it restores the code */
        CHECK(dbg_exec(dbg, "bc *") == DBG_OK && dbg_bp_count(dbg) == 0);
        CHECK(phys_byte(dbg, 0x11030) == 0xE8);
    }
    dbg->force_soft_bp = false;

    /* Data breakpoint: the fake target has no watchpoints, so it goes into DR0 / DR7. */
    CHECK(dbg_exec(dbg, "ba w 8 40ff00") == DBG_OK);
    r = dbg_regs(dbg);
    CHECK(r && r->ctrl.dr0 == 0x40FF00 && (r->ctrl.dr7 & 1) && ((r->ctrl.dr7 >> 16) & 0xF) == 0x9);
    CHECK(dbg_exec(dbg, "bc *") == DBG_OK && r->ctrl.dr0 == 0 && !(r->ctrl.dr7 & 1));

    /* Frame registers, unwound with .pdata, then with an .ids giving the caller sp. */
    frame_regs_checks(dbg);
    CHECK(write_saver_ids("smoke_saver.ids", 0));
    CHECK(dbg_exec(dbg, "load smoke_saver.ids 400000") == DBG_OK);
    frame_regs_checks(dbg);
    CHECK(dbg_exec(dbg, "unload smoke_saver") == DBG_OK);
    remove("smoke_saver.ids");

    CHECK(image_fingerprint(dbg, 0x401060, &fingerprint) && fingerprint != 0);
    CHECK(write_saver_ids("smoke_found.ids", fingerprint));
    CHECK(write_saver_ids("smoke_stale.ids", fingerprint ^ 1));
    CHECK(dbg_exec(dbg, ".sympath .") == DBG_OK);
    CHECK(dbg_find_image(dbg, 0x401060, &image) == DBG_OK && image.ids_match &&
          strstr(image.file, "smoke_found.ids") != NULL);
    CHECK(dbg_exec(dbg, "find 401060") == DBG_OK);
    CHECK(dbg_exec(dbg, "load smoke_stale.ids 400000") == DBG_OK);
    CHECK(dbg_exec(dbg, "unload smoke_found") == DBG_OK);
    CHECK(dbg_exec(dbg, "unload smoke_stale") != DBG_OK);
    remove("smoke_found.ids");
    remove("smoke_stale.ids");

    inline_step_checks(dbg);

    if (dbg_target(dbg) && (dbg_target(dbg)->regblocks & EM_RB_BIT(EM_RB_X86_VMX))) {
        test_vmx(dbg);
        test_vmx_bps(dbg);
        test_vmx_pending_bp(dbg);
    }
    else
        printf("no VMX state reported: start emstub_fake_target --vmx to test guest memory\n");

    dbg_disconnect(dbg);
    CHECK(dbg_get_state(dbg) == DBG_STATE_DISCONNECTED);
    CHECK(dbg_step(dbg) == DBG_E_DISCONNECTED);
    dbg_destroy(dbg);

    printf("%d stop events\n%s (%d failures)\n", stops, failures ? "FAILED" : "ALL PASSED", failures);
    return failures != 0;
}
