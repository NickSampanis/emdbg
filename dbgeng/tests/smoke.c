/* End-to-end check of dbgeng against a running fake_target:
 *
 *   emstub_fake_target [--vmx] [--reverse]   (in one terminal)
 *   dbgeng_smoke [host] [port]    (in another)
 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "dbg.h"          /* private: force_soft_bp, temp_bp */
#include "cmd.h"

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
    CHECK(exec_shows(dbg, "r rax=5", DBG_E_BADARG, "cannot be changed"));
    CHECK(exec_shows(dbg, "db 401000 L4", DBG_OK, "67 75 65 73"));
    CHECK(exec_shows(dbg, "hdb 401000 L2", DBG_OK, "31 c0"));
    CHECK(exec_shows(dbg, "hu 401040 L1", DBG_OK, "call"));
    CHECK(exec_shows(dbg, "hu", DBG_E_BADARG, "needs an address"));
    CHECK(exec_shows(dbg, "u", DBG_OK, "xor rax, rax"));
    CHECK(exec_shows(dbg, "k 1", DBG_OK, "0x0000000000401100"));
    CHECK(exec_shows(dbg, "vdb 401000 L4", DBG_OK, "67 75 65 73"));
    CHECK(exec_shows(dbg, "!pte 401000", DBG_OK,
                     "=> gpa 00000000`00011000 -> phys 00000000`000d1000"));
    CHECK(exec_shows(dbg, "!hpte 401000", DBG_OK, "=> phys 00000000`00011000"));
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
    CHECK(exec_shows(dbg, "hbp 401080", DBG_OK, NULL));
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
        /* bp at a guest stop belongs to the guest, so 401100 stops the guest. */
        CHECK(dbg_pc(dbg) == 0x401100 && vmx_in_guest(dbg));
        CHECK(exec_shows(dbg, "hbp 401080", DBG_OK, NULL));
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

static void put_section(uint8_t *out, size_t *dir_len, size_t *data_offset, const char *tag,
                        uint32_t entry_size, uint32_t count)
{
    memcpy(out + *dir_len, tag, 4);
    *dir_len += 4;
    put_le(out, dir_len, entry_size, 4);
    put_le(out, dir_len, *data_offset, 8);
    put_le(out, dir_len, (uint64_t)entry_size * count, 8);
    *data_offset += (size_t)entry_size * count;
}

static void ids_entry_loc_checks(dbg_ctx *dbg)
{
    static const char strs[] = "\0a1\0a2\0rdi";
    sym_module module;
    uint8_t    out[512];
    size_t     len;
    size_t     offset;
    sym_member *params;

    memset(out, 0, sizeof out);
    memcpy(out, "EIDS", 4);
    len = 4;
    put_le(out, &len, 2, 4);
    put_le(out, &len, 4, 4);
    put_le(out, &len, 0, 4);
    put_le(out, &len, 0x1000, 8);
    offset = 24 + 4 * 24;
    put_section(out, &len, &offset, "STRS", 1, sizeof strs);
    put_section(out, &len, &offset, "TYPE", 28, 2);
    put_section(out, &len, &offset, "MEMB", 24, 3);
    put_section(out, &len, &offset, "LOC ", 32, 2);

    memcpy(out + len, strs, sizeof strs);
    len += sizeof strs;
    len += 28;
    put_le(out, &len, SYM_TYPE_FUNCTION, 1); put_le(out, &len, 0, 1);
    put_le(out, &len, SYM_CC_SYSV_X64, 2); put_le(out, &len, 0, 4); put_le(out, &len, 0, 4);
    put_le(out, &len, 0, 4); put_le(out, &len, 0, 4); put_le(out, &len, 0, 4);
    put_le(out, &len, 3, 4);

    put_le(out, &len, 1, 4); put_le(out, &len, 0, 4); put_le(out, &len, 0, 8);
    put_le(out, &len, 0, 4); put_le(out, &len, 1, 4);
    put_le(out, &len, 4, 4); put_le(out, &len, 0, 4); put_le(out, &len, 1, 8);
    put_le(out, &len, 0, 4); put_le(out, &len, 2, 4);
    put_le(out, &len, 0, 4); put_le(out, &len, 0, 4); put_le(out, &len, 2, 8);
    put_le(out, &len, 0, 4); put_le(out, &len, 9, 4);

    put_le(out, &len, SYM_LOC_REGISTER, 4); put_le(out, &len, 7, 4); put_le(out, &len, 0, 8);
    put_le(out, &len, 0, 8); put_le(out, &len, 0, 8);
    put_le(out, &len, SYM_LOC_CALLER_SP, 4); put_le(out, &len, 0, 4); put_le(out, &len, 8, 8);
    put_le(out, &len, 0, 8); put_le(out, &len, 0, 8);
    CHECK(len == offset);

    memset(&module, 0, sizeof module);
    module.symbol_file = (char *)"entry_loc.ids";
    CHECK(ids_parse_v2(dbg, &module, out, len) == DBG_OK);
    CHECK(module.pub.type_count == 2 && module.types[1].kind == SYM_TYPE_FUNCTION);
    CHECK(module.types[1].call_conv == SYM_CC_SYSV_X64 && module.types[1].member_count == 3);
    params = &module.members[module.types[1].first_member];
    CHECK(params[0].has_entry_loc && params[0].entry_loc == 0);
    CHECK(module.locations[0].kind == SYM_LOC_REGISTER && module.locations[0].reg &&
          !strcmp(module.locations[0].reg->name, "rdi"));
    CHECK(params[1].has_entry_loc && params[1].entry_loc == 1);
    CHECK(module.locations[1].kind == SYM_LOC_CALLER_SP && module.locations[1].offset == 8);
    CHECK(!params[2].has_entry_loc);

    free(module.strings);
    free(module.types);
    free(module.members);
    free(module.enumerators);
    free(module.locations);
    free(module.vars);
    free(module.globals);
    free(module.caller_sps);
    free(module.funcs);
    free(module.lines);
    free(module.files);
}

static int write_args_ids(const char *path)
{
    static const char strs[] = "\0saver\0Count\0Ctx\0Extra\0rcx\0uint32_t";
    uint8_t out[512];
    size_t  len;
    size_t  offset;
    FILE   *file;

    memset(out, 0, sizeof out);
    memcpy(out, "EIDS", 4);
    len = 4;
    put_le(out, &len, 2, 4);
    put_le(out, &len, 5, 4);
    put_le(out, &len, 0, 4);
    put_le(out, &len, 0x10000, 8);
    offset = 24 + 5 * 24;
    put_section(out, &len, &offset, "STRS", 1, sizeof strs);
    put_section(out, &len, &offset, "FUNC", 40, 1);
    put_section(out, &len, &offset, "TYPE", 28, 3);
    put_section(out, &len, &offset, "MEMB", 24, 3);
    put_section(out, &len, &offset, "LOC ", 32, 2);

    memcpy(out + len, strs, sizeof strs);
    len += sizeof strs;
    put_le(out, &len, 0x1060, 8); put_le(out, &len, 0x1070, 8); put_le(out, &len, 1, 4);
    put_le(out, &len, 2, 4); len += 16;

    len += 28;
    put_le(out, &len, SYM_TYPE_UINT, 1); put_le(out, &len, 0, 1); put_le(out, &len, 0, 2);
    put_le(out, &len, 4, 4); put_le(out, &len, 27, 4); len += 16;
    put_le(out, &len, SYM_TYPE_FUNCTION, 1); put_le(out, &len, 0, 1);
    put_le(out, &len, SYM_CC_SYSV_X64, 2); len += 8; put_le(out, &len, 1, 4); len += 8;
    put_le(out, &len, 3, 4);

    put_le(out, &len, 7, 4); put_le(out, &len, 1, 4); put_le(out, &len, 0, 8);
    put_le(out, &len, 0, 4); put_le(out, &len, 1, 4);
    put_le(out, &len, 13, 4); put_le(out, &len, 0, 4); put_le(out, &len, 1, 8);
    put_le(out, &len, 0, 4); put_le(out, &len, 0, 4);
    put_le(out, &len, 17, 4); put_le(out, &len, 1, 4); put_le(out, &len, 2, 8);
    put_le(out, &len, 0, 4); put_le(out, &len, 2, 4);

    put_le(out, &len, SYM_LOC_REGISTER, 4); put_le(out, &len, 23, 4); len += 24;
    put_le(out, &len, SYM_LOC_CALLER_SP, 4); put_le(out, &len, 0, 4);
    put_le(out, &len, 0x20, 8); len += 16;
    if (len != offset)
        return 0;

    file = fopen(path, "wb");
    if (!file)
        return 0;
    fwrite(out, 1, len, file);
    fclose(file);
    return 1;
}

static uint64_t arg_of(dbg_ctx *dbg, const char *expr)
{
    char     error[160];
    uint64_t value;

    value = 0;
    if (dbg_eval_addr(dbg, expr, &value, error, sizeof error) != DBG_OK)
        return (uint64_t)-1;
    return value;
}

static void arg_checks(dbg_ctx *dbg)
{
    dbg_eval_result result;
    char            error[160];
    uint64_t        value;
    uint64_t        addr;
    uint32_t        done;

    value = 0x401035;
    CHECK(dbg_write_mem(dbg, EM_SPACE_VIRT, 0x40FE00, &value, 8, &done) == DBG_OK);
    value = 0x123455555ull;
    CHECK(dbg_write_mem(dbg, EM_SPACE_VIRT, 0x40FE28, &value, 8, &done) == DBG_OK);
    CHECK(dbg_exec(dbg, "r rip=401060; r rsp=40fe00; r rcx=aaaabbbbccccdddd; r rdx=22; "
                        "r rsi=55; r rdi=33; r r9=44") == DBG_OK);

    CHECK(arg_of(dbg, "$arg1") == 0xaaaabbbbccccddddull);
    CHECK(arg_of(dbg, "$arg4") == 0x44);
    CHECK(arg_of(dbg, "$arg5") == 0x123455555ull);
    CHECK(arg_of(dbg, "$arg2 == 22") == 1);
    CHECK(dbg_exec(dbg, ".cc sysv") == DBG_OK && arg_of(dbg, "$arg1") == 0x33);
    CHECK(dbg_exec(dbg, ".cc auto") == DBG_OK);

    CHECK(dbg_exec(dbg, "r rip=401066; r rsp=40fdf8") == DBG_OK);
    CHECK(dbg_eval_addr(dbg, "$arg1", &addr, error, sizeof error) == DBG_E_BADARG &&
          strstr(error, "first instruction") != NULL);
    CHECK(arg_of(dbg, "$arg5") == 0x123455555ull);

    CHECK(write_args_ids("smoke_args.ids"));
    CHECK(dbg_exec(dbg, "load smoke_args.ids 400000") == DBG_OK);
    CHECK(dbg_exec(dbg, "r rip=401060; r rsp=40fe00") == DBG_OK);
    CHECK(arg_of(dbg, "$arg1") == 0xccccdddd);
    CHECK(arg_of(dbg, "$arg2") == 0x55);
    CHECK(arg_of(dbg, "$arg3") == 0x23455555);
    CHECK(arg_of(dbg, "$arg4") == 0xaaaabbbbccccddddull);
    CHECK(dbg_exec(dbg, ".cc smoke_args ms") == DBG_OK && arg_of(dbg, "$arg2") == 0x55);
    CHECK(dbg_eval(dbg, "$arg1", &result) == DBG_OK && !strcmp(result.type, "uint32_t"));
    CHECK(dbg_eval(dbg, "$arg3", &result) == DBG_OK && !strcmp(result.type, "uint32_t"));
    CHECK(dbg_exec(dbg, "r rip=401066; r rsp=40fdf8") == DBG_OK);
    CHECK(arg_of(dbg, "$arg3") == 0x23455555);
    CHECK(dbg_exec(dbg, "unload smoke_args") == DBG_OK);
    remove("smoke_args.ids");
}

typedef struct ids_part {
    uint8_t data[1024];
    size_t  len;
} ids_part;

static void part_put(ids_part *part, uint64_t value, uint32_t size)
{
    put_le(part->data, &part->len, value, size);
}

static uint32_t part_str(ids_part *strs, const char *text)
{
    uint32_t offset;

    offset = (uint32_t)strs->len;
    memcpy(strs->data + strs->len, text, strlen(text) + 1);
    strs->len += strlen(text) + 1;
    return offset;
}

static void part_type(ids_part *types, ids_part *strs, uint8_t kind, uint8_t flags, uint32_t size,
                      const char *name, uint32_t target, uint32_t count, uint32_t first,
                      uint32_t members)
{
    part_put(types, kind, 1);
    part_put(types, flags, 1);
    part_put(types, 0, 2);
    part_put(types, size, 4);
    part_put(types, name ? part_str(strs, name) : 0, 4);
    part_put(types, target, 4);
    part_put(types, count, 4);
    part_put(types, first, 4);
    part_put(types, members, 4);
}

static void part_member(ids_part *members, ids_part *strs, const char *name, uint32_t type,
                        uint64_t offset)
{
    part_put(members, part_str(strs, name), 4);
    part_put(members, type, 4);
    part_put(members, offset, 8);
    part_put(members, 0, 8);
}

static int write_types_ids(const char *path)
{
    static ids_part strs, types, members;
    ids_part *parts[3];
    static const char *tags[3] = { "STRS", "TYPE", "MEMB" };
    static const uint32_t sizes[3] = { 1, 28, 24 };
    uint8_t  out[4096];
    size_t   len;
    size_t   offset;
    uint32_t i;
    FILE    *file;

    memset(&strs, 0, sizeof strs);
    memset(&types, 0, sizeof types);
    memset(&members, 0, sizeof members);
    strs.len = 1;
    parts[0] = &strs;
    parts[1] = &types;
    parts[2] = &members;

    part_type(&types, &strs, SYM_TYPE_NONE, 0, 0, NULL, 0, 0, 0, 0);
    part_type(&types, &strs, SYM_TYPE_UINT, 0, 2, "uint16_t", 0, 0, 0, 0);
    part_type(&types, &strs, SYM_TYPE_UINT, 0, 4, "uint32_t", 0, 0, 0, 0);
    part_type(&types, &strs, SYM_TYPE_UINT, SYM_TYPE_CHAR, 2, "wchar_t", 0, 0, 0, 0);
    part_type(&types, &strs, SYM_TYPE_POINTER, 0, 8, NULL, 3, 0, 0, 0);
    part_type(&types, &strs, SYM_TYPE_INT, SYM_TYPE_CHAR, 1, "char", 0, 0, 0, 0);
    part_type(&types, &strs, SYM_TYPE_ARRAY, 0, 8, NULL, 5, 8, 0, 0);
    part_type(&types, &strs, SYM_TYPE_POINTER, 0, 8, NULL, 5, 0, 0, 0);
    part_type(&types, &strs, SYM_TYPE_STRUCT, 0, 16, "UNICODE_STRING", 0, 0, 0, 3);
    part_type(&types, &strs, SYM_TYPE_STRUCT, 0, 0x28, "MODULE", 0, 0, 3, 5);
    part_type(&types, &strs, SYM_TYPE_POINTER, 0, 8, NULL, 9, 0, 0, 0);
    part_type(&types, &strs, SYM_TYPE_INT, 0, 4, "int32_t", 0, 0, 0, 0);

    part_member(&members, &strs, "Length", 1, 0);
    part_member(&members, &strs, "MaximumLength", 1, 2);
    part_member(&members, &strs, "Buffer", 4, 8);
    part_member(&members, &strs, "Name", 8, 0);
    part_member(&members, &strs, "Tag", 6, 0x10);
    part_member(&members, &strs, "Path", 7, 0x18);
    part_member(&members, &strs, "Flags", 2, 0x20);
    part_member(&members, &strs, "Count", 11, 0x24);

    memcpy(out, "EIDS", 4);
    len = 4;
    put_le(out, &len, 2, 4);
    put_le(out, &len, 3, 4);
    put_le(out, &len, 0, 4);
    put_le(out, &len, 0x10000, 8);
    offset = 24 + 3 * 24;
    for (i = 0; i < 3; i++) {
        memcpy(out + len, tags[i], 4);
        len += 4;
        put_le(out, &len, sizes[i], 4);
        put_le(out, &len, offset, 8);
        put_le(out, &len, parts[i]->len, 8);
        offset += parts[i]->len;
    }
    for (i = 0; i < 3; i++) {
        memcpy(out + len, parts[i]->data, parts[i]->len);
        len += parts[i]->len;
    }
    file = fopen(path, "wb");
    if (!file)
        return 0;
    fwrite(out, 1, len, file);
    fclose(file);
    return 1;
}

static int eval_is(dbg_ctx *dbg, const char *expr, dbg_status want, const char *text)
{
    dbg_eval_result result;
    dbg_status      status;

    status = dbg_eval(dbg, expr, &result);
    if (status == want && (!text || strstr(result.value, text)))
        return 1;
    printf("  dx %s -> %d '%s' (want %d '%s')\n", expr, (int)status, result.value, (int)want,
           text ? text : "");
    return 0;
}

static void write_bytes(dbg_ctx *dbg, uint64_t addr, const void *bytes, uint32_t len)
{
    uint32_t done;

    CHECK(dbg_write_mem(dbg, EM_SPACE_VIRT, addr, bytes, len, &done) == DBG_OK && done == len);
}

static void dx_checks(dbg_ctx *dbg)
{
    static const uint8_t wide_name[] = { 't', 0, 'e', 0, 's', 0, 't', 0, '.', 0, 'e', 0, 'x', 0,
                                         'e', 0, 'X', 0, 'X', 0, 0, 0 };
    static const char path[] = "C:\\x\\test.exe";
    char    long_text[300];
    uint8_t module[0x28];
    size_t  len;
    uint32_t id;

    memset(module, 0, sizeof module);
    len = 0;
    put_le(module, &len, 16, 2);
    put_le(module, &len, 18, 2);
    len = 8;
    put_le(module, &len, 0x40F900, 8);
    memcpy(module + 0x10, "TAG", 4);
    len = 0x18;
    put_le(module, &len, 0x40F980, 8);
    put_le(module, &len, 0x80000001u, 4);
    put_le(module, &len, 0xFFFFFFFEu, 4);
    write_bytes(dbg, 0x40F800, module, sizeof module);
    write_bytes(dbg, 0x40F900, wide_name, sizeof wide_name);
    write_bytes(dbg, 0x40F980, path, sizeof path);

    CHECK(write_types_ids("smoke_types.ids"));
    CHECK(dbg_exec(dbg, "load smoke_types.ids 400000") == DBG_OK);
    CHECK(dbg_exec(dbg, "r rip=401060; r rsp=40fe00; r rcx=40f800") == DBG_OK);

    CHECK(eval_is(dbg, "1 + 2 * 3", DBG_OK, "7"));
    CHECK(eval_is(dbg, "(1 + 2) * 3", DBG_OK, "9"));
    CHECK(eval_is(dbg, "-1 < 0", DBG_OK, "true"));
    CHECK(eval_is(dbg, "0xffffffff == 4294967295", DBG_OK, "true"));
    CHECK(eval_is(dbg, "7 % 4 == 3 && 1 << 4 == 16", DBG_OK, "true"));
    CHECK(eval_is(dbg, "10 / 0", DBG_E_BADARG, "division by zero"));
    CHECK(eval_is(dbg, "$arg1 == 0x40F800", DBG_OK, "true"));
    CHECK(eval_is(dbg, "((MODULE *)$arg1)->Flags", DBG_OK, "0x80000001"));
    CHECK(eval_is(dbg, "((struct MODULE *)$arg1)->Name.Length", DBG_OK, "16 (0x10)"));
    CHECK(eval_is(dbg, "((MODULE *)$arg1)->Count < 0", DBG_OK, "true"));
    CHECK(eval_is(dbg, "((MODULE *)$arg1)->Count == -2", DBG_OK, "true"));
    CHECK(eval_is(dbg, "((MODULE *)$arg1)->Flags & 1 && $arg1 != 0", DBG_OK, "true"));
    CHECK(eval_is(dbg, "((MODULE *)$arg1)->Tag[1 + 1]", DBG_OK, "'G'"));
    CHECK(eval_is(dbg, "*((uint32_t *)$arg1 + 8)", DBG_OK, "0x80000001"));
    CHECK(eval_is(dbg, "(uint16_t)0x12345", DBG_OK, "0x2345"));
    CHECK(eval_is(dbg, "(unsigned char)-1", DBG_OK, "255"));
    CHECK(eval_is(dbg, "(MODULE **)$arg1", DBG_OK, NULL));
    CHECK(eval_is(dbg, "(struct NoSuch *)$arg1", DBG_E_BADARG, "unknown type 'NoSuch'"));
    CHECK(eval_is(dbg, "0 && ((MODULE *)0)->Flags", DBG_OK, "false"));
    CHECK(eval_is(dbg, "1 || *(int *)0", DBG_OK, "true"));
    CHECK(eval_is(dbg, "0 || ((MODULE *)$arg1)->Flags", DBG_OK, "true"));
    CHECK(eval_is(dbg, "!$arg1", DBG_OK, "false"));

    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Name, L\"test.exe\")", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(&((MODULE *)$arg1)->Name, L\"test.exe\")", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Name, L'test.exe')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Tag, 'TAG')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "0 && streq($arg1, 'a)') || 1", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Path, '*test.exe')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Path, '*\\\\test*')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Path, 'C:?x*')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Path, '*')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Path, '*.dll')", DBG_OK, "false"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Path, '*TEST*')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Path, 'c:\\\\X\\\\Test.EXE')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Name, L'TEST.EXE')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Tag, 'tag')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Tag, 'tab')", DBG_OK, "false"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Path, 'C:\\*')", DBG_OK, "false"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Path, '*exe?')", DBG_OK, "false"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Name, L'*.exe')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Name, L'test*')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Name, L'*XX')", DBG_OK, "false"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Tag, 'T*')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Tag, '*A?')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(0x40F900, L'*XX')", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Name, L\"test.ex\")", DBG_OK, "false"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Name, \"test.exe\")", DBG_E_BADARG,
                  "wide string"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Tag, \"TAG\")", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Tag, \"TA\")", DBG_OK, "false"));
    CHECK(eval_is(dbg, "streq(((MODULE *)$arg1)->Path, \"C:\\\\x\\\\test.exe\")", DBG_OK,
                  "true"));
    CHECK(eval_is(dbg, "streq((char *)0x40F980, \"C:\\\\x\\\\test.exe\")", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(0x40F900, L\"test.exe\")", DBG_OK, "false"));
    CHECK(eval_is(dbg, "streq(0x40F900, L\"test.exeXX\")", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(0x40F900, L\"t\\x65st.exeXX\")", DBG_OK, "true"));
    CHECK(eval_is(dbg, "streq(0, \"x\")", DBG_OK, "false"));
    CHECK(eval_is(dbg, "streq($arg1)", DBG_E_BADARG, "expected ','"));
    CHECK(eval_is(dbg, "streq($arg1, $arg2)", DBG_E_BADARG, "expected a string literal"));
    CHECK(eval_is(dbg, "streq($arg1, \"abc)", DBG_E_BADARG, "no closing"));
    CHECK(eval_is(dbg, "foo(1)", DBG_E_BADARG, "unknown function 'foo'"));
    CHECK(eval_is(dbg, "$arg1 +", DBG_E_BADARG, NULL));
    CHECK(eval_is(dbg, "0x", DBG_E_BADARG, "bad number"));
    CHECK(eval_is(dbg, "times()", DBG_E_BADARG, "only known while stopped at a breakpoint"));

    memset(long_text, 'a', sizeof long_text);
    memcpy(long_text + 96, "END", 4);
    write_bytes(dbg, 0x40FA00, long_text, 100);
    CHECK(eval_is(dbg, "(char *)0x40FA00", DBG_OK, "aaaEND\""));
    memset(long_text, 'b', sizeof long_text);
    long_text[sizeof long_text - 1] = '\0';
    write_bytes(dbg, 0x40FA00, long_text, sizeof long_text);
    CHECK(eval_is(dbg, "(char *)0x40FA00", DBG_OK, "bbb\"..."));
    write_bytes(dbg, 0x40FFF0, "0123456789abcdef", 16);
    CHECK(eval_is(dbg, "(char *)0x40FFF0", DBG_OK, "\"0123456789abcdef\"..."));

    CHECK(dbg_exec(dbg, "bc *; bp 401008; r rip=401040; r rsp=40ff00") == DBG_OK);
    CHECK(dbg_bp_count(dbg) == 1);
    id = dbg_bp_get(dbg, 0)->id;
    CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id);
    CHECK(eval_is(dbg, "times() == 1", DBG_OK, "true"));
    CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id);
    CHECK(eval_is(dbg, "times()", DBG_OK, "2"));
    CHECK(dbg_exec(dbg, "bc *") == DBG_OK);
    CHECK(eval_is(dbg, "times()", DBG_E_BADARG, "only known"));

    CHECK(dbg_exec(dbg, "unload smoke_types") == DBG_OK);
    remove("smoke_types.ids");
}

static uint64_t reg_rcx(dbg_ctx *dbg)
{
    const em_x86_regs *regs;

    regs = dbg_regs(dbg);
    return regs ? regs->core.rcx : (uint64_t)-1;
}

static void bp_condition_checks(dbg_ctx *dbg)
{
    const dbg_bp *bp;
    uint32_t      id;
    int           soft;

    for (soft = 0; soft < 2; soft++) {
        dbg->force_soft_bp = soft == 1;
        CHECK(exec_shows(dbg, "bc *; bp 401008 \"rcx == 2\"; r rip=401040; r rsp=40ff00", DBG_OK,
                         "if rcx == 2"));
        bp = dbg_bp_find(dbg, 0x401008, EM_BP_EXEC);
        CHECK(bp && bp->condition && !strcmp(bp->condition, "rcx == 2"));
        id = bp ? bp->id : 0;
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && dbg_pc(dbg) == 0x401008);
        CHECK(last_bp == id && reg_rcx(dbg) == 2 && dbg_bp_find(dbg, 0x401008, 0)->hits == 3);
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && reg_rcx(dbg) == 2);
        CHECK(dbg_bp_find(dbg, 0x401008, 0)->hits == 7);

        CHECK(exec_shows(dbg, "bp 401008 \"times() == 10\"", DBG_OK, "if times() == 10"));
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id);
        CHECK(dbg_bp_find(dbg, 0x401008, 0)->hits == 10 && reg_rcx(dbg) == 1);

        CHECK(exec_shows(dbg, "bl", DBG_OK, "if times() == 10"));
        CHECK(exec_shows(dbg, "bp 401008 \"\"", DBG_OK, NULL));
        CHECK(!dbg_bp_find(dbg, 0x401008, 0)->condition);
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id);
        CHECK(dbg_bp_find(dbg, 0x401008, 0)->hits == 11);

        CHECK(exec_shows(dbg, "bp 401008 \"nosuch == 1\"", DBG_OK, NULL));
        captured[0] = '\0';
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id);
        CHECK(strstr(captured, "condition failed") && strstr(captured, "nosuch"));

        CHECK(exec_shows(dbg, "bc *; bp 401008 \"0\"; r rip=401030; r rsp=40ff00; "
                              "r rdi=402000; r rsi=4", DBG_OK, NULL));
        CHECK(dbg_step_over(dbg) == DBG_OK && dbg_pc(dbg) == 0x401035 && dbg_regs(dbg) &&
              dbg_regs(dbg)->core.rax == 2);
        CHECK(dbg_bp_find(dbg, 0x401008, 0)->hits == 4);

        CHECK(exec_shows(dbg, ".cc sysv; bc *; bp 401000 \"$arg2 == 4 && "
                              "streq($arg1, '\\x01\\x02\\x03\\x04')\"; r rip=401040; r rsp=40ff00",
                         DBG_OK, NULL));
        id = dbg_bp_find(dbg, 0x401000, 0)->id;
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id &&
              dbg_pc(dbg) == 0x401000);
        CHECK(exec_shows(dbg, "bp 401000 \"$arg2 == 5 || streq($arg1, 'x;y')\"; bp 401017", DBG_OK,
                         NULL));
        id = dbg_bp_find(dbg, 0x401017, 0)->id;
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id &&
              dbg_pc(dbg) == 0x401017);
        CHECK(dbg_bp_find(dbg, 0x401000, 0)->hits == 1);
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id &&
              dbg_pc(dbg) == 0x401017);
        CHECK(dbg_bp_find(dbg, 0x401000, 0)->hits == 2);
        CHECK(exec_shows(dbg, ".cc auto; bc *", DBG_OK, NULL));
    }
    dbg->force_soft_bp = false;

    CHECK(exec_shows(dbg, "bp 401008 \"rcx == 2", DBG_E_BADARG, "no closing"));
    CHECK(exec_shows(dbg, "bp 401008 \"rcx\" junk", DBG_E_BADARG, "unexpected"));
    CHECK(dbg_bp_count(dbg) == 0);

    CHECK(exec_shows(dbg, "r rip=401040; r rsp=40ff00; ba e 1 401008 \"rcx == 3\"", DBG_OK,
                     "if rcx == 3"));
    bp = dbg_bp_find(dbg, 0x401008, EM_BP_EXEC);
    id = bp ? bp->id : 0;
    CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id && reg_rcx(dbg) == 3);
    CHECK(dbg_bp_find(dbg, 0x401008, EM_BP_EXEC)->hits == 4);
    CHECK(exec_shows(dbg, "bc *", DBG_OK, NULL));
}

static int no_return_pending(dbg_ctx *dbg)
{
    int index;

    for (index = 0; index < BP_RET_SITES; index++)
        if (dbg->ret_sites[index].pub.enabled || dbg->ret_sites[index].pub.planted)
            return 0;
    return dbg->ret_frame_count == 0;
}

static void ret_checks(dbg_ctx *dbg)
{
    const em_x86_regs *regs;
    const dbg_bp      *bp;
    dbg_eval_result    result;
    bp_ret_frame       saved;
    char               error[160];
    uint64_t           value;
    uint32_t           done;
    uint32_t           id;
    int                soft;

    for (soft = 0; soft < 2; soft++) {
        dbg->force_soft_bp = soft == 1;
        CHECK(exec_shows(dbg, "bc *; bp 401000 \"$ret == 2\"; r rip=401040; r rsp=40ff00", DBG_OK,
                         "(on return)"));
        bp = dbg_bp_find(dbg, 0x401000, EM_BP_EXEC);
        CHECK(bp && bp->on_return);
        id = bp ? bp->id : 0;
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id &&
              dbg_pc(dbg) == 0x401035);
        regs = dbg_regs(dbg);
        CHECK(regs && regs->core.rax == 2 && regs->core.rsp == 0x40fed0);
        CHECK(dbg_bp_find(dbg, 0x401000, 0)->hits == 1);
        CHECK(eval_is(dbg, "$ret", DBG_OK, "2"));
        CHECK(arg_of(dbg, "$ret + 1") == 3);
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id &&
              dbg_pc(dbg) == 0x401035);
        CHECK(dbg_bp_find(dbg, 0x401000, 0)->hits == 2);

        CHECK(exec_shows(dbg, "bp 401000 \"$ret == 2 && times() == 5\"", DBG_OK,
                         "(on return)"));
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id &&
              dbg_pc(dbg) == 0x401035 && dbg_bp_find(dbg, 0x401000, 0)->hits == 5);
        CHECK(exec_shows(dbg, "bp 401000 \"$ret == 3 || times() == 7\"; bp 401017", DBG_OK, NULL));
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && dbg_pc(dbg) == 0x401017);
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && dbg_pc(dbg) == 0x401017);
        CHECK(dbg_bp_find(dbg, 0x401000, 0)->hits == 7);
        CHECK(dbg_bp_remove(dbg, dbg_bp_find(dbg, 0x401017, 0)->id) == DBG_OK);
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id &&
              dbg_pc(dbg) == 0x401035 && dbg_bp_find(dbg, 0x401000, 0)->hits == 7);

        value = 0x401035;
        CHECK(dbg_write_mem(dbg, EM_SPACE_VIRT, 0x40FE00, &value, 8, &done) == DBG_OK);
        CHECK(exec_shows(dbg, ".cc sysv; bc *; bp 401050 \"$ret == 0 && $arg2 == 1 && "
                              "times() == 2\"; r rip=401050; r rsp=40fe00; r rsi=3; r rax=0",
                         DBG_OK, NULL));
        CHECK(no_return_pending(dbg));
        id = dbg_bp_find(dbg, 0x401050, 0)->id;
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg) && last_bp == id &&
              dbg_pc(dbg) == 0x40105B);
        regs = dbg_regs(dbg);
        CHECK(regs && regs->core.rsp == 0x40fdf8 && (uint32_t)regs->core.rsi == 0);
        CHECK(dbg_bp_find(dbg, 0x401050, 0)->hits == 3 && dbg->ret_frame_count == 1);
        CHECK(exec_shows(dbg, "bc *; .cc auto", DBG_OK, NULL));
        CHECK(no_return_pending(dbg));
    }
    dbg->force_soft_bp = false;

    CHECK(write_args_ids("smoke_ret.ids"));
    CHECK(exec_shows(dbg, "load smoke_ret.ids 400000; r rip=401060; r rsp=40fe00; r rcx=7; "
                          "r rax=123400005555", DBG_OK, NULL));
    CHECK(value_return_frame(dbg, &saved, &value, error, sizeof error) && value == 0x401035 &&
          saved.caller_sp == 0x40fe08 && saved.pc == 0x401060);
    CHECK(exec_shows(dbg, "r rip=401035; r rsp=40fe08; r rcx=9", DBG_OK, NULL));
    CHECK(eval_is(dbg, "$ret == 0x123400005555", DBG_OK, "true"));
    dbg->eval_return = &saved;
    CHECK(dbg_eval(dbg, "$ret", &result) == DBG_OK && !strcmp(result.type, "uint32_t"));
    CHECK(eval_is(dbg, "$ret == 0x5555", DBG_OK, "true"));
    CHECK(eval_is(dbg, "$arg1", DBG_OK, "7"));
    CHECK(eval_is(dbg, "times()", DBG_OK, "0"));
    dbg->eval_return = NULL;
    CHECK(eval_is(dbg, "$arg1", DBG_E_BADARG, NULL));
    CHECK(exec_shows(dbg, "unload smoke_ret", DBG_OK, NULL));
    remove("smoke_ret.ids");

    CHECK(exec_shows(dbg, "ba w 4 402000 \"$ret == 1\"", DBG_E_BADARG,
                     "only on execution breakpoints"));
    CHECK(exec_shows(dbg, "bp 401000 \"streq($arg1, '$ret')\"", DBG_OK, NULL));
    CHECK(!dbg_bp_find(dbg, 0x401000, 0)->on_return);
    CHECK(exec_shows(dbg, "bp 401000 \"$retx == 1\"", DBG_OK, NULL));
    CHECK(!dbg_bp_find(dbg, 0x401000, 0)->on_return);
    CHECK(exec_shows(dbg, "bc *", DBG_OK, NULL));
    CHECK(no_return_pending(dbg));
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

static unsigned long long target_executed(dbg_ctx *dbg)
{
    unsigned long long executed;
    const char        *at;

    executed = 0;
    captured[0] = '\0';
    if (dbg_monitor(dbg, "info") != DBG_OK)
        return 0;
    at = strstr(captured, "fake target: ");
    if (at)
        sscanf(at, "fake target: %llu", &executed);
    return executed;
}

/* fake_target --reverse: the machine goes back through its history, which starts where the
 * debugger last changed it (here, the register writes). */
static void test_reverse(dbg_ctx *dbg)
{
    const em_x86_regs *r;
    int                i;

    CHECK(dbg_exec(dbg, "bc *; r rip=401040; r rsp=40ff00; r rax=0") == DBG_OK);
    for (i = 0; i < 3; i++)
        CHECK(dbg_step(dbg) == DBG_OK);
    CHECK(dbg_pc(dbg) == 0x40102B);
    CHECK(dbg_step_back(dbg) == DBG_OK && dbg_pc(dbg) == 0x401024 &&
          dbg->last_stop.reason == EM_STOP_STEP);
    CHECK(dbg_exec(dbg, "t-") == DBG_OK && dbg_pc(dbg) == 0x401020);
    CHECK(dbg_step_back(dbg) == DBG_OK && dbg_pc(dbg) == 0x401040);
    CHECK(dbg_step_back(dbg) == DBG_OK && dbg_pc(dbg) == 0x401040 &&
          dbg->last_stop.reason == EM_STOP_HISTORY_END);
    CHECK(dbg_step(dbg) == DBG_OK && dbg_pc(dbg) == 0x401020);

    /* Forward to the loop body's fourth hit (rcx = 3), then back through the hits. */
    CHECK(dbg_exec(dbg, "bp 401008") == DBG_OK);
    for (i = 0; i < 4; i++)
        CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg));
    r = dbg_regs(dbg);
    CHECK(r && r->core.rip == 0x401008 && r->core.rcx == 3);
    CHECK(dbg_continue_back(dbg) == DBG_OK && wait_stop(dbg));
    r = dbg_regs(dbg);
    CHECK(r && r->core.rip == 0x401008 && r->core.rcx == 2 &&
          dbg->last_stop.reason == EM_STOP_BREAKPOINT);

    /* A condition that is false at a hit: g- looks further back. */
    CHECK(dbg_exec(dbg, "bc *; bp 401008 \"rcx == 0\"") == DBG_OK);
    CHECK(dbg_exec(dbg, "g-") == DBG_OK && wait_stop(dbg));
    r = dbg_regs(dbg);
    CHECK(r && r->core.rip == 0x401008 && r->core.rcx == 0 &&
          dbg->last_stop.reason == EM_STOP_BREAKPOINT);
    CHECK(dbg_continue_back(dbg) == DBG_OK && wait_stop(dbg));
    CHECK(dbg_pc(dbg) == 0x401040 && dbg->last_stop.reason == EM_STOP_HISTORY_END);

    /* Forward again from the start: the same history. */
    CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg));
    r = dbg_regs(dbg);
    CHECK(r && r->core.rip == 0x401008 && r->core.rcx == 0);
    CHECK(dbg_exec(dbg, "bc *") == DBG_OK);
}

static void test_reconnect(dbg_ctx *dbg, const char *host, uint16_t port)
{
    unsigned long long executed;
    uint64_t           pc;

    CHECK(dbg_monitor(dbg, "reset") == DBG_OK);
    pc = dbg_pc(dbg);
    executed = target_executed(dbg);
    dbg_disconnect(dbg);
    CHECK(dbg_connect(dbg, host, port) == DBG_OK);
    CHECK(dbg_get_state(dbg) == DBG_STATE_STOPPED && dbg_pc(dbg) == pc);
    CHECK(target_executed(dbg) == executed);

    CHECK(dbg_continue(dbg) == DBG_OK && dbg_get_state(dbg) == DBG_STATE_RUNNING);
    sleep_ms(20);
    dbg_disconnect(dbg);
    sleep_ms(20);
    CHECK(dbg_connect(dbg, host, port) == DBG_OK);
    CHECK(dbg_get_state(dbg) == DBG_STATE_STOPPED);
    executed = target_executed(dbg);
    sleep_ms(20);
    dbg_disconnect(dbg);
    CHECK(dbg_connect(dbg, host, port) == DBG_OK);
    CHECK(target_executed(dbg) == executed);

    CHECK(dbg_exec(dbg, "bp 401040") == DBG_OK);
    CHECK(dbg_detach(dbg) == DBG_OK && dbg_get_state(dbg) == DBG_STATE_DISCONNECTED);
    sleep_ms(20);
    CHECK(dbg_connect(dbg, host, port) == DBG_OK);
    CHECK(dbg_get_state(dbg) == DBG_STATE_STOPPED);
    CHECK(target_executed(dbg) > executed);
    CHECK(dbg_exec(dbg, "bc *") == DBG_OK);
}

static int write_code_elf(const char *path, const uint8_t *code, uint64_t code_len, uint64_t vaddr)
{
    static const char names[] = "\0.text\0.shstrtab";
    static uint8_t    out[0x1000];
    uint64_t          section[3][10];
    size_t            len;
    size_t            i;
    size_t            field;
    FILE             *file;

    memset(out, 0, sizeof out);
    memcpy(out, "\x7f" "ELF\2\1\1", 7);
    len = 16;
    put_le(out, &len, 2, 2); put_le(out, &len, 62, 2); put_le(out, &len, 1, 4);
    put_le(out, &len, vaddr, 8); put_le(out, &len, 64, 8); put_le(out, &len, 0x800, 8);
    put_le(out, &len, 0, 4); put_le(out, &len, 64, 2); put_le(out, &len, 56, 2);
    put_le(out, &len, 1, 2); put_le(out, &len, 64, 2); put_le(out, &len, 3, 2);
    put_le(out, &len, 2, 2);
    put_le(out, &len, 1, 4); put_le(out, &len, 5, 4); put_le(out, &len, 0x200, 8);
    put_le(out, &len, vaddr, 8); put_le(out, &len, vaddr, 8); put_le(out, &len, code_len, 8);
    put_le(out, &len, code_len, 8); put_le(out, &len, 0x1000, 8);
    memcpy(out + 0x200, code, (size_t)code_len);
    memcpy(out + 0x700, names, sizeof names);

    memset(section, 0, sizeof section);
    section[1][0] = 1; section[1][1] = 1; section[1][2] = 6; section[1][3] = vaddr;
    section[1][4] = 0x200; section[1][5] = code_len; section[1][8] = 16;
    section[2][0] = 7; section[2][1] = 3; section[2][4] = 0x700; section[2][5] = sizeof names;
    section[2][8] = 1;
    len = 0x800;
    for (i = 0; i < 3; i++)
        for (field = 0; field < 10; field++)
            put_le(out, &len, section[i][field],
                   field == 0 || field == 1 || field == 6 || field == 7 ? 4 : 8);
    file = fopen(path, "wb");
    if (!file)
        return 0;
    fwrite(out, 1, sizeof out, file);
    fclose(file);
    return 1;
}

static void load_address_checks(dbg_ctx *dbg)
{
    uint8_t  code[0x100];
    uint32_t done;

    CHECK(dbg_read_mem(dbg, EM_SPACE_VIRT, 0x401000, code, sizeof code, &done) == DBG_OK);
    CHECK(exec_shows(dbg, ".exepath .; r rip=401000", DBG_OK, NULL));
    CHECK(exec_shows(dbg, "load rip", DBG_E_BADARG, "no symbol file found for 401000"));
    CHECK(dbg_module_count(dbg) == 0);

    CHECK(write_code_elf("smoke_one.elf", code, sizeof code, 0x1000));
    CHECK(exec_shows(dbg, "load rip", DBG_OK, "Module added with name smoke_one"));
    CHECK(dbg_module_count(dbg) == 1 && dbg_module_get(dbg, 0)->base == 0x401000);
    CHECK(exec_shows(dbg, "unload smoke_one rip", DBG_OK, "unloading smoke_one"));

    CHECK(write_code_elf("smoke_two.elf", code, sizeof code, 0x1010));
    CHECK(exec_shows(dbg, "load rip", DBG_OK, "(recommended)"));
    CHECK(strstr(captured, "Module added with name smoke_one") != NULL);
    CHECK(dbg_module_count(dbg) == 1 && !strcmp(dbg_module_get(dbg, 0)->name, "smoke_one"));
    CHECK(exec_shows(dbg, "unload *", DBG_OK, NULL));

    CHECK(write_code_elf("smoke_two.elf", code, sizeof code, 0x2000));
    CHECK(exec_shows(dbg, "load rip", DBG_E_BADARG, "2 candidates and none is recommended"));
    CHECK(dbg_module_count(dbg) == 0);
    remove("smoke_one.elf");
    remove("smoke_two.elf");
    CHECK(exec_shows(dbg, ".exepath \"\"", DBG_OK, NULL));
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
    CHECK(dbg_monitor(dbg, "reset") == DBG_OK);
    CHECK(dbg_target(dbg) && dbg_target(dbg)->cpu_count == 1);
    CHECK(dbg_target_supports(dbg, EM_CMD_BP_SET));
    CHECK(!dbg_target_supports(dbg, EM_CMD_READ_MSR));

    r = dbg_regs(dbg);
    CHECK(r && r->core.rip == 0x401040 && r->ctrl.cr3 == 0x1000 && r->seg.cs.selector == 0x10);

    ids_entry_loc_checks(dbg);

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

    arg_checks(dbg);
    dx_checks(dbg);
    bp_condition_checks(dbg);
    ret_checks(dbg);

    CHECK(image_fingerprint(dbg, 0x401060, &fingerprint) && fingerprint != 0);
    CHECK(write_saver_ids("smoke_found.ids", fingerprint));
    CHECK(write_saver_ids("smoke_stale.ids", fingerprint ^ 1));
    CHECK(dbg_exec(dbg, ".sympath .") == DBG_OK);
    CHECK(dbg_find_image(dbg, 0x401060, &image) == DBG_OK && image.ids_match &&
          strstr(image.file, "smoke_found.ids") != NULL &&
          strstr(image.ids_file, "smoke_found.ids") != NULL &&
          dbg_image_symbol_file(&image) == image.ids_file);
    CHECK(dbg_exec(dbg, "find 401060") == DBG_OK);
    CHECK(dbg_exec(dbg, "load smoke_found") == DBG_OK);
    CHECK(dbg_exec(dbg, "unload smoke_found") == DBG_OK);
    CHECK(exec_shows(dbg, "r rip=401060; load rip", DBG_OK, "Module added with name smoke_found"));
    CHECK(exec_shows(dbg, "unload smoke_found 401060", DBG_OK, "unloading smoke_found"));
    CHECK(dbg_exec(dbg, "load smoke_nosuch") == DBG_E_BADARG);
    CHECK(dbg_exec(dbg, "load smoke_stale.ids 400000") == DBG_OK);
    CHECK(dbg_exec(dbg, "unload smoke_found") == DBG_OK);
    CHECK(dbg_exec(dbg, "unload smoke_stale") != DBG_OK);
    remove("smoke_found.ids");
    remove("smoke_stale.ids");
    load_address_checks(dbg);

    inline_step_checks(dbg);

    if (dbg_target(dbg) && (dbg_target(dbg)->regblocks & EM_RB_BIT(EM_RB_X86_VMX))) {
        test_vmx(dbg);
        test_vmx_bps(dbg);
        test_vmx_pending_bp(dbg);
    }
    else
        printf("no VMX state reported: start emstub_fake_target --vmx to test guest memory\n");

    if (dbg_target_has_reverse(dbg))
        test_reverse(dbg);
    else {
        CHECK(exec_shows(dbg, "t-", DBG_E_BADARG, "cannot go back"));
        printf("no reverse: start emstub_fake_target --reverse to test t- and g-\n");
    }

    test_reconnect(dbg, host, port);

    dbg_disconnect(dbg);
    CHECK(dbg_get_state(dbg) == DBG_STATE_DISCONNECTED);
    CHECK(dbg_step(dbg) == DBG_E_DISCONNECTED);
    dbg_destroy(dbg);

    printf("%d stop events\n%s (%d failures)\n", stops, failures ? "FAILED" : "ALL PASSED", failures);
    return failures != 0;
}
