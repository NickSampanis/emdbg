#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "dbg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
static void sleep_ms(IN unsigned ms) { Sleep(ms); }
#else
#include <time.h>
static void sleep_ms(IN unsigned ms)
{
    struct timespec delay;

    delay.tv_sec = ms / 1000;
    delay.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&delay, NULL);
}
#endif

#define RETURN_VA   0x401045ull
#define RETURN_PA   0x11045ull
#define RETURN_BYTE 0xEB
#define RECURSE_VA  0x401056ull

static int            failures;
static int            stops;
static em_stop_reason last_reason;
static uint32_t       last_bp;

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

static void on_output(IN void *user, IN dbg_out_kind kind, IN const char *text)
{
    (void)user;
    printf("%s%s", kind == DBG_OUT_ERROR ? "[error] " : kind == DBG_OUT_TARGET ? "[target] " : "",
           text);
}

static void on_event(IN void *user, IN const dbg_event *event)
{
    (void)user;
    if (event->kind != DBG_EV_STOPPED)
        return;
    stops++;
    last_reason = event->reason;
    last_bp = event->bp_id;
}

static bool wait_stop(IN OUT dbg_ctx *dbg)
{
    int attempt;

    for (attempt = 0; attempt < 200 && dbg_get_state(dbg) != DBG_STATE_STOPPED; attempt++) {
        dbg_poll(dbg);
        sleep_ms(10);
    }
    return dbg_get_state(dbg) == DBG_STATE_STOPPED;
}

static uint8_t phys_byte(IN OUT dbg_ctx *dbg, IN uint64_t pa)
{
    uint8_t byte;

    byte = 0;
    mem_read_raw(dbg, EM_SPACE_PHYS, pa, &byte, 1, NULL);
    return byte;
}

static uint8_t virt_byte(IN OUT dbg_ctx *dbg, IN uint64_t va)
{
    uint8_t byte;

    byte = 0;
    dbg_read_mem(dbg, EM_SPACE_VIRT, va, &byte, 1, NULL);
    return byte;
}

static void step_over_with_foreign_bp(IN OUT dbg_ctx *dbg)
{
    bp_entry *entry;
    uint32_t  id;

    CHECK(dbg_exec(dbg, "r rip=401040; r rsp=40ff00; r rax=0") == DBG_OK);
    CHECK(dbg_bp_add_cpu(dbg, EM_BP_EXEC, RETURN_VA, 1, 1, &id) == DBG_OK);
    CHECK(phys_byte(dbg, RETURN_PA) == 0xCC);

    CHECK(dbg_step_over(dbg) == DBG_OK && dbg_get_state(dbg) == DBG_STATE_STOPPED);
    CHECK(dbg->cpu == 0 && dbg_pc(dbg) == RETURN_VA && last_reason == EM_STOP_STEP);
    CHECK(dbg_regs(dbg) && dbg_regs(dbg)->core.rax == 2);
    CHECK(!dbg->temp_bp.pub.planted);

    entry = bp_find(dbg, RETURN_VA, EM_BP_EXEC);
    CHECK(entry && entry->pub.planted && entry->pub.hits == 0);
    CHECK(dbg->soft_planted == 1);
    CHECK(phys_byte(dbg, RETURN_PA) == 0xCC);
    CHECK(virt_byte(dbg, RETURN_VA) == RETURN_BYTE);

    CHECK(dbg_bp_remove(dbg, id) == DBG_OK);
    CHECK(dbg->soft_planted == 0 && phys_byte(dbg, RETURN_PA) == RETURN_BYTE);
}

static void step_past_shared_byte(IN OUT dbg_ctx *dbg)
{
    bp_entry *entry;
    uint32_t  id;

    CHECK(dbg_exec(dbg, "r rip=401045") == DBG_OK);
    CHECK(dbg_bp_add_cpu(dbg, EM_BP_EXEC, RETURN_VA, 1, 1, &id) == DBG_OK);
    CHECK(bp_temp_plant(dbg, RETURN_VA) == DBG_OK && dbg->temp_bp.pub.planted);
    CHECK(dbg->soft_planted == 2 && phys_byte(dbg, RETURN_PA) == 0xCC);

    CHECK(dbg_step(dbg) == DBG_OK && dbg_pc(dbg) == 0x401040 && last_reason == EM_STOP_STEP);
    CHECK(!dbg->temp_bp.pub.planted);
    entry = bp_find(dbg, RETURN_VA, EM_BP_EXEC);
    CHECK(entry && entry->pub.planted && entry->pub.hits == 0);
    CHECK(dbg->soft_planted == 1 && phys_byte(dbg, RETURN_PA) == 0xCC);

    CHECK(dbg_bp_remove(dbg, id) == DBG_OK);
    CHECK(dbg->soft_planted == 0 && phys_byte(dbg, RETURN_PA) == RETURN_BYTE);
}

static void step_past_temp_only(IN OUT dbg_ctx *dbg)
{
    CHECK(dbg_exec(dbg, "r rip=401045") == DBG_OK);
    CHECK(bp_temp_plant(dbg, RETURN_VA) == DBG_OK && phys_byte(dbg, RETURN_PA) == 0xCC);

    CHECK(dbg_step(dbg) == DBG_OK && dbg_pc(dbg) == 0x401040 && last_reason == EM_STOP_STEP);
    CHECK(!dbg->temp_bp.pub.planted);
    CHECK(dbg->soft_planted == 0 && phys_byte(dbg, RETURN_PA) == RETURN_BYTE);
}

static void plant_on_top_of_temp(IN OUT dbg_ctx *dbg)
{
    bp_entry *entry;
    uint32_t  id;

    CHECK(bp_temp_plant(dbg, RETURN_VA) == DBG_OK && phys_byte(dbg, RETURN_PA) == 0xCC);
    CHECK(dbg_bp_add_cpu(dbg, EM_BP_EXEC, RETURN_VA, 1, 1, &id) == DBG_OK);
    entry = bp_find(dbg, RETURN_VA, EM_BP_EXEC);
    CHECK(entry && entry->pub.planted && entry->orig == RETURN_BYTE);

    CHECK(bp_unplant(dbg, &dbg->temp_bp) == DBG_OK);
    CHECK(dbg->soft_planted == 1 && phys_byte(dbg, RETURN_PA) == 0xCC);

    CHECK(dbg_bp_remove(dbg, id) == DBG_OK);
    CHECK(dbg->soft_planted == 0 && phys_byte(dbg, RETURN_PA) == RETURN_BYTE);
}

static void step_over_recursive_call(IN OUT dbg_ctx *dbg, IN bool soft)
{
    bp_entry *entry;
    uint32_t  id;
    bool      stopped;

    dbg->force_soft_bp = soft;
    CHECK(dbg_exec(dbg, "r rip=401056; r rsp=40ff00; r rsi=1") == DBG_OK);
    CHECK(dbg_bp_add_cpu(dbg, EM_BP_EXEC, RECURSE_VA, 1, 0, &id) == DBG_OK);
    CHECK(!strcmp(dbg_bp_where(dbg, id), soft ? "int3" : "emulator"));

    CHECK(dbg_step_over(dbg) == DBG_OK);
    stopped = wait_stop(dbg);
    CHECK(stopped);
    if (!stopped)
        dbg_pause(dbg);
    CHECK(dbg->cpu == 0 && dbg_pc(dbg) == RECURSE_VA);
    CHECK(last_reason == EM_STOP_BREAKPOINT && last_bp == id);
    CHECK(dbg_regs(dbg) && dbg_regs(dbg)->core.rsi == 0 && dbg_regs(dbg)->core.rsp == 0x40fef8);
    entry = bp_find(dbg, RECURSE_VA, EM_BP_EXEC);
    CHECK(entry && entry->pub.planted && entry->pub.hits == 1);
    CHECK(!dbg->temp_bp.pub.planted);

    CHECK(dbg_bp_remove(dbg, id) == DBG_OK);
    CHECK(dbg->soft_planted == 0);
    dbg->force_soft_bp = true;
}

static void step_over_returns_to_caller(IN OUT dbg_ctx *dbg, IN bool soft, IN bool deeper)
{
    bool stopped;

    dbg->force_soft_bp = soft;
    CHECK(dbg_exec(dbg, "r rip=401056; r rsp=40ff00") == DBG_OK);
    CHECK(dbg_exec(dbg, deeper ? "r rsi=1" : "r rsi=0") == DBG_OK);

    CHECK(dbg_step_over(dbg) == DBG_OK);
    stopped = wait_stop(dbg);
    CHECK(stopped);
    if (!stopped)
        dbg_pause(dbg);
    CHECK(dbg->cpu == 0 && dbg_pc(dbg) == 0x40105B && last_reason == EM_STOP_STEP);
    CHECK(dbg_regs(dbg) && dbg_regs(dbg)->core.rsi == 0 && dbg_regs(dbg)->core.rsp == 0x40ff00);
    CHECK(!dbg->temp_bp.pub.planted && dbg->step_out_sp == 0);
    CHECK(dbg->soft_planted == 0);
    dbg->force_soft_bp = true;
}

static void held_cpu_does_not_step(IN OUT dbg_ctx *dbg)
{
    CHECK(dbg_set_cpu(dbg, 1) == DBG_OK && dbg_cpu_held(dbg, 1));
    CHECK(dbg_exec(dbg, "r rip=401040; r rsp=40ef00") == DBG_OK);
    CHECK(dbg_step_over(dbg) == DBG_E_HELD);
    CHECK(dbg_step_to_call(dbg) == DBG_E_HELD);
    CHECK(dbg_get_state(dbg) == DBG_STATE_STOPPED && !dbg->temp_bp.pub.planted);
    CHECK(dbg_pc(dbg) == 0x401040);
    CHECK(dbg_set_cpu(dbg, 0) == DBG_OK);
}

static void foreign_hit_on_shared_byte(IN OUT dbg_ctx *dbg)
{
    bp_entry *entry;
    uint32_t  id;
    int       stops_before;
    bool      stopped;

    CHECK(dbg_set_cpu(dbg, 2) == DBG_OK);
    CHECK(dbg_exec(dbg, "r rip=401045; r rsp=40df00") == DBG_OK);
    CHECK(dbg_set_cpu(dbg, 0) == DBG_OK);
    CHECK(dbg_exec(dbg, "r rip=401040; r rsp=40ff00; r rax=0") == DBG_OK);
    CHECK(dbg_bp_add_cpu(dbg, EM_BP_EXEC, RETURN_VA, 1, 1, &id) == DBG_OK);
    CHECK(dbg_cpu_unhold(dbg, 2) == DBG_OK);

    stops_before = stops;
    CHECK(dbg_step_over(dbg) == DBG_OK);
    stopped = wait_stop(dbg);
    CHECK(stopped);
    if (!stopped)
        dbg_pause(dbg);
    CHECK(stops == stops_before + 1);
    CHECK(dbg->cpu == 0 && dbg_pc(dbg) == RETURN_VA && last_reason == EM_STOP_STEP);
    CHECK(dbg_regs(dbg) && dbg_regs(dbg)->core.rax == 2);
    entry = bp_find(dbg, RETURN_VA, EM_BP_EXEC);
    CHECK(entry && entry->pub.planted && entry->pub.hits == 0);
    CHECK(!dbg->temp_bp.pub.planted && phys_byte(dbg, RETURN_PA) == 0xCC);

    CHECK(dbg_cpu_hold(dbg, 2) == DBG_OK);
    CHECK(dbg_bp_remove(dbg, id) == DBG_OK);
    CHECK(dbg->soft_planted == 0 && phys_byte(dbg, RETURN_PA) == RETURN_BYTE);
}

static void step_out_recursion_lands_on_bp(IN OUT dbg_ctx *dbg)
{
    bp_entry *entry;
    uint32_t  id;
    bool      stopped;

    dbg->force_soft_bp = false;
    CHECK(dbg_exec(dbg, "r rip=401040; r rsp=40ff00; r rax=0") == DBG_OK);
    CHECK(dbg_bp_add_cpu(dbg, EM_BP_EXEC, 0x401040, 1, 0, &id) == DBG_OK);
    CHECK(!strcmp(dbg_bp_where(dbg, id), "emulator"));
    CHECK(bp_temp_plant(dbg, RETURN_VA) == DBG_OK && dbg->temp_bp.impl == BP_IMPL_EMULATOR);
    dbg->step_out_sp = UINT64_MAX;

    CHECK(dbg_continue(dbg) == DBG_OK);
    stopped = wait_stop(dbg);
    CHECK(stopped);
    if (!stopped)
        dbg_pause(dbg);
    CHECK(dbg->cpu == 0 && dbg_pc(dbg) == 0x401040);
    CHECK(last_reason == EM_STOP_BREAKPOINT && last_bp == id);
    entry = bp_find(dbg, 0x401040, EM_BP_EXEC);
    CHECK(entry && entry->pub.hits == 1);
    CHECK(!dbg->temp_bp.pub.planted && dbg->step_out_sp == 0);

    CHECK(dbg_bp_remove(dbg, id) == DBG_OK);
    dbg->force_soft_bp = true;
}

static void step_out_recursion_past_shared_byte(IN OUT dbg_ctx *dbg)
{
    bp_entry *entry;
    uint32_t  id;
    int       stops_before;

    CHECK(dbg_set_cpu(dbg, 1) == DBG_OK);
    CHECK(dbg_exec(dbg, "r rip=401040; r rsp=40ef00; r rax=0") == DBG_OK);
    CHECK(dbg_set_cpu(dbg, 0) == DBG_OK);
    CHECK(dbg_exec(dbg, "r rip=401040; r rsp=40ff00; r rax=0") == DBG_OK);
    CHECK(dbg_cpu_unhold(dbg, 1) == DBG_OK);
    CHECK(dbg_bp_add_cpu(dbg, EM_BP_EXEC, RETURN_VA, 1, 1, &id) == DBG_OK);
    CHECK(bp_temp_plant(dbg, RETURN_VA) == DBG_OK && dbg->temp_bp.pub.planted);
    dbg->step_out_sp = UINT64_MAX;

    stops_before = stops;
    CHECK(dbg_continue(dbg) == DBG_OK && wait_stop(dbg));
    CHECK(stops == stops_before + 1);
    CHECK(dbg->cpu == 1 && dbg_pc(dbg) == RETURN_VA);
    CHECK(last_reason == EM_STOP_BREAKPOINT && last_bp == id);
    entry = bp_find(dbg, RETURN_VA, EM_BP_EXEC);
    CHECK(entry && entry->pub.planted && entry->pub.hits == 1);
    CHECK(!dbg->temp_bp.pub.planted && dbg->step_out_sp == 0);

    CHECK(dbg_bp_remove(dbg, id) == DBG_OK);
    CHECK(dbg->soft_planted == 0 && phys_byte(dbg, RETURN_PA) == RETURN_BYTE);
}

int main(int argc, char **argv)
{
    dbg_callbacks callbacks;
    const char   *host;
    uint16_t      port;
    dbg_ctx      *dbg;

    host = argc > 1 ? argv[1] : "127.0.0.1";
    port = (uint16_t)(argc > 2 ? atoi(argv[2]) : 4242);
    memset(&callbacks, 0, sizeof callbacks);
    callbacks.output = on_output;
    callbacks.event = on_event;

    dbg = dbg_create(&callbacks);
    CHECK(dbg != NULL);
    if (!dbg)
        return 1;
    if (dbg_connect(dbg, host, port) != DBG_OK) {
        printf("is emstub_fake_target --cpus 3 running?\n");
        return 1;
    }
    CHECK(dbg_monitor(dbg, "reset") == DBG_OK);
    CHECK(dbg_cpu_count(dbg) == 3);
    CHECK(dbg_target_has_run_set(dbg));
    if (dbg_cpu_count(dbg) != 3 || !dbg_target_has_run_set(dbg)) {
        dbg_destroy(dbg);
        printf("FAILED (%d failures)\n", failures);
        return 1;
    }

    dbg->force_soft_bp = true;
    CHECK(dbg_set_cpu(dbg, 0) == DBG_OK);
    CHECK(dbg_cpu_hold(dbg, 1) == DBG_OK);
    CHECK(dbg_cpu_hold(dbg, 2) == DBG_OK);

    step_over_with_foreign_bp(dbg);
    step_past_shared_byte(dbg);
    step_past_temp_only(dbg);
    plant_on_top_of_temp(dbg);
    step_over_recursive_call(dbg, false);
    step_over_recursive_call(dbg, true);
    step_over_returns_to_caller(dbg, false, false);
    step_over_returns_to_caller(dbg, false, true);
    step_over_returns_to_caller(dbg, true, false);
    step_over_returns_to_caller(dbg, true, true);
    held_cpu_does_not_step(dbg);
    foreign_hit_on_shared_byte(dbg);
    step_out_recursion_lands_on_bp(dbg);
    step_out_recursion_past_shared_byte(dbg);

    dbg_disconnect(dbg);
    dbg_destroy(dbg);
    printf("%s (%d failures)\n", failures ? "FAILED" : "ALL PASSED", failures);
    return failures != 0;
}
