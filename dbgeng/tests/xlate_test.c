#include "xlate.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define RAM_SIZE   (1u << 20)
#define EPT_PML4   0x20000ull
#define EPT_PDPT   0x21000ull
#define EPT_PD     0x22000ull
#define EPT_PT     0x23000ull
#define EPT_PML5   0x24000ull
#define GUEST_HPA  0xC0000ull
#define EPT_WB     (6ull << 3)

static uint8_t ram[RAM_SIZE];
static int     failures;

static dbg_status ram_read(IN void *user, IN uint64_t pa, OUT void *buf, IN uint32_t len)
{
    (void)user;
    if (pa >= RAM_SIZE || len > RAM_SIZE - pa)
        return DBG_E_FAULT;
    memcpy(buf, ram + pa, len);
    return DBG_OK;
}

static void put64(IN uint64_t pa, IN uint64_t value)
{
    memcpy(ram + pa, &value, 8);
}

static void put32(IN uint64_t pa, IN uint32_t value)
{
    memcpy(ram + pa, &value, 4);
}

static void check(IN int ok, IN const char *what, IN int line)
{
    if (ok)
        return;
    printf("FAIL line %d: %s\n", line, what);
    failures++;
}

#define CHECK(cond) check((cond) ? 1 : 0, #cond, __LINE__)

static void build_host_tables(void)
{
    put64(0x1000, 0x2000 | 3);
    put64(0x2000, 0x3000 | 3);
    put64(0x2000 + 1 * 8, 0x40000000ull | 0x83);
    put64(0x3000 + 2 * 8, 0x4000 | 7);
    put64(0x3000 + 3 * 8, 0x600000 | 0x83);
    put64(0x4000 + 1 * 8, 0x55000 | 0x63);
    put64(0x4000 + 2 * 8, 0x56000 | 0x3 | (1ull << 63));

    put64(0x5000, 0x1000 | 3);

    put64(0x6000, 0x7000 | 1);
    put64(0x7000 + 2 * 8, 0x8000 | 3);
    put64(0x7000 + 3 * 8, 0x600000 | 0x83);
    put64(0x8000 + 1 * 8, 0x56000 | 3);

    put32(0x9000 + 1 * 4, 0xA000 | 3);
    put32(0x9000 + 2 * 4, 0x800000 | 0x83 | (1u << 13));
    put32(0xA000 + 1 * 4, 0x57000 | 3);
}

static void build_ept(void)
{
    uint64_t page;

    put64(EPT_PML5, EPT_PML4 | 0x407);
    put64(EPT_PML4, EPT_PDPT | 0x407);
    put64(EPT_PDPT, EPT_PD | 0x407);
    put64(EPT_PDPT + 1 * 8, 0x40000000ull | 0x80 | EPT_WB | 7);
    put64(EPT_PD, EPT_PT | 0x407);
    put64(EPT_PD + 1 * 8, 0x400000 | 0x80 | EPT_WB | 5);
    for (page = 0; page < 0x1C; page++)
        put64(EPT_PT + page * 8, (GUEST_HPA + page * 0x1000) | EPT_WB | 7);
    put64(EPT_PT + 0x1C * 8, (GUEST_HPA + 0x1C000) | EPT_WB | (1ull << 10));
    put64(EPT_PT + 0x1D * 8, (GUEST_HPA + 0x1D000) | (2ull << 3) | 7);
    put64(EPT_PT + 0x1E * 8, (GUEST_HPA + 0x1E000) | EPT_WB | 2);
}

static void put_guest64(IN uint64_t gpa, IN uint64_t value)
{
    put64(GUEST_HPA + gpa, value);
}

static void build_guest_tables(void)
{
    put_guest64(0x1000, 0x2000 | 7);
    put_guest64(0x2000, 0x3000 | 7);
    put_guest64(0x3000 + 2 * 8, 0x4000 | 7);
    put_guest64(0x3000 + 3 * 8, 0x1F000 | 7);
    put_guest64(0x4000 + 1 * 8, 0x5000 | 7);
    put_guest64(0x4000 + 2 * 8, 0x1F000 | 7);
    put_guest64(0x6000 + 2 * 8, 0x4000 | 7);
}

static void test_host_modes(void)
{
    xlate_paging paging;
    xlate_walk   walk;
    dbg_status   status;

    xlate_paging_from_regs(0x80000011, 0x1000, 0x20, 0xD00, &paging);
    CHECK(paging.mode == XLATE_MODE_4LEVEL && paging.nxe);
    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x401234, &walk);
    CHECK(status == DBG_OK && walk.pa == 0x55234 && walk.entry_count == 4);
    CHECK(walk.flags == EM_XLATE_WRITABLE && walk.page_size == 0x1000);
    CHECK(walk.entries[3].level == XLATE_LEVEL_PT && walk.entries[3].index == 1);
    CHECK(walk.entries[3].entry_addr == 0x4008);

    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x402010, &walk);
    CHECK(status == DBG_OK && walk.pa == 0x56010 && (walk.flags & EM_XLATE_NX));

    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x6ABCDE, &walk);
    CHECK(status == DBG_OK && walk.pa == 0x6ABCDE && (walk.flags & EM_XLATE_LARGE));
    CHECK(walk.page_size == 0x200000 && walk.entry_count == 3);

    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x40001234, &walk);
    CHECK(status == DBG_OK && walk.pa == 0x40001234 && (walk.flags & EM_XLATE_HUGE));

    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x800000, &walk);
    CHECK(status == DBG_E_FAULT && walk.fault == XLATE_FAULT_NOT_PRESENT);
    CHECK(walk.fault_index == 2 && walk.entries[2].level == XLATE_LEVEL_PD);

    xlate_paging_from_regs(0x80000011, 0x5000, 0x1020, 0x500, &paging);
    CHECK(paging.mode == XLATE_MODE_5LEVEL);
    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x401234, &walk);
    CHECK(status == DBG_OK && walk.pa == 0x55234 && walk.entry_count == 5);

    xlate_paging_from_regs(0x80000011, 0x6000, 0x20, 0, &paging);
    CHECK(paging.mode == XLATE_MODE_PAE);
    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x401234, &walk);
    CHECK(status == DBG_OK && walk.pa == 0x56234 && walk.entry_count == 3);
    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x612345, &walk);
    CHECK(status == DBG_OK && walk.pa == 0x612345 && walk.page_size == 0x200000);

    xlate_paging_from_regs(0x80000011, 0x9000, 0x10, 0, &paging);
    CHECK(paging.mode == XLATE_MODE_32 && paging.pse);
    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x401234, &walk);
    CHECK(status == DBG_OK && walk.pa == 0x57234 && walk.entry_count == 2);
    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x812345, &walk);
    CHECK(status == DBG_OK && walk.pa == 0x100812345ull && walk.page_size == 0x400000);

    paging.pse = false;
    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x812345, &walk);
    CHECK(status == DBG_E_FAULT && walk.fault == XLATE_FAULT_READ);

    xlate_paging_from_regs(0x11, 0, 0, 0, &paging);
    CHECK(paging.mode == XLATE_MODE_OFF);
    status = xlate_walk_va(ram_read, NULL, &paging, NULL, 0x12345, &walk);
    CHECK(status == DBG_OK && walk.pa == 0x12345 && walk.entry_count == 0);
}

static void test_ept(void)
{
    xlate_ept      ept;
    xlate_ept_walk walk;
    dbg_status     status;

    memset(&ept, 0, sizeof ept);
    ept.eptp = EPT_PML4 | (3 << 3) | 6 | 0x40;
    CHECK(xlate_ept_levels(ept.eptp) == 4);

    status = xlate_ept_walk_gpa(ram_read, NULL, &ept, 0x1234, &walk);
    CHECK(status == DBG_OK && walk.hpa == GUEST_HPA + 0x1234 && walk.entry_count == 4);
    CHECK(walk.perms == (XLATE_EPT_R | XLATE_EPT_W | XLATE_EPT_X) && walk.memtype == 6);

    status = xlate_ept_walk_gpa(ram_read, NULL, &ept, 0x201000, &walk);
    CHECK(status == DBG_OK && walk.hpa == 0x401000 && walk.page_size == 0x200000);
    CHECK(walk.perms == (XLATE_EPT_R | XLATE_EPT_X));

    status = xlate_ept_walk_gpa(ram_read, NULL, &ept, 0x40000123, &walk);
    CHECK(status == DBG_OK && walk.hpa == 0x40000123 && walk.page_size == 0x40000000);

    status = xlate_ept_walk_gpa(ram_read, NULL, &ept, 0x1F000, &walk);
    CHECK(status == DBG_E_FAULT && walk.fault == XLATE_FAULT_EPT_VIOLATION);
    CHECK(walk.entry_count == 4);

    status = xlate_ept_walk_gpa(ram_read, NULL, &ept, 0x1E000, &walk);
    CHECK(status == DBG_E_FAULT && walk.fault == XLATE_FAULT_EPT_MISCONFIG);

    status = xlate_ept_walk_gpa(ram_read, NULL, &ept, 0x1D000, &walk);
    CHECK(status == DBG_E_FAULT && walk.fault == XLATE_FAULT_EPT_MISCONFIG);

    status = xlate_ept_walk_gpa(ram_read, NULL, &ept, 0x1C000, &walk);
    CHECK(status == DBG_E_FAULT && walk.fault == XLATE_FAULT_EPT_VIOLATION);
    ept.mbec = true;
    status = xlate_ept_walk_gpa(ram_read, NULL, &ept, 0x1C000, &walk);
    CHECK(status == DBG_OK && walk.perms == XLATE_EPT_UX);
    ept.mbec = false;

    ept.eptp = EPT_PML5 | (4 << 3) | 6;
    status = xlate_ept_walk_gpa(ram_read, NULL, &ept, 0x1234, &walk);
    CHECK(status == DBG_OK && walk.hpa == GUEST_HPA + 0x1234 && walk.entry_count == 5);
    CHECK(walk.entries[0].level == XLATE_LEVEL_PML5);

    ept.eptp = EPT_PML4 | (1 << 3) | 6;
    status = xlate_ept_walk_gpa(ram_read, NULL, &ept, 0x1234, &walk);
    CHECK(status == DBG_E_FAULT && walk.fault == XLATE_FAULT_EPT_MISCONFIG);
}

static void test_guest(void)
{
    xlate_paging paging;
    xlate_ept    ept;
    xlate_walk   walk;
    dbg_status   status;

    memset(&ept, 0, sizeof ept);
    ept.eptp = EPT_PML4 | (3 << 3) | 6;

    xlate_paging_from_regs(0x80000011, 0x1000, 0x20, 0x500, &paging);
    status = xlate_walk_va(ram_read, NULL, &paging, &ept, 0x401234, &walk);
    CHECK(status == DBG_OK && walk.phys == 0x5234 && walk.pa == GUEST_HPA + 0x5234);
    CHECK(walk.ept_used && walk.entry_hpa[0] == GUEST_HPA + 0x1000);
    CHECK(walk.entry_hpa[3] == GUEST_HPA + 0x4008 && walk.final_ept.page_size == 0x1000);

    status = xlate_walk_va(ram_read, NULL, &paging, &ept, 0x402000, &walk);
    CHECK(status == DBG_E_FAULT && walk.fault == XLATE_FAULT_EPT_VIOLATION);
    CHECK(walk.fault_index == walk.entry_count && walk.phys == 0x1F000);

    status = xlate_walk_va(ram_read, NULL, &paging, &ept, 0x600000, &walk);
    CHECK(status == DBG_E_FAULT && walk.fault == XLATE_FAULT_EPT_VIOLATION);
    CHECK(walk.fault_index == 3 && walk.entry_count == 4);
    CHECK(walk.entry_ept[3].gpa == 0x1F000);

    xlate_paging_from_regs(0x80000011, 0x0, 0x20, 0, &paging);
    paging.pdpte_loaded = true;
    paging.pdpte[0] = 0x6000 | 1;
    status = xlate_walk_va(ram_read, NULL, &paging, &ept, 0x401234, &walk);
    CHECK(status == DBG_OK && walk.phys == 0x5234 && walk.pa == GUEST_HPA + 0x5234);
    CHECK(walk.entry_hpa[0] == UINT64_MAX && walk.entry_count == 3);

    xlate_paging_from_regs(0x10, 0, 0, 0, &paging);
    status = xlate_walk_va(ram_read, NULL, &paging, &ept, 0x1234, &walk);
    CHECK(status == DBG_OK && walk.phys == 0x1234 && walk.pa == GUEST_HPA + 0x1234);
}

int main(void)
{
    build_host_tables();
    build_ept();
    build_guest_tables();
    test_host_modes();
    test_ept();
    test_guest();
    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }
    printf("xlate_test: all passed\n");
    return 0;
}
