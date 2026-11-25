#include "xlate.h"

#include <string.h>

#define X86_CR0_PG     (1ull << 31)
#define X86_CR4_PSE    (1ull << 4)
#define X86_CR4_PAE    (1ull << 5)
#define X86_CR4_LA57   (1ull << 12)
#define X86_EFER_LMA   (1ull << 10)
#define X86_EFER_NXE   (1ull << 11)

#define PTE_P          (1ull << 0)
#define PTE_RW         (1ull << 1)
#define PTE_US         (1ull << 2)
#define PTE_PS         (1ull << 7)
#define PTE_NX         (1ull << 63)

#define EPT_R          (1ull << 0)
#define EPT_W          (1ull << 1)
#define EPT_X          (1ull << 2)
#define EPT_LARGE      (1ull << 7)
#define EPT_UX         (1ull << 10)

#define ADDR_MASK_64   0x000FFFFFFFFFF000ull
#define ADDR_MASK_32   0xFFFFF000ull

typedef struct paging_layout {
    uint8_t     first_level;
    uint8_t     level_count;
    uint8_t     entry_size;
    uint8_t     shift[XLATE_MAX_LEVELS];
    uint8_t     bits[XLATE_MAX_LEVELS];
} paging_layout;

static const paging_layout layout_32 = {
    XLATE_LEVEL_PD, 2, 4, { 22, 12 }, { 10, 10 }
};
static const paging_layout layout_pae = {
    XLATE_LEVEL_PDPT, 3, 8, { 30, 21, 12 }, { 2, 9, 9 }
};
static const paging_layout layout_4level = {
    XLATE_LEVEL_PML4, 4, 8, { 39, 30, 21, 12 }, { 9, 9, 9, 9 }
};
static const paging_layout layout_5level = {
    XLATE_LEVEL_PML5, 5, 8, { 48, 39, 30, 21, 12 }, { 9, 9, 9, 9, 9 }
};

void xlate_paging_from_regs(IN uint64_t cr0, IN uint64_t cr3, IN uint64_t cr4, IN uint64_t efer,
                            OUT xlate_paging *paging)
{
    memset(paging, 0, sizeof *paging);
    paging->cr3 = cr3;
    paging->pse = (cr4 & X86_CR4_PSE) != 0;
    paging->nxe = (efer & X86_EFER_NXE) != 0;
    if (!(cr0 & X86_CR0_PG))
        paging->mode = XLATE_MODE_OFF;
    else if (efer & X86_EFER_LMA)
        paging->mode = (cr4 & X86_CR4_LA57) ? XLATE_MODE_5LEVEL : XLATE_MODE_4LEVEL;
    else if (cr4 & X86_CR4_PAE)
        paging->mode = XLATE_MODE_PAE;
    else
        paging->mode = XLATE_MODE_32;
}

const char *xlate_mode_name(IN xlate_mode mode)
{
    switch (mode) {
        case XLATE_MODE_OFF:
            return "paging off";
        case XLATE_MODE_32:
            return "32-bit";
        case XLATE_MODE_PAE:
            return "PAE";
        case XLATE_MODE_4LEVEL:
            return "4-level";
        case XLATE_MODE_5LEVEL:
            return "5-level";
    }
    return "?";
}

const char *xlate_level_name(IN xlate_level level)
{
    switch (level) {
        case XLATE_LEVEL_PML5:
            return "PML5E";
        case XLATE_LEVEL_PML4:
            return "PML4E";
        case XLATE_LEVEL_PDPT:
            return "PDPTE";
        case XLATE_LEVEL_PD:
            return "PDE";
        case XLATE_LEVEL_PT:
            return "PTE";
    }
    return "?";
}

const char *xlate_fault_name(IN xlate_fault fault)
{
    switch (fault) {
        case XLATE_FAULT_NONE:
            return "none";
        case XLATE_FAULT_NOT_PRESENT:
            return "not present";
        case XLATE_FAULT_EPT_VIOLATION:
            return "EPT violation";
        case XLATE_FAULT_EPT_MISCONFIG:
            return "EPT misconfiguration";
        case XLATE_FAULT_READ:
            return "cannot read the paging structure";
    }
    return "?";
}

const char *xlate_memtype_name(IN uint8_t memtype)
{
    switch (memtype) {
        case 0:
            return "UC";
        case 1:
            return "WC";
        case 4:
            return "WT";
        case 5:
            return "WP";
        case 6:
            return "WB";
    }
    return "??";
}

uint32_t xlate_ept_levels(IN uint64_t eptp)
{
    return (uint32_t)((eptp >> 3) & 7) + 1;
}

static dbg_status read_entry(IN xlate_read_fn read, IN void *user, IN uint64_t addr,
                             IN uint8_t size, OUT uint64_t *value)
{
    uint32_t   value32;
    dbg_status status;

    *value = 0;
    if (size == 4) {
        value32 = 0;
        status = read(user, addr, &value32, 4);
        *value = value32;
        return status;
    }
    return read(user, addr, value, 8);
}

dbg_status xlate_ept_walk_gpa(IN xlate_read_fn read, IN void *user, IN const xlate_ept *ept,
                              IN uint64_t gpa, OUT xlate_ept_walk *walk)
{
    xlate_entry *entry;
    uint64_t     table;
    uint64_t     present_mask;
    uint64_t     value;
    uint32_t     level_count;
    uint32_t     level;
    uint32_t     shift;
    uint32_t     entry_perms;
    bool         leaf;
    dbg_status   status;

    memset(walk, 0, sizeof *walk);
    walk->gpa = gpa;
    level_count = xlate_ept_levels(ept->eptp);
    if (level_count != 4 && level_count != 5) {
        walk->fault = XLATE_FAULT_EPT_MISCONFIG;
        return DBG_E_FAULT;
    }
    present_mask = EPT_R | EPT_W | EPT_X | (ept->mbec ? EPT_UX : 0);
    walk->perms = XLATE_EPT_R | XLATE_EPT_W | XLATE_EPT_X | (ept->mbec ? XLATE_EPT_UX : 0);
    table = ept->eptp & ADDR_MASK_64;

    for (level = (level_count == 5 ? XLATE_LEVEL_PML5 : XLATE_LEVEL_PML4); level <= XLATE_LEVEL_PT;
         level++) {
        shift = 12 + 9 * (XLATE_LEVEL_PT - level);
        entry = &walk->entries[walk->entry_count++];
        entry->level = (xlate_level)level;
        entry->index = (uint16_t)((gpa >> shift) & 0x1FF);
        entry->size = 8;
        entry->entry_addr = table + entry->index * 8u;
        status = read_entry(read, user, entry->entry_addr, 8, &value);
        if (status == DBG_E_FAULT)
            walk->fault = XLATE_FAULT_READ;
        if (status != DBG_OK)
            return status;
        entry->value = value;

        if (!(value & present_mask)) {
            walk->fault = XLATE_FAULT_EPT_VIOLATION;
            return DBG_E_FAULT;
        }
        if ((value & EPT_W) && !(value & EPT_R)) {
            walk->fault = XLATE_FAULT_EPT_MISCONFIG;
            return DBG_E_FAULT;
        }
        entry_perms = 0;
        if (value & EPT_R)
            entry_perms |= XLATE_EPT_R;
        if (value & EPT_W)
            entry_perms |= XLATE_EPT_W;
        if (value & EPT_X)
            entry_perms |= XLATE_EPT_X;
        if (ept->mbec && (value & EPT_UX))
            entry_perms |= XLATE_EPT_UX;
        walk->perms &= entry_perms;

        leaf = level == XLATE_LEVEL_PT ||
               ((level == XLATE_LEVEL_PDPT || level == XLATE_LEVEL_PD) && (value & EPT_LARGE));
        if (leaf) {
            walk->memtype = (uint8_t)((value >> 3) & 7);
            if (walk->memtype == 2 || walk->memtype == 3 || walk->memtype == 7) {
                walk->fault = XLATE_FAULT_EPT_MISCONFIG;
                return DBG_E_FAULT;
            }
            walk->page_size = 1ull << shift;
            walk->hpa = (value & ADDR_MASK_64 & ~(walk->page_size - 1)) |
                        (gpa & (walk->page_size - 1));
            return DBG_OK;
        }
        table = value & ADDR_MASK_64;
    }
    walk->fault = XLATE_FAULT_EPT_MISCONFIG;
    return DBG_E_FAULT;
}

static dbg_status read_table_entry(IN xlate_read_fn read, IN void *user,
                                   OPT_IN const xlate_ept *ept, IN OUT xlate_walk *walk,
                                   IN uint32_t step, OUT uint64_t *value)
{
    xlate_entry *entry;
    uint64_t     entry_hpa;
    dbg_status   status;

    entry = &walk->entries[step];
    entry_hpa = entry->entry_addr;
    if (ept) {
        status = xlate_ept_walk_gpa(read, user, ept, entry->entry_addr, &walk->entry_ept[step]);
        if (status != DBG_OK) {
            walk->fault = walk->entry_ept[step].fault;
            return status;
        }
        entry_hpa = walk->entry_ept[step].hpa;
    }
    walk->entry_hpa[step] = entry_hpa;
    status = read_entry(read, user, entry_hpa, entry->size, value);
    if (status == DBG_E_FAULT)
        walk->fault = XLATE_FAULT_READ;
    return status;
}

static const paging_layout *layout_of(IN xlate_mode mode)
{
    switch (mode) {
        case XLATE_MODE_32:
            return &layout_32;
        case XLATE_MODE_PAE:
            return &layout_pae;
        case XLATE_MODE_4LEVEL:
            return &layout_4level;
        case XLATE_MODE_5LEVEL:
            return &layout_5level;
        case XLATE_MODE_OFF:
            break;
    }
    return NULL;
}

static bool large_allowed(IN const xlate_paging *paging, IN xlate_level level)
{
    switch (paging->mode) {
        case XLATE_MODE_32:
            return level == XLATE_LEVEL_PD && paging->pse;
        case XLATE_MODE_PAE:
            return level == XLATE_LEVEL_PD;
        case XLATE_MODE_4LEVEL:
        case XLATE_MODE_5LEVEL:
            return level == XLATE_LEVEL_PDPT || level == XLATE_LEVEL_PD;
        case XLATE_MODE_OFF:
            break;
    }
    return false;
}

static uint64_t large_page_base(IN const xlate_paging *paging, IN uint64_t value,
                                IN uint64_t page_size)
{
    if (paging->mode == XLATE_MODE_32)
        return (value & 0xFFC00000ull) | (((value >> 13) & 0xFF) << 32);
    return value & ADDR_MASK_64 & ~(page_size - 1);
}

static dbg_status walk_final(IN xlate_read_fn read, IN void *user, OPT_IN const xlate_ept *ept,
                             IN OUT xlate_walk *walk)
{
    dbg_status status;

    walk->pa = walk->phys;
    if (!ept)
        return DBG_OK;
    status = xlate_ept_walk_gpa(read, user, ept, walk->phys, &walk->final_ept);
    if (status != DBG_OK) {
        walk->fault = walk->final_ept.fault;
        walk->fault_index = walk->entry_count;
        return status;
    }
    walk->pa = walk->final_ept.hpa;
    return DBG_OK;
}

dbg_status xlate_walk_va(IN xlate_read_fn read, IN void *user, IN const xlate_paging *paging,
                         OPT_IN const xlate_ept *ept, IN uint64_t va, OUT xlate_walk *walk)
{
    const paging_layout *layout;
    xlate_entry         *entry;
    uint64_t             table;
    uint64_t             value;
    uint64_t             addr_mask;
    uint32_t             step;
    xlate_level          level;
    dbg_status           status;

    memset(walk, 0, sizeof *walk);
    walk->mode = paging->mode;
    walk->va = va;
    walk->ept_used = ept != NULL;
    walk->flags = EM_XLATE_WRITABLE | EM_XLATE_USER;
    walk->page_size = 0x1000;

    layout = layout_of(paging->mode);
    if (!layout) {
        walk->phys = va & 0xFFFFFFFFull;
        return walk_final(read, user, ept, walk);
    }
    if (layout->entry_size == 4 || paging->mode == XLATE_MODE_PAE)
        va &= 0xFFFFFFFFull;
    addr_mask = layout->entry_size == 4 ? ADDR_MASK_32 : ADDR_MASK_64;
    table = paging->mode == XLATE_MODE_PAE ? paging->cr3 & 0xFFFFFFE0ull : paging->cr3 & addr_mask;

    for (step = 0; step < layout->level_count; step++) {
        level = (xlate_level)(layout->first_level + step);
        entry = &walk->entries[step];
        entry->level = level;
        entry->index = (uint16_t)((va >> layout->shift[step]) & ((1u << layout->bits[step]) - 1));
        entry->size = layout->entry_size;
        entry->entry_addr = table + (uint64_t)entry->index * layout->entry_size;
        walk->entry_count = (uint8_t)(step + 1);
        walk->fault_index = (uint8_t)step;

        if (paging->mode == XLATE_MODE_PAE && step == 0 && paging->pdpte_loaded) {
            value = paging->pdpte[entry->index];
            walk->entry_hpa[step] = UINT64_MAX;
        } else {
            status = read_table_entry(read, user, ept, walk, step, &value);
            if (status != DBG_OK)
                return status;
        }
        entry->value = value;

        if (!(value & PTE_P)) {
            walk->fault = XLATE_FAULT_NOT_PRESENT;
            return DBG_E_FAULT;
        }
        if (!(paging->mode == XLATE_MODE_PAE && step == 0)) {
            if (!(value & PTE_RW))
                walk->flags &= ~(uint32_t)EM_XLATE_WRITABLE;
            if (!(value & PTE_US))
                walk->flags &= ~(uint32_t)EM_XLATE_USER;
            if (paging->nxe && layout->entry_size == 8 && (value & PTE_NX))
                walk->flags |= EM_XLATE_NX;
        }
        if ((value & PTE_PS) && large_allowed(paging, level)) {
            walk->page_size = 1ull << layout->shift[step];
            walk->phys = large_page_base(paging, value, walk->page_size) |
                         (va & (walk->page_size - 1));
            walk->flags |= walk->page_size >= (1ull << 30) ? EM_XLATE_HUGE : EM_XLATE_LARGE;
            return walk_final(read, user, ept, walk);
        }
        table = value & addr_mask;
    }
    walk->phys = table | (va & 0xFFFu);
    return walk_final(read, user, ept, walk);
}
