#ifndef DBGENG_XLATE_H
#define DBGENG_XLATE_H

#include <stdbool.h>
#include <stdint.h>

#include "emdbg/dbgeng.h"

#define XLATE_MAX_LEVELS 5

typedef dbg_status (*xlate_read_fn)(IN void *user, IN uint64_t pa, OUT void *buf,
                                    IN uint32_t len);

typedef enum xlate_mode {
    XLATE_MODE_OFF,
    XLATE_MODE_32,
    XLATE_MODE_PAE,
    XLATE_MODE_4LEVEL,
    XLATE_MODE_5LEVEL,
} xlate_mode;

typedef enum xlate_fault {
    XLATE_FAULT_NONE,
    XLATE_FAULT_NOT_PRESENT,
    XLATE_FAULT_EPT_VIOLATION,
    XLATE_FAULT_EPT_MISCONFIG,
    XLATE_FAULT_READ,
} xlate_fault;

typedef enum xlate_level {
    XLATE_LEVEL_PML5,
    XLATE_LEVEL_PML4,
    XLATE_LEVEL_PDPT,
    XLATE_LEVEL_PD,
    XLATE_LEVEL_PT,
} xlate_level;

enum {
    XLATE_EPT_R  = 1u << 0,
    XLATE_EPT_W  = 1u << 1,
    XLATE_EPT_X  = 1u << 2,
    XLATE_EPT_UX = 1u << 3,
};

typedef struct xlate_paging {
    xlate_mode mode;
    uint64_t   cr3;
    bool       pse;
    bool       nxe;
    bool       pdpte_loaded;
    uint64_t   pdpte[4];
} xlate_paging;

typedef struct xlate_ept {
    uint64_t eptp;
    bool     mbec;
} xlate_ept;

typedef struct xlate_entry {
    xlate_level level;
    uint16_t    index;
    uint8_t     size;
    uint64_t    entry_addr;
    uint64_t    value;
} xlate_entry;

typedef struct xlate_ept_walk {
    uint64_t    gpa;
    uint64_t    hpa;
    uint64_t    page_size;
    uint32_t    perms;
    uint8_t     memtype;
    uint8_t     entry_count;
    xlate_entry entries[XLATE_MAX_LEVELS];
    xlate_fault fault;
} xlate_ept_walk;

typedef struct xlate_walk {
    xlate_mode     mode;
    uint64_t       va;
    uint64_t       phys;
    uint64_t       pa;
    uint64_t       page_size;
    uint32_t       flags;
    bool           ept_used;
    uint8_t        entry_count;
    xlate_entry    entries[XLATE_MAX_LEVELS];
    uint64_t       entry_hpa[XLATE_MAX_LEVELS];
    xlate_ept_walk entry_ept[XLATE_MAX_LEVELS];
    xlate_ept_walk final_ept;
    xlate_fault    fault;
    uint8_t        fault_index;
} xlate_walk;

void        xlate_paging_from_regs(IN uint64_t cr0, IN uint64_t cr3, IN uint64_t cr4,
                                   IN uint64_t efer, OUT xlate_paging *paging);

const char *xlate_mode_name(IN xlate_mode mode);
const char *xlate_level_name(IN xlate_level level);
const char *xlate_fault_name(IN xlate_fault fault);
const char *xlate_memtype_name(IN uint8_t memtype);
uint32_t    xlate_ept_levels(IN uint64_t eptp);

dbg_status  xlate_ept_walk_gpa(IN xlate_read_fn read, IN void *user, IN const xlate_ept *ept,
                               IN uint64_t gpa, OUT xlate_ept_walk *walk);

dbg_status  xlate_walk_va(IN xlate_read_fn read, IN void *user, IN const xlate_paging *paging,
                          OPT_IN const xlate_ept *ept, IN uint64_t va, OUT xlate_walk *walk);

#endif
