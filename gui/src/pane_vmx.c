/* VMX pane: the processor's VMX state as the stub reports it (EM_RB_X86_VMX and
 * EM_RB_X86_GUEST), loaded once per stop by view_sync. Shown only for targets that report
 * VMX state. Like the Registers pane: click selects a row, Ctrl+C copies its value, and the
 * right-click menu copies the value, name=value, or every row. */
#include "app.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define VMX_ROWS 48

/* One line of the pane. text is shown; value is what Copy value copies (the number alone,
 * without the decoding shown next to it). A row without a name is a section header. */
typedef struct vmx_row {
    const char *section;
    const char *name;
    ImU32       color;
    char        text[96];
    char        value[40];
} vmx_row;

typedef struct vmx_rows {
    vmx_row     rows[VMX_ROWS];
    int         count;
    const char *section;
} vmx_rows;

static const char *memtype_name(uint64_t memtype)
{
    switch (memtype & 7) {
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

static const char *paging_name(uint64_t cr0, uint64_t cr4, uint64_t efer)
{
    if (!(cr0 & (1ull << 31)))
        return (cr0 & 1) ? "protected mode, paging off" : "real mode";
    if (efer & (1ull << 10))
        return (cr4 & (1ull << 12)) ? "5-level paging" : "4-level paging";
    return (cr4 & (1ull << 5)) ? "PAE paging" : "32-bit paging";
}

static void add_section(vmx_rows *list, const char *name)
{
    vmx_row *row;

    list->section = name;
    if (list->count == VMX_ROWS)
        return;
    row = &list->rows[list->count++];
    memset(row, 0, sizeof *row);
    row->section = name;
}

static vmx_row *add_row(vmx_rows *list, const char *name, ImU32 color)
{
    vmx_row *row;

    if (list->count == VMX_ROWS)
        return NULL;
    row = &list->rows[list->count++];
    memset(row, 0, sizeof *row);
    row->section = list->section;
    row->name = name;
    row->color = color;
    return row;
}

static void add_text(vmx_rows *list, const char *name, ImU32 color, const char *text)
{
    vmx_row *row;

    row = add_row(list, name, color);
    if (!row)
        return;
    snprintf(row->text, sizeof row->text, "%s", text);
    snprintf(row->value, sizeof row->value, "%s", text);
}

static void add_hex(vmx_rows *list, const char *name, uint64_t value, int digits)
{
    vmx_row *row;

    row = add_row(list, name, 0);
    if (!row)
        return;
    snprintf(row->value, sizeof row->value, "%0*" PRIx64, digits, value);
    snprintf(row->text, sizeof row->text, "%s", row->value);
}

static void collect_state(const cpu_view *view, vmx_rows *list)
{
    const em_x86_vmx *vmx;
    vmx_row          *row;

    vmx = &view->vmx;
    add_section(list, "State");
    if (!(vmx->valid & EM_VMX_V_STATE)) {
        add_text(list, "VMX", COL_DIM, "not reported");
        return;
    }
    if (!(vmx->flags & EM_VMX_F_ON)) {
        add_text(list, "VMX", COL_DIM, "off");
        return;
    }
    add_text(list, "Mode", (vmx->flags & EM_VMX_F_NON_ROOT) ? COL_FRAME : COL_HEADER,
             (vmx->flags & EM_VMX_F_NON_ROOT) ? "non-root (in the guest)"
                                              : "root (in the hypervisor)");
    add_hex(list, "VMXON", vmx->vmxon_pa, 16);
    if (!(vmx->flags & EM_VMX_F_VMCS)) {
        add_text(list, "VMCS", COL_DIM, "none loaded");
        return;
    }
    add_hex(list, "VMCS", vmx->vmcs_pa, 16);
    if (!(vmx->valid & EM_VMX_V_CTLS))
        return;
    if (vmx->flags & EM_VMX_F_EPT) {
        row = add_row(list, "EPTP", 0);
        if (row) {
            snprintf(row->value, sizeof row->value, "%016" PRIx64, vmx->eptp);
            snprintf(row->text, sizeof row->text, "%s  %u-level %s%s%s", row->value,
                     (unsigned)((vmx->eptp >> 3) & 7) + 1, memtype_name(vmx->eptp),
                     (vmx->eptp & 0x40) ? " A/D" : "",
                     (vmx->proc_ctls2 & EM_VMX_PROC2_MBEC) ? " MBEC" : "");
        }
    } else {
        add_text(list, "EPT", COL_DIM, "off");
    }
    if (vmx->flags & EM_VMX_F_VPID)
        add_hex(list, "VPID", vmx->vpid, 4);
    add_hex(list, "Proc ctls", vmx->proc_ctls, 8);
    add_hex(list, "Proc ctls 2", vmx->proc_ctls2, 8);
    add_hex(list, "Exit ctls", vmx->exit_ctls, 8);
    add_hex(list, "Entry ctls", vmx->entry_ctls, 8);
}

static void collect_guest(const cpu_view *view, vmx_rows *list)
{
    const em_x86_vmx   *vmx;
    const em_x86_guest *guest;

    vmx = &view->vmx;
    guest = &view->guest_regs;
    if (!(vmx->flags & EM_VMX_F_VMCS) || !(vmx->valid & EM_VMX_V_GUEST))
        return;
    add_section(list, "Guest");
    if (view->guest_known && (guest->valid & EM_GUEST_V_RIP)) {
        add_hex(list, "rip", guest->core.rip, 16);
        add_hex(list, "rsp", guest->core.rsp, 16);
        add_hex(list, "rflags", guest->core.rflags, 8);
    }
    if (view->guest_known && (guest->valid & EM_GUEST_V_GPRS)) {
        add_hex(list, "rax", guest->core.rax, 16);
        add_hex(list, "rbx", guest->core.rbx, 16);
        add_hex(list, "rcx", guest->core.rcx, 16);
        add_hex(list, "rdx", guest->core.rdx, 16);
        add_hex(list, "rsi", guest->core.rsi, 16);
        add_hex(list, "rdi", guest->core.rdi, 16);
        add_hex(list, "rbp", guest->core.rbp, 16);
    } else if (view->guest_known && (guest->valid & EM_GUEST_V_RIP)) {
        add_text(list, "", COL_DIM, "general registers not reported");
    }
    if (view->guest_known && (guest->valid & EM_GUEST_V_SEGS))
        add_hex(list, "cs", guest->seg.cs.selector, 4);
    add_hex(list, "cr0", vmx->guest_cr0, 16);
    add_hex(list, "cr3", vmx->guest_cr3, 16);
    add_hex(list, "cr4", vmx->guest_cr4, 16);
    add_hex(list, "efer", vmx->guest_efer, 16);
    add_hex(list, "pat", vmx->guest_pat, 16);
    add_text(list, "Paging", 0, paging_name(vmx->guest_cr0, vmx->guest_cr4, vmx->guest_efer));
}

static void collect_host(const cpu_view *view, vmx_rows *list)
{
    const em_x86_vmx *vmx;

    vmx = &view->vmx;
    if (!(vmx->flags & EM_VMX_F_VMCS) || !(vmx->valid & EM_VMX_V_HOST))
        return;
    add_section(list, "Host");
    add_hex(list, "rip", vmx->host_rip, 16);
    add_hex(list, "rsp", vmx->host_rsp, 16);
    add_hex(list, "cr3", vmx->host_cr3, 16);
}

static void collect_exit(const cpu_view *view, vmx_rows *list)
{
    const em_x86_vmx *vmx;
    vmx_row          *row;

    vmx = &view->vmx;
    if (!(vmx->flags & EM_VMX_F_VMCS) || !(vmx->valid & EM_VMX_V_EXIT))
        return;
    add_section(list, "Last VM exit");
    row = add_row(list, "Reason", 0);
    if (row) {
        snprintf(row->value, sizeof row->value, "%u", vmx->exit_reason & 0xFFFF);
        snprintf(row->text, sizeof row->text, "%s (%s)", row->value,
                 dbg_vmx_exit_name(vmx->exit_reason));
    }
    add_hex(list, "Qualification", vmx->exit_qualification, 16);
    add_hex(list, "Guest linear", vmx->guest_linear_addr, 16);
    add_hex(list, "Guest physical", vmx->guest_physical_addr, 16);
}

static bool copyable(const vmx_row *row)
{
    return row->name && row->name[0] && row->value[0];
}

/* "[Section]" headers, then "name=value" lines, for every row. */
static void copy_all(const vmx_rows *list)
{
    const vmx_row *row;
    char           text[4096];
    size_t         pos;
    int            index;

    pos = 0;
    text[0] = '\0';
    for (index = 0; index < list->count && pos < sizeof text; index++) {
        row = &list->rows[index];
        if (!row->name)
            pos += (size_t)snprintf(text + pos, sizeof text - pos, "%s[%s]\n",
                                    pos ? "\n" : "", row->section);
        else if (copyable(row))
            pos += (size_t)snprintf(text + pos, sizeof text - pos, "%s=%s\n", row->name,
                                    row->value);
    }
    igSetClipboardText(text);
}

static void row_menu(const vmx_rows *list, const vmx_row *row)
{
    char line[160];

    if (!igBeginPopupContextItem("ctx", ImGuiPopupFlags_MouseButtonRight))
        return;
    if (igMenuItem_Bool("Copy value", "Ctrl+C", false, copyable(row)))
        igSetClipboardText(row->value);
    if (igMenuItem_Bool("Copy name=value", NULL, false, copyable(row))) {
        snprintf(line, sizeof line, "%s=%s", row->name, row->value);
        igSetClipboardText(line);
    }
    if (igMenuItem_Bool("Copy shown text", NULL, false, row->text[0] != '\0'))
        igSetClipboardText(row->text);
    igSeparator();
    if (igMenuItem_Bool("Copy all", NULL, false, true))
        copy_all(list);
    igEndPopup();
}

static void draw_rows(cpu_view *view, const vmx_rows *list)
{
    const vmx_row  *row;
    ImGuiTableFlags flags;
    int             index;

    flags = ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingFixedFit | ImGuiTableFlags_ScrollY;
    if (!igBeginTable("vmx", 2, flags, v2(0, 0), 0))
        return;
    igTableSetupColumn("Field", ImGuiTableColumnFlags_WidthFixed, 0, 0);
    igTableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch, 0, 0);
    for (index = 0; index < list->count; index++) {
        row = &list->rows[index];
        igTableNextRow(0, 0);
        igTableSetColumnIndex(0);
        if (!row->name) {
            igSeparatorText(row->section);
            igTableSetColumnIndex(1);
            igSeparatorText("");
            continue;
        }
        igPushID_Int(index);
        if (igSelectable_Bool("##sel", view->vmx_sel == index + 1,
                              ImGuiSelectableFlags_SpanAllColumns, v2(0, 0)))
            view->vmx_sel = index + 1;
        if (igIsItemHovered(0) && igIsMouseClicked_Bool(ImGuiMouseButton_Right, false))
            view->vmx_sel = index + 1;
        row_menu(list, row);
        igPopID();
        igSameLine(0, 0);
        text_col(COL_HEADER, row->name);
        igTableSetColumnIndex(1);
        if (row->color)
            text_col(row->color, row->text);
        else
            igTextUnformatted(row->text, NULL);
    }
    igEndTable();
}

void pane_vmx(app_state *app, cpu_view *view)
{
    const em_hello_rep *target;
    vmx_rows            list;

    if (!app->show_vmx || !app->dbg)
        return;
    target = dbg_target(app->dbg);
    if (!target || !(target->regblocks & EM_RB_BIT(EM_RB_X86_VMX)))
        return;
    if (!pane_begin(app, view, WIN_VMX, PANE_VMX, &app->show_vmx)) {
        igEnd();
        return;
    }
    if (view_unavailable(app, view)) {
        igEnd();
        return;
    }
    if (!view->vmx_known) {
        igTextDisabled("Cannot read the VMX state of CPU %u.", view->cpu);
        igEnd();
        return;
    }

    memset(&list, 0, sizeof list);
    collect_state(view, &list);
    collect_guest(view, &list);
    collect_host(view, &list);
    collect_exit(view, &list);
    draw_rows(view, &list);

    /* Ctrl+C copies the selected row's value. */
    if (view->vmx_sel > 0 && view->vmx_sel <= list.count &&
        copyable(&list.rows[view->vmx_sel - 1]) &&
        igIsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows) &&
        igIsKeyChordPressed_Nil(ImGuiMod_Ctrl | ImGuiKey_C))
        igSetClipboardText(list.rows[view->vmx_sel - 1].value);
    igEnd();
}
