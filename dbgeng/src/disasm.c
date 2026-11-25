#include "disasm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <Zydis/Zydis.h>

#include "dbg.h"

#define EPILOG_MAX_INSNS 16u
#define BACK_EXACT_MAX   4096u
#define BACK_GUESS_MAX   1024u
#define BACK_GUESS_BYTES 8u
#define BACK_GUESS_EXTRA 32u
#define BACK_PAGE_MASK   0xfffu

static void zydis_mode(IN dbg_cpu_mode mode, OUT ZydisMachineMode *machine_mode,
                       OUT ZydisStackWidth *stack_width)
{
    switch (mode) {
        case DBG_MODE_REAL16:
            *machine_mode = ZYDIS_MACHINE_MODE_REAL_16;
            *stack_width = ZYDIS_STACK_WIDTH_16;
            return;
        case DBG_MODE_PROT16:
            *machine_mode = ZYDIS_MACHINE_MODE_LEGACY_16;
            *stack_width = ZYDIS_STACK_WIDTH_16;
            return;
        case DBG_MODE_PROT32:
            *machine_mode = ZYDIS_MACHINE_MODE_LEGACY_32;
            *stack_width = ZYDIS_STACK_WIDTH_32;
            return;
        case DBG_MODE_LONG64:
            break;
    }
    *machine_mode = ZYDIS_MACHINE_MODE_LONG_64;
    *stack_width = ZYDIS_STACK_WIDTH_64;
}

bool disasm_decode(IN dbg_cpu_mode mode, IN uint64_t addr, IN const uint8_t *buf, IN uint32_t len,
                   OUT dbg_insn *decoded, OPT_OUT bool *step_over)
{
    ZydisDecoder            decoder;
    ZydisFormatter          formatter;
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand     operands[ZYDIS_MAX_OPERAND_COUNT];
    ZydisMachineMode        machine_mode;
    ZydisStackWidth         stack_width;
    ZyanU64                 target;
    bool                    over;

    over = false;
    memset(decoded, 0, sizeof *decoded);
    decoded->addr = addr;
    if (step_over)
        *step_over = false;
    if (!len)
        return false;

    zydis_mode(mode, &machine_mode, &stack_width);
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, machine_mode, stack_width)) ||
        !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, buf, len, &insn, operands))) {
        decoded->len = 1;
        decoded->bytes[0] = buf[0];
        snprintf(decoded->text, sizeof decoded->text, "db %02xh", buf[0]);
        return false;
    }

    decoded->valid = true;
    decoded->len = insn.length;
    memcpy(decoded->bytes, buf, insn.length);
    ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisFormatterFormatInstruction(&formatter, &insn, operands, insn.operand_count_visible,
                                    decoded->text, sizeof decoded->text, addr, ZYAN_NULL);

    switch (insn.meta.category) {
        case ZYDIS_CATEGORY_CALL:
            decoded->flow = DBG_FLOW_CALL;
            over = true;
            break;
        case ZYDIS_CATEGORY_COND_BR:
            decoded->flow = DBG_FLOW_JCC;
            break;
        case ZYDIS_CATEGORY_UNCOND_BR:
            decoded->flow = DBG_FLOW_JMP;
            break;
        case ZYDIS_CATEGORY_RET:
            decoded->flow = DBG_FLOW_RET;
            break;
        case ZYDIS_CATEGORY_INTERRUPT:
            decoded->flow = DBG_FLOW_INT;
            over = true;
            break;
        case ZYDIS_CATEGORY_SYSCALL:
            decoded->flow = DBG_FLOW_SYSCALL;
            over = true;
            break;
        default:
            decoded->flow = DBG_FLOW_NONE;
            break;
    }
    if (insn.attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE))
        over = true;

    if ((decoded->flow == DBG_FLOW_CALL || decoded->flow == DBG_FLOW_JMP ||
         decoded->flow == DBG_FLOW_JCC) &&
        insn.operand_count_visible > 0 && operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
        operands[0].imm.is_relative &&
        ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &operands[0], addr, &target))) {
        decoded->target = target;
        decoded->has_target = true;
    }
    if (step_over)
        *step_over = over;
    return true;
}

static void mark_bytes(OUT uint8_t *wildcard, IN uint32_t position, IN uint8_t offset,
                       IN uint8_t bits, IN uint8_t length)
{
    uint32_t index;

    for (index = 0; index < bits / 8u && offset + index < length; index++)
        wildcard[position + offset + index] = 1;
}

static bool address_displacement(IN const ZydisDecodedInstruction *insn,
                                 IN const ZydisDecodedOperand *operands, IN bool wide)
{
    uint32_t index;

    if (insn->raw.disp.size < 32)
        return false;
    if (!wide)
        return true;
    for (index = 0; index < insn->operand_count; index++) {
        if (operands[index].type != ZYDIS_OPERAND_TYPE_MEMORY)
            continue;
        if (operands[index].mem.base == ZYDIS_REGISTER_NONE ||
            operands[index].mem.base == ZYDIS_REGISTER_RIP ||
            operands[index].mem.base == ZYDIS_REGISTER_EIP)
            return true;
    }
    return false;
}

uint32_t disasm_address_mask(IN dbg_cpu_mode mode, IN const uint8_t *buf, IN uint32_t len,
                             OUT uint8_t *wildcard, OUT uint8_t *starts)
{
    ZydisDecoder            decoder;
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand     operands[ZYDIS_MAX_OPERAND_COUNT];
    ZydisMachineMode        machine_mode;
    ZydisStackWidth         stack_width;
    uint32_t                position;
    uint32_t                imm_index;
    bool                    wide;

    position = 0;
    memset(wildcard, 0, len);
    memset(starts, 0, len);
    wide = mode == DBG_MODE_LONG64;
    zydis_mode(mode, &machine_mode, &stack_width);
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, machine_mode, stack_width)))
        return 0;
    while (position < len) {
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, buf + position, len - position, &insn,
                                                 operands)))
            break;
        starts[position] = 1;
        if (address_displacement(&insn, operands, wide))
            mark_bytes(wildcard, position, insn.raw.disp.offset, insn.raw.disp.size, insn.length);
        for (imm_index = 0; imm_index < 2; imm_index++)
            if (insn.raw.imm[imm_index].size >= 32)
                mark_bytes(wildcard, position, insn.raw.imm[imm_index].offset,
                           insn.raw.imm[imm_index].size, insn.length);
        position += insn.length;
    }
    return position;
}

static bool is_rsp_operand(IN const ZydisDecodedOperand *operand)
{
    return operand->type == ZYDIS_OPERAND_TYPE_REGISTER && operand->reg.value == ZYDIS_REGISTER_RSP;
}

bool disasm_epilog(IN const uint8_t *code, IN uint32_t len, OUT epilog_info *epilog)
{
    ZydisDecoder            decoder;
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand     operands[ZYDIS_MAX_OPERAND_COUNT];
    uint32_t                position;
    uint32_t                count;
    int64_t                 total;

    position = 0;
    total = 0;
    memset(epilog, 0, sizeof *epilog);
    epilog->base = "rsp";
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
        return false;
    for (count = 0; count < EPILOG_MAX_INSNS && position < len; count++) {
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, code + position, len - position, &insn,
                                                 operands)))
            return false;
        if (count == 0 && insn.mnemonic == ZYDIS_MNEMONIC_ADD && is_rsp_operand(&operands[0]) &&
            operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            total += operands[1].imm.value.s;
        } else if (count == 0 && insn.mnemonic == ZYDIS_MNEMONIC_LEA &&
                   is_rsp_operand(&operands[0]) &&
                   operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                   operands[1].mem.index == ZYDIS_REGISTER_NONE &&
                   operands[1].mem.base != ZYDIS_REGISTER_NONE &&
                   operands[1].mem.base != ZYDIS_REGISTER_RIP) {
            epilog->base = ZydisRegisterGetString(operands[1].mem.base);
            total = operands[1].mem.disp.value;
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_POP &&
                   operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   operands[0].size == 64) {
            if (epilog->pop_count < EPILOG_MAX_POPS) {
                epilog->pops[epilog->pop_count] = ZydisRegisterGetString(operands[0].reg.value);
                epilog->pop_offsets[epilog->pop_count] = total;
                epilog->pop_count++;
            }
            total += 8;
        } else if (insn.mnemonic == ZYDIS_MNEMONIC_RET ||
                   (count > 0 && insn.mnemonic == ZYDIS_MNEMONIC_JMP)) {
            epilog->caller_sp_offset = total + 8;
            return epilog->base != NULL;
        } else {
            return false;
        }
        position += insn.length;
    }
    return false;
}

uint8_t disasm_home_spills(IN const uint8_t *code, IN uint32_t len, IN uint32_t executed)
{
    static const ZydisRegister args[DISASM_HOME_SLOTS] = {
        ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9,
    };
    ZydisDecoder            decoder;
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand     operands[ZYDIS_MAX_OPERAND_COUNT];
    uint32_t                position;
    uint32_t                index;
    uint8_t                 spilled;

    position = 0;
    spilled = 0;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
        return 0;
    while (position < len) {
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, code + position, len - position, &insn,
                                                 operands)))
            break;
        if (insn.mnemonic != ZYDIS_MNEMONIC_MOV ||
            operands[0].type != ZYDIS_OPERAND_TYPE_MEMORY ||
            operands[0].mem.base != ZYDIS_REGISTER_RSP ||
            operands[0].mem.index != ZYDIS_REGISTER_NONE ||
            operands[1].type != ZYDIS_OPERAND_TYPE_REGISTER)
            break;
        for (index = 0; index < DISASM_HOME_SLOTS; index++)
            if (operands[1].reg.value == args[index] &&
                operands[0].mem.disp.value == (int64_t)(index + 1) * 8)
                break;
        if (index == DISASM_HOME_SLOTS)
            break;
        position += insn.length;
        if (position <= executed)
            spilled |= (uint8_t)(1u << index);
    }
    return spilled;
}

dbg_status dbg_disasm(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT dbg_insn *insns, IN uint32_t max,
                      OUT uint32_t *count)
{
    uint8_t   *buf;
    uint32_t   size;
    uint32_t   done;
    uint32_t   pos;
    uint32_t   decoded;
    bool       valid;
    dbg_status status;

    done = 0;
    pos = 0;
    decoded = 0;
    *count = 0;
    if (max == 0)
        return DBG_OK;
    if (max > 4096)
        return DBG_E_BADARG;
    size = max * 15 + 15;
    buf = malloc(size);
    if (!buf)
        return DBG_E_NOMEM;

    status = dbg_read_mem(dbg, EM_SPACE_VIRT, addr, buf, size, &done);
    if (done == 0) {
        free(buf);
        return status == DBG_OK ? DBG_E_FAULT : status;
    }
    while (decoded < max && pos < done) {
        valid = disasm_decode(dbg_get_cpu_mode(dbg), addr + pos, buf + pos, done - pos,
                              &insns[decoded], NULL);
        if (!valid && done < size && done - pos < 15)
            break;
        pos += insns[decoded].len;
        decoded++;
    }
    free(buf);
    *count = decoded;
    return DBG_OK;
}

static bool code_start_before(IN OUT dbg_ctx *dbg, IN uint64_t end, OUT uint64_t *start)
{
    sym_line_info line_info;
    uint64_t      candidate;

    if (!end)
        return false;
    candidate = sym_func_start(dbg, end - 1);
    if (candidate && candidate < end && end - candidate <= BACK_EXACT_MAX) {
        *start = candidate;
        return true;
    }
    if (unwind_function_start(dbg, end - 1, &candidate) && candidate < end &&
        end - candidate <= BACK_EXACT_MAX) {
        *start = candidate;
        return true;
    }
    if (sym_line_at(dbg, end - 1, &line_info) && line_info.start < end &&
        end - line_info.start <= BACK_EXACT_MAX) {
        *start = line_info.start;
        return true;
    }
    return false;
}

static uint32_t walk_starts(IN const ZydisDecoder *decoder, IN const uint8_t *buf, IN uint32_t len,
                            IN uint32_t from, OUT uint32_t *offsets, IN uint32_t cap,
                            OUT bool *landed)
{
    ZydisDecodedInstruction insn;
    uint32_t                position;
    uint32_t                found;

    position = from;
    found = 0;
    *landed = false;
    while (position < len) {
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(decoder, ZYAN_NULL, buf + position,
                                                        len - position, &insn)))
            return found;
        offsets[found % cap] = position;
        found++;
        position += insn.length;
    }
    *landed = position == len;
    return found;
}

static uint32_t walk_lengths(IN const uint8_t *lengths, IN uint32_t len, IN uint32_t from,
                             OPT_OUT uint32_t *votes, OPT_IN const uint32_t *scores,
                             OUT uint64_t *score, OUT bool *landed)
{
    uint32_t position;
    uint32_t found;

    position = from;
    found = 0;
    *score = 0;
    while (position < len && lengths[position]) {
        if (votes)
            votes[position]++;
        if (scores)
            *score += scores[position];
        found++;
        position += lengths[position];
    }
    *landed = position == len;
    return found;
}

static bool guess_starts(IN const ZydisDecoder *decoder, IN const uint8_t *buf, IN uint32_t len,
                         OUT uint32_t *offsets, IN uint32_t cap, OUT uint32_t *found)
{
    ZydisDecodedInstruction insn;
    uint8_t                 lengths[BACK_GUESS_MAX];
    uint32_t                votes[BACK_GUESS_MAX];
    uint64_t                score;
    uint64_t                best_score;
    uint32_t                best;
    uint32_t                from;
    bool                    landed;
    bool                    have;

    have = false;
    best = 0;
    best_score = 0;
    memset(votes, 0, len * sizeof *votes);
    for (from = 0; from < len; from++)
        lengths[from] = ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(decoder, ZYAN_NULL, buf + from,
                                                                   len - from, &insn))
                            ? insn.length : 0;
    for (from = 0; from < len; from++)
        if (walk_lengths(lengths, len, from, NULL, NULL, &score, &landed) && landed)
            walk_lengths(lengths, len, from, votes, NULL, &score, &landed);
    for (from = 0; from < len; from++) {
        if (!walk_lengths(lengths, len, from, NULL, votes, &score, &landed) || !landed)
            continue;
        if (!have || score > best_score) {
            best = from;
            best_score = score;
            have = true;
        }
    }
    if (!have)
        return false;
    *found = 0;
    for (from = best; from < len; from += lengths[from])
        offsets[(*found)++ % cap] = from;
    return true;
}

static uint32_t keep_last(IN uint64_t base, IN const uint32_t *offsets, IN uint32_t found,
                          IN uint32_t cap, IN uint32_t room, OUT uint64_t *starts_end)
{
    uint32_t take;
    uint32_t index;

    take = found < room ? found : room;
    for (index = 0; index < take; index++)
        *(starts_end - 1 - index) = base + offsets[(found - 1 - index) % cap];
    return take;
}

static bool read_back(IN OUT dbg_ctx *dbg, IN uint64_t end, IN OUT uint32_t *span,
                      OUT uint8_t *buf)
{
    uint32_t done;

    done = 0;
    dbg_read_mem(dbg, EM_SPACE_VIRT, end - *span, buf, *span, &done);
    if (done == *span)
        return true;
    *span = (uint32_t)(end & BACK_PAGE_MASK);
    if (!*span)
        return false;
    done = 0;
    dbg_read_mem(dbg, EM_SPACE_VIRT, end - *span, buf, *span, &done);
    return done == *span;
}

dbg_status dbg_disasm_back(IN OUT dbg_ctx *dbg, IN uint64_t addr, OUT dbg_insn *insns,
                           IN uint32_t max, OUT uint32_t *count, OPT_OUT bool *exact)
{
    ZydisDecoder     decoder;
    ZydisMachineMode machine_mode;
    ZydisStackWidth  stack_width;
    dbg_cpu_mode     mode;
    uint64_t        *starts;
    uint32_t        *offsets;
    uint8_t         *buf;
    uint64_t         end;
    uint64_t         start;
    uint64_t         first;
    uint32_t         span;
    uint32_t         done;
    uint32_t         found;
    uint32_t         have;
    uint32_t         index;
    bool             landed;
    bool             guessed;
    dbg_status       status;

    *count = 0;
    if (exact)
        *exact = true;
    if (max == 0)
        return DBG_OK;
    if (max > 4096)
        return DBG_E_BADARG;
    mode = dbg_get_cpu_mode(dbg);
    zydis_mode(mode, &machine_mode, &stack_width);
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, machine_mode, stack_width)))
        return DBG_E_BADARG;
    starts = malloc(max * sizeof *starts);
    offsets = malloc(max * sizeof *offsets);
    buf = malloc(BACK_EXACT_MAX > max * 15 ? BACK_EXACT_MAX : max * 15);
    if (!starts || !offsets || !buf) {
        free(starts);
        free(offsets);
        free(buf);
        return DBG_E_NOMEM;
    }

    have = 0;
    end = addr;
    guessed = false;
    while (have < max && end && !guessed) {
        if (code_start_before(dbg, end, &start)) {
            span = (uint32_t)(end - start);
            done = 0;
            dbg_read_mem(dbg, EM_SPACE_VIRT, start, buf, span, &done);
            if (done == span) {
                found = walk_starts(&decoder, buf, span, 0, offsets, max, &landed);
                if (landed && found) {
                    have += keep_last(start, offsets, found, max, max - have,
                                      starts + max - have);
                    end = start;
                    continue;
                }
            }
        }
        span = (max - have) * BACK_GUESS_BYTES + BACK_GUESS_EXTRA;
        if (span > BACK_GUESS_MAX)
            span = BACK_GUESS_MAX;
        if (span > end)
            span = (uint32_t)end;
        if (!read_back(dbg, end, &span, buf) ||
            !guess_starts(&decoder, buf, span, offsets, max, &found) || !found)
            break;
        have += keep_last(end - span, offsets, found, max, max - have, starts + max - have);
        guessed = true;
    }

    status = DBG_OK;
    if (have) {
        first = starts[max - have];
        done = 0;
        status = dbg_read_mem(dbg, EM_SPACE_VIRT, first, buf, (uint32_t)(addr - first), &done);
        if (done == addr - first) {
            for (index = 0; index < have; index++) {
                start = starts[max - have + index];
                disasm_decode(mode, start, buf + (start - first), (uint32_t)(addr - start),
                              &insns[index], NULL);
            }
            *count = have;
            status = DBG_OK;
        } else if (status == DBG_OK) {
            status = DBG_E_FAULT;
        }
    }
    if (exact)
        *exact = !guessed;
    free(starts);
    free(offsets);
    free(buf);
    return status;
}
