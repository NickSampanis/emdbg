"""Export Hex-Rays pseudocode, line numbers, types and variables for emdbg.

Run from IDA (File > Script file...). For CpuDxe.dll it writes CpuDxe.c and
CpuDxe.ids next to the input executable (next to the IDB if the executable is no
longer there).

.ids version 2, little endian, packed. The layout is shared with the PDB and ELF
loaders in dbgeng, so it describes symbols generically.

    header     char magic[4] = "EIDS", u32 version = 2, u32 section_count,
               u32 reserved, u64 module_size
    directory  section_count x { char tag[4], u32 entry_size, u64 offset, u64 size }

Every section is an array of fixed-size records; entry_size lets later versions
append fields. Unknown tags are skipped. Names are offsets into STRS (0 = "").
Addresses are RVAs (offsets from the image base). Type index 0 means "unknown".

    STRS  NUL-terminated strings
    FILE  u32 path
    FUNC  u64 start, u64 end, u32 name, u32 type, u32 first_var, u32 var_count,
          u32 first_cfa, u32 cfa_count
    LINE  u64 start, u64 end, u32 line, u32 file           [start, end), 1-based line
    TYPE  u8 kind, u8 flags, u16 call_conv, u32 size, u32 name, u32 target, u32 count,
          u32 first_member, u32 member_count
          call_conv (functions only): 0 unknown, 1 cdecl, 2 stdcall, 3 fastcall,
          4 thiscall, 5 Microsoft x64, 6 System V x64, 7 custom (__usercall and the
          like: only the parameters' entry locations describe it)
    MEMB  u32 name, u32 type, u64 offset, u16 bit_offset, u16 bit_size, u32 entry_loc
          A function type's members are its parameters, offset is the parameter index.
          entry_loc (parameters only): 1 + the index of the LOC record holding the
          parameter at the function's first instruction, 0 = unknown. A stack
          parameter is CFA-relative: the CFA is the stack pointer before the call.
    ENUM  u32 name, u32 reserved, i64 value
    VAR   u32 name, u32 type, u32 flags, u32 first_loc, u32 loc_count, u32 reserved,
          u64 scope_start, u64 scope_end                  scope 0,0 = whole function
    GVAR  same as VAR, for globals
    LOC   u8 kind, u8 reserved, u16 reserved, u32 reg, i64 offset, u64 start, u64 end
    CFA   u64 start, u32 reg, u32 reserved, i64 offset    CFA = reg + offset from start on,
          until the rule with the next higher start (this script writes them sorted)
    SPAN  u64 start, u64 end                              ELF only: the executable sections.
          The load address is then the ELF load bias and the module covers
          [bias + start, bias + end), like an ELF loaded directly. Without SPAN
          the module covers [base, base + module_size).
    IDNT  u8 format, u8 id_len, u16 reserved, u32 age, u64 fingerprint, u8 id[32]
          One record naming the image the symbols were made from, so the debugger
          can match the .ids to an image in memory whatever the file is called.
          format: 1 PE, 2 TE, 3 ELF. fingerprint: FNV-1a over the entry point and
          section table (PE, TE) or the ELF and program headers, the same hash
          dbgeng computes from the header in memory. id: the CodeView RSDS GUID
          (PE, age is the RSDS age) or the GNU build-id (ELF). Absent when the
          header could not be read.

The CFA (canonical frame address) is the stack pointer before the call that
entered the function, the same as in DWARF call frame information.
"""

import hashlib
import os
import re
import struct
import sys

import ida_bytes
import ida_frame
import ida_funcs
import ida_hexrays
import ida_ida
import ida_idp
import ida_lines
import ida_nalt
import ida_segment
import ida_typeinf
import idaapi
import idautils
import idc

IDS_MAGIC = b"EIDS"
IDS_VERSION = 2

T_NONE, T_VOID, T_BOOL, T_INT, T_UINT, T_FLOAT, T_POINTER, T_ARRAY, T_STRUCT, T_UNION, \
    T_ENUM, T_FUNCTION, T_TYPEDEF = range(13)
TF_CONST, TF_VOLATILE, TF_CHAR, TF_FORWARD, TF_VARARGS = 1, 2, 4, 8, 16

V_PARAM, V_LOCAL, V_GLOBAL, V_STATIC = 1, 2, 4, 8

L_NONE, L_ABSOLUTE, L_CFA, L_REG_RELATIVE, L_REGISTER, L_VALUE = range(6)

CC_UNKNOWN, CC_CDECL, CC_STDCALL, CC_FASTCALL, CC_THISCALL, CC_MS_X64, CC_SYSV_X64, \
    CC_CUSTOM = range(8)

IDA_CC_CUSTOM = (ida_typeinf.CM_CC_SPECIAL, ida_typeinf.CM_CC_SPECIALE,
                 ida_typeinf.CM_CC_SPECIALP)
IDA_CC_32 = {
    ida_typeinf.CM_CC_CDECL: CC_CDECL,
    ida_typeinf.CM_CC_ELLIPSIS: CC_CDECL,
    ida_typeinf.CM_CC_STDCALL: CC_STDCALL,
    ida_typeinf.CM_CC_FASTCALL: CC_FASTCALL,
    ida_typeinf.CM_CC_THISCALL: CC_THISCALL,
}
MS_X64_ARGS = ("rcx", "rdx", "r8", "r9")
SYSV_X64_ARGS = ("rdi", "rsi")

RECORDS = {
    b"FILE": "<I",
    b"FUNC": "<QQIIIIII",
    b"LINE": "<QQII",
    b"TYPE": "<BBHIIIIII",
    b"MEMB": "<IIQHHI",
    b"ENUM": "<IIq",
    b"VAR ": "<IIIIIIQQ",
    b"GVAR": "<IIIIIIQQ",
    b"LOC ": "<BBHIqQQ",
    b"CFA ": "<QIIq",
    b"SPAN": "<QQ",
    b"IDNT": "<BBHIQ32s",
}

U64_MASK = (1 << 64) - 1

IMAGE_PE, IMAGE_TE, IMAGE_ELF = 1, 2, 3
HEADER_READ = 0x1000
ID_SIZE = 32
FNV_OFFSET = 0xcbf29ce484222325
FNV_PRIME = 0x100000001b3


def fit_record(layout, record):
    """64-bit fields as two's complement: IDA hands some signed values (sval_t, e.g.
    stack offsets) back as unsigned, and an address below the base is negative."""
    fitted = []
    for code, value in zip(re.findall(r"\d*[A-Za-z]", layout), record):
        if code in "qQ":
            value &= U64_MASK
            if code == "q" and value >= 1 << 63:
                value -= 1 << 64
        fitted.append(value)
    return fitted


def line_of_address(cfunc, address):
    item = cfunc.body.find_closest_addr(address)
    if item is None:
        return None
    y_holder = idaapi.int_pointer()
    if not cfunc.find_item_coords(item, None, y_holder):
        return None
    return y_holder.value()


def decompile(func_ea):
    try:
        return ida_hexrays.decompile(func_ea)
    except ida_hexrays.DecompilationFailure:
        return None


def code_span(base):
    """ELF only: [start, end) of the executable segments, the range dbgeng gives an ELF
    it loads directly. A linked ELF gets image base 0, so module_size runs to the
    highest address and cannot place the module."""
    if ida_ida.inf_get_filetype() != ida_ida.f_ELF:
        return []
    start, end = None, None
    for segment_ea in idautils.Segments():
        segment = ida_segment.getseg(segment_ea)
        executable = segment.perm & ida_segment.SEGPERM_EXEC if segment.perm else \
            segment.type == ida_segment.SEG_CODE
        if not executable:
            continue
        start = segment.start_ea if start is None else min(start, segment.start_ea)
        end = segment.end_ea if end is None else max(end, segment.end_ea)
    if start is None:
        return []
    return [(start - base, end - base)]


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def fnv(hash_value, data):
    for byte in bytearray(data):
        hash_value = ((hash_value ^ byte) * FNV_PRIME) & U64_MASK
    return hash_value


def align4(value):
    return (value + 3) & ~3


class FileImage:
    def __init__(self, data):
        self.data = data

    def header(self):
        return self.data[:HEADER_READ]

    def read(self, rva, file_offset, size):
        if file_offset is None:
            return b""
        return self.data[file_offset:file_offset + size]


class DatabaseImage:
    def __init__(self, base):
        self.base = base

    def header(self):
        if not ida_bytes.is_loaded(self.base):
            return b""
        return ida_bytes.get_bytes(self.base, HEADER_READ) or b""

    def read(self, rva, file_offset, size):
        if not ida_bytes.is_loaded(self.base + rva):
            return b""
        return ida_bytes.get_bytes(self.base + rva, size) or b""


def input_file_image():
    path = ida_nalt.get_input_file_path()
    if not path or not os.path.isfile(path):
        return None
    with open(path, "rb") as image_file:
        data = image_file.read()
    expected = None
    if hasattr(ida_nalt, "retrieve_input_file_sha256"):
        expected = ida_nalt.retrieve_input_file_sha256()
        actual = hashlib.sha256(data).digest()
    if not expected:
        expected = ida_nalt.retrieve_input_file_md5()
        actual = hashlib.md5(data).digest()
    if expected and bytes(expected) != actual:
        print("%s changed since the database was made, reading the header from the database"
              % path)
        return None
    return FileImage(data)


def codeview_id(image, entries):
    for position in range(0, len(entries) - 27, 28):
        if u32(entries, position + 12) != 2:
            continue
        size = u32(entries, position + 16)
        record = image.read(u32(entries, position + 20), u32(entries, position + 24), size)
        if len(record) >= 24 and record[:4] == b"RSDS":
            return bytes(record[4:20]), u32(record, 20)
        break
    return b"", 0


def pe_file_offset(header, section_table, section_count, rva):
    for index in range(section_count):
        virtual_size, address, raw_size, raw_offset = struct.unpack_from(
            "<IIII", header, section_table + index * 40 + 8)
        if address <= rva < address + max(virtual_size, raw_size) and rva - address < raw_size:
            return raw_offset + rva - address
    return None


def pe_identity(image, header):
    if len(header) < 0x40 or header[:2] != b"MZ":
        return None
    pe_offset = u32(header, 0x3c)
    if pe_offset > len(header) - 24 or header[pe_offset:pe_offset + 4] != b"PE\0\0":
        return None
    section_count = u16(header, pe_offset + 6)
    optional_size = u16(header, pe_offset + 20)
    optional = pe_offset + 24
    section_table = optional + optional_size
    if optional_size < 96 or section_table > len(header) or \
            section_count * 40 > len(header) - section_table:
        return None
    magic = u16(header, optional)
    if magic == 0x10b:
        count_at, directory_at = 92, 96
    elif magic == 0x20b:
        count_at, directory_at = 108, 112
    else:
        return None
    if not u32(header, optional + 56):
        return None
    fingerprint = fnv(fnv(FNV_OFFSET, header[optional + 16:optional + 20]),
                      header[section_table:section_table + section_count * 40])
    guid, age = b"", 0
    if optional_size >= directory_at + 7 * 8 and u32(header, optional + count_at) > 6:
        debug_rva = u32(header, optional + directory_at + 48)
        debug_size = u32(header, optional + directory_at + 52)
        if debug_rva and debug_size:
            entries = image.read(debug_rva,
                                 pe_file_offset(header, section_table, section_count, debug_rva),
                                 debug_size)
            guid, age = codeview_id(image, entries)
    return IMAGE_PE, fingerprint, guid, age


def te_identity(image, header):
    if len(header) < 40 or header[:2] != b"VZ":
        return None
    section_count = header[4]
    stripped = u16(header, 6)
    if section_count == 0 or section_count > 32 or stripped < 40 or \
            40 + section_count * 40 > len(header):
        return None
    base_delta = stripped - 40
    end = max(u32(header, 40 + index * 40 + 12) + u32(header, 40 + index * 40 + 8)
              for index in range(section_count))
    if end <= base_delta:
        return None
    fingerprint = fnv(fnv(FNV_OFFSET, header[8:12]), header[40:40 + section_count * 40])
    guid, age = b"", 0
    debug_rva = u32(header, 32)
    debug_size = u32(header, 36)
    if debug_rva > base_delta and debug_size:
        guid, age = codeview_id(image, image.read(debug_rva, debug_rva - base_delta, debug_size))
    return IMAGE_TE, fingerprint, guid, age


def gnu_build_id(notes):
    position = 0
    while position + 12 <= len(notes):
        name_size, desc_size, kind = struct.unpack_from("<III", notes, position)
        name_at = position + 12
        desc_at = name_at + align4(name_size)
        following = desc_at + align4(desc_size)
        if following > len(notes):
            break
        if kind == 3 and name_size == 4 and notes[name_at:name_at + 4] == b"GNU\0":
            return bytes(notes[desc_at:desc_at + desc_size])
        position = following
    return b""


def elf_identity(image, header):
    if len(header) < 52 or header[:4] != b"\x7fELF" or header[5] != 1 or header[4] not in (1, 2):
        return None
    wide = header[4] == 2
    if u16(header, 16) not in (2, 3) or (wide and len(header) < 64):
        return None
    program_offset = u64(header, 32) if wide else u32(header, 28)
    header_size, entry_size, count = struct.unpack_from("<HHH", header, 52 if wide else 40)
    if entry_size < (56 if wide else 32) or count == 0 or header_size > len(header) or \
            program_offset > len(header) or count * entry_size > len(header) - program_offset:
        return None
    first_vaddr, first_offset, end = None, None, 0
    notes = []
    for index in range(count):
        entry = program_offset + index * entry_size
        kind = u32(header, entry)
        if wide:
            offset, vaddr, _, file_size, memory_size = struct.unpack_from("<QQQQQ", header,
                                                                          entry + 8)
        else:
            offset, vaddr, _, file_size, memory_size = struct.unpack_from("<IIIII", header,
                                                                          entry + 4)
        if kind == 1:
            if first_vaddr is None or vaddr < first_vaddr:
                first_vaddr, first_offset = vaddr, offset
            end = max(end, vaddr + memory_size)
        elif kind == 4 and len(notes) < 4:
            notes.append((vaddr, offset, file_size))
    if first_vaddr is None or first_offset != 0 or end <= first_vaddr:
        return None
    fingerprint = fnv(fnv(FNV_OFFSET, header[:header_size]),
                      header[program_offset:program_offset + count * entry_size])
    build_id = b""
    for vaddr, offset, size in notes:
        build_id = gnu_build_id(image.read(vaddr - first_vaddr, offset, size))
        if build_id:
            break
    return IMAGE_ELF, fingerprint, build_id, 0


def image_identity(base):
    for image in (input_file_image(), DatabaseImage(base)):
        if image is None:
            continue
        header = image.header()
        for parse in (pe_identity, te_identity, elf_identity):
            identity = parse(image, header)
            if identity:
                image_format, fingerprint, image_id, age = identity
                image_id = image_id[:ID_SIZE]
                return [(image_format, len(image_id), 0, age, fingerprint, image_id)]
    return []


def output_directory():
    input_path = ida_nalt.get_input_file_path()
    if input_path and os.path.isfile(input_path):
        return os.path.dirname(os.path.abspath(input_path))
    return os.path.dirname(os.path.abspath(idaapi.get_path(idaapi.PATH_TYPE_IDB)))


def module_name_of_input():
    """CpuDxe.dll -> CpuDxe, so the debugger finds CpuDxe.ids next to CpuDxe.dll."""
    name = ida_nalt.get_root_filename()
    if not name:
        name = os.path.basename(idaapi.get_path(idaapi.PATH_TYPE_IDB))
        for extension in (".i64", ".idb"):
            if name.lower().endswith(extension):
                name = name[:-len(extension)]
    return os.path.splitext(name)[0] or name


def address_lines(cfunc, func_ea, first_line, base):
    records = []
    current_line = None
    start = 0
    end = 0
    for address in idautils.FuncItems(func_ea):
        line = line_of_address(cfunc, address)
        if line is None:
            continue
        if line != current_line:
            if current_line is not None:
                records.append((start - base, end - base, first_line + current_line, 0))
            current_line = line
            start = address
        end = idc.get_item_end(address)
    if current_line is not None:
        records.append((start - base, end - base, first_line + current_line, 0))
    return records


class Symbols:
    def __init__(self, base, wide):
        self.base = base
        self.wide = wide
        self.pointer_size = 8 if wide else 4
        self.sp_name = "rsp" if wide else "esp"
        self.strings = bytearray(b"\0")
        self.string_index = {"": 0}
        self.sections = {tag: [] for tag in RECORDS}
        self.sections[b"TYPE"].append((T_NONE, 0, 0, 0, 0, 0, 0, 0, 0))
        self.type_index = {}

    def string(self, text):
        text = text or ""
        if text not in self.string_index:
            self.string_index[text] = len(self.strings)
            self.strings += text.encode("utf-8", "replace") + b"\0"
        return self.string_index[text]

    # --- types --------------------------------------------------------------------

    def basic_type(self, kind, size, name, flags=0):
        key = ("basic", kind, size, name, flags)
        if key not in self.type_index:
            self.type_index[key] = len(self.sections[b"TYPE"])
            self.sections[b"TYPE"].append((kind, flags, 0, size, self.string(name), 0, 0, 0, 0))
        return self.type_index[key]

    def type_id(self, tif):
        if tif is None or tif.empty():
            return 0
        key = (tif.dstr(), tif.get_size())
        if key in self.type_index:
            return self.type_index[key]
        index = len(self.sections[b"TYPE"])
        self.type_index[key] = index
        self.sections[b"TYPE"].append(None)
        self.sections[b"TYPE"][index] = self.describe(tif)
        return index

    def describe(self, tif):
        flags = 0
        if tif.is_const():
            flags |= TF_CONST
        if tif.is_volatile():
            flags |= TF_VOLATILE
        size = tif.get_size()
        if size == ida_typeinf.BADSIZE:
            size = 0
        name = self.string(tif.get_type_name() or "")
        if tif.is_ptr():
            return (T_POINTER, flags, 0, size or self.pointer_size, name,
                    self.type_id(tif.get_pointed_object()), 0, 0, 0)
        if tif.is_array():
            count = tif.get_array_nelems()
            return (T_ARRAY, flags, 0, size, name, self.type_id(tif.get_array_element()),
                    max(count, 0), 0, 0)
        if tif.is_func():
            return self.describe_function(tif, flags, size, name)
        if tif.is_enum():
            return self.describe_enum(tif, flags, size, name)
        if tif.is_struct() or tif.is_union():
            return self.describe_udt(tif, flags, size, name)
        if tif.is_void():
            return (T_VOID, flags, 0, 0, name, 0, 0, 0, 0)
        if tif.is_bool():
            return (T_BOOL, flags, 0, size, name, 0, 0, 0, 0)
        if tif.is_floating():
            return (T_FLOAT, flags, 0, size, name, 0, 0, 0, 0)
        if tif.is_char() or tif.is_uchar():
            flags |= TF_CHAR
        if tif.is_integral() or flags & TF_CHAR:
            return (T_INT if tif.is_signed() else T_UINT, flags, 0, size, name, 0, 0, 0, 0)
        return (T_NONE, flags, 0, size, name, 0, 0, 0, 0)

    def describe_udt(self, tif, flags, size, name):
        details = ida_typeinf.udt_type_data_t()
        kind = T_UNION if tif.is_union() else T_STRUCT
        if not tif.get_udt_details(details):
            return (kind, flags | TF_FORWARD, 0, size, name, 0, 0, 0, 0)
        members = []
        for member in details:
            bit_size = member.size if member.is_bitfield() else 0
            bit_offset = member.offset % 8 if bit_size else 0
            members.append((self.string(member.name), self.type_id(member.type),
                            member.offset // 8, bit_offset, bit_size, 0))
        first = len(self.sections[b"MEMB"])
        self.sections[b"MEMB"].extend(members)
        return (kind, flags, 0, size, name, 0, 0, first, len(members))

    def describe_enum(self, tif, flags, size, name):
        details = ida_typeinf.enum_type_data_t()
        values = []
        if tif.get_enum_details(details):
            for value in details:
                number = value.value
                if number >= 1 << 63:
                    number -= 1 << 64
                values.append((self.string(value.name), 0, number))
        first = len(self.sections[b"ENUM"])
        self.sections[b"ENUM"].extend(values)
        return (T_ENUM, flags, 0, size, name, 0, 0, first, len(values))

    def describe_function(self, tif, flags, size, name):
        details = ida_typeinf.func_type_data_t()
        if not tif.get_func_details(details, ida_typeinf.GTD_CALC_ARGLOCS):
            return (T_FUNCTION, flags, 0, 0, name, 0, 0, 0, 0)
        if details.cc & ida_typeinf.CM_CC_MASK == ida_typeinf.CM_CC_ELLIPSIS:
            flags |= TF_VARARGS
        result = self.type_id(details.rettype)
        params = []
        registers = []
        for index, param in enumerate(details):
            location = self.entry_location(param.argloc)
            entry_loc = 0
            if location:
                entry_loc = self.add_location(*location) + 1
                if location[0] == L_REGISTER:
                    registers.append(location[1])
            params.append((self.string(param.name), self.type_id(param.type), index, 0, 0,
                           entry_loc))
        first = len(self.sections[b"MEMB"])
        self.sections[b"MEMB"].extend(params)
        return (T_FUNCTION, flags, self.calling_convention(details.cc, registers), 0, name,
                result, 0, first, len(params))

    def entry_location(self, argloc):
        if argloc.is_reg1() and argloc.regoff() == 0:
            register = ida_idp.get_reg_name(argloc.reg1(), self.pointer_size)
            if register:
                return (L_REGISTER, register.lower(), 0)
        elif argloc.is_stkoff():
            return (L_CFA, "", argloc.stkoff())
        return None

    def calling_convention(self, ida_cc, registers):
        ida_cc &= ida_typeinf.CM_CC_MASK
        if ida_cc in IDA_CC_CUSTOM:
            return CC_CUSTOM
        if not self.wide:
            return IDA_CC_32.get(ida_cc, CC_UNKNOWN)
        if registers and registers[0] in MS_X64_ARGS:
            return CC_MS_X64
        if registers and registers[0] in SYSV_X64_ARGS:
            return CC_SYSV_X64
        if ida_ida.inf_get_filetype() in (ida_ida.f_ELF, ida_ida.f_MACHO):
            return CC_SYSV_X64
        return CC_MS_X64

    def sized_type(self, size):
        if size in (1, 2, 4, 8):
            return self.basic_type(T_UINT, size, "uint%d_t" % (size * 8))
        byte = self.basic_type(T_UINT, 1, "uint8_t")
        key = ("bytes", size)
        if key not in self.type_index:
            self.type_index[key] = len(self.sections[b"TYPE"])
            self.sections[b"TYPE"].append((T_ARRAY, 0, 0, size, 0, byte, size, 0, 0))
        return self.type_index[key]

    # --- variables ----------------------------------------------------------------

    def add_location(self, kind, reg, offset):
        loc_index = len(self.sections[b"LOC "])
        self.sections[b"LOC "].append((kind, 0, 0, self.string(reg), offset, 0, 0))
        return loc_index

    def add_var(self, tag, name, type_index, flags, location):
        loc_index = self.add_location(*location)
        self.sections[tag].append((self.string(name), type_index, flags, loc_index, 1, 0, 0, 0))

    def function_vars(self, cfunc, pfn):
        first = len(self.sections[b"VAR "])
        frame_bias = pfn.frsize + pfn.frregs + ida_frame.get_frame_retsize(pfn)
        for var in cfunc.get_lvars():
            if not var.name:
                continue
            if var.location.is_stkoff():
                ida_offset = cfunc.mba.stkoff_vd2ida(var.location.stkoff())
                location = (L_CFA, "", ida_offset - frame_bias)
            elif var.location.is_reg1():
                register = ida_hexrays.get_mreg_name(var.location.reg1(), var.width) or ""
                if not register:
                    continue
                location = (L_REGISTER, register.lower(), 0)
            else:
                continue
            flags = V_PARAM if var.is_arg_var else V_LOCAL
            self.add_var(b"VAR ", var.name, self.type_id(var.type()), flags, location)
        return first, len(self.sections[b"VAR "]) - first

    def function_cfa(self, func_ea, pfn):
        first = len(self.sections[b"CFA "])
        return_size = ida_frame.get_frame_retsize(pfn)
        register = self.string(self.sp_name)
        deltas = []
        for address in idautils.FuncItems(func_ea):
            delta = idc.get_spd(address)
            if delta is not None:
                deltas.append((address, return_size - delta))
        last = None
        for address, offset in sorted(deltas):
            if offset != last:
                self.sections[b"CFA "].append((address - self.base, register, 0, offset))
                last = offset
        return first, len(self.sections[b"CFA "]) - first

    def globals(self):
        for address, name in idautils.Names():
            flags = ida_bytes.get_flags(address)
            if not ida_bytes.is_data(flags):
                continue
            tif = ida_typeinf.tinfo_t()
            if ida_nalt.get_tinfo(tif, address):
                type_index = self.type_id(tif)
            else:
                type_index = self.sized_type(ida_bytes.get_item_size(address))
            self.add_var(b"GVAR", name, type_index, V_GLOBAL,
                         (L_ABSOLUTE, "", address - self.base))

    # --- output -------------------------------------------------------------------

    def write(self, path, module_size):
        sections = [(b"STRS", 1, bytes(self.strings))]
        for tag, layout in RECORDS.items():
            records = self.sections[tag]
            data = b"".join(struct.pack(layout, *fit_record(layout, record))
                            for record in records)
            sections.append((tag, struct.calcsize(layout), data))
        header_size = struct.calcsize("<4sIIIQ")
        entry_size = struct.calcsize("<4sIQQ")
        offset = header_size + entry_size * len(sections)
        with open(path, "wb") as out:
            out.write(struct.pack("<4sIIIQ", IDS_MAGIC, IDS_VERSION, len(sections), 0,
                                  module_size))
            for tag, size, data in sections:
                out.write(struct.pack("<4sIQQ", tag, size, offset, len(data)))
                offset += len(data)
            for tag, size, data in sections:
                out.write(data)


def export():
    if not ida_hexrays.init_hexrays_plugin():
        print("Hex-Rays decompiler is not available.")
        return
    sys.setrecursionlimit(20000)

    base = ida_nalt.get_imagebase()
    module_name = module_name_of_input()
    directory = output_directory()
    c_path = os.path.join(directory, module_name + ".c")
    ids_path = os.path.join(directory, module_name + ".ids")
    symbols = Symbols(base, ida_ida.inf_is_64bit())
    symbols.sections[b"FILE"].append((symbols.string(c_path),))

    next_line = 1
    with open(c_path, "w", encoding="ascii", errors="replace", newline="\n") as c_file:
        for func_ea in idautils.Functions():
            pfn = ida_funcs.get_func(func_ea)
            cfunc = decompile(func_ea)
            first_var, var_count = 0, 0
            func_type = 0
            if cfunc is not None:
                pseudocode = cfunc.get_pseudocode()
                for line in pseudocode:
                    c_file.write(ida_lines.tag_remove(line.line) + "\n")
                c_file.write("\n")
                symbols.sections[b"LINE"].extend(address_lines(cfunc, func_ea, next_line, base))
                next_line += len(pseudocode) + 1
                first_var, var_count = symbols.function_vars(cfunc, pfn)
                tif = ida_typeinf.tinfo_t()
                if cfunc.get_func_type(tif):
                    func_type = symbols.type_id(tif)
            else:
                tif = ida_typeinf.tinfo_t()
                if ida_nalt.get_tinfo(tif, func_ea) and tif.is_func():
                    func_type = symbols.type_id(tif)
            first_cfa, cfa_count = symbols.function_cfa(func_ea, pfn)
            symbols.sections[b"FUNC"].append((func_ea - base, pfn.end_ea - base,
                                              symbols.string(ida_funcs.get_func_name(func_ea)),
                                              func_type, first_var, var_count,
                                              first_cfa, cfa_count))
    symbols.globals()
    symbols.sections[b"SPAN"] = code_span(base)
    symbols.sections[b"IDNT"] = image_identity(base)
    symbols.write(ids_path, ida_ida.inf_get_max_ea() - base)

    if symbols.sections[b"IDNT"]:
        identity = "fingerprint %016x" % symbols.sections[b"IDNT"][0][4]
    else:
        identity = "no image header found, the debugger can only match it by name"
    print("%d functions, %d types, %d locals, %d globals, %s -> %s, %s" % (
        len(symbols.sections[b"FUNC"]), len(symbols.sections[b"TYPE"]) - 1,
        len(symbols.sections[b"VAR "]), len(symbols.sections[b"GVAR"]), identity, c_path,
        ids_path))


if __name__ == "__main__":
    export()
