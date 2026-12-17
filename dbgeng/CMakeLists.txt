add_library(dbgeng STATIC
    src/bp.c
    src/cmd.c
    src/dbg.c
    src/disasm.c
    src/dwarf.c
    src/dwarf_arch.c
    src/dwarf_expr.c
    src/dwarf_frame.c
    src/dwarf_line.c
    src/dwarf_loc.c
    src/dwarf_syms.c
    src/dwarf_types.c
    src/elf.c
    src/expr.c
    src/find.c
    src/ids.c
    src/image.c
    src/jit.c
    src/link.c
    src/pdb.c
    src/pdb_syms.c
    src/pdb_types.c
    src/step.c
    src/snap.c
    src/sym.c
    src/symbuild.c
    src/unwind.c
    src/value.c
    src/xlate.c
)
if(WIN32)
    target_sources(dbgeng PRIVATE src/plat_win.c)
    target_link_libraries(dbgeng PRIVATE ws2_32)
else()
    target_sources(dbgeng PRIVATE src/plat_posix.c)
endif()

target_include_directories(dbgeng PUBLIC include PRIVATE src)
target_link_libraries(dbgeng PUBLIC emstub_proto PRIVATE Zydis)

if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(dbgeng PRIVATE -Wall -Wextra -Wdeclaration-after-statement)
endif()
if(WIN32)
    target_compile_definitions(dbgeng PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()

# Command / expression tests; no target needed. Uses private headers.
add_executable(dbgeng_exec_test tests/exec_test.c)
target_link_libraries(dbgeng_exec_test PRIVATE dbgeng)
target_include_directories(dbgeng_exec_test PRIVATE src)
if(WIN32)
    target_compile_definitions(dbgeng_exec_test PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME dbgeng_exec_test COMMAND dbgeng_exec_test)

# Page-table and EPT walker tests over an in-memory RAM; no target needed.
add_executable(dbgeng_xlate_test tests/xlate_test.c)
target_link_libraries(dbgeng_xlate_test PRIVATE dbgeng)
target_include_directories(dbgeng_xlate_test PRIVATE src)
if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(dbgeng_xlate_test PRIVATE -Wall -Wextra -Wdeclaration-after-statement)
endif()
add_test(NAME dbgeng_xlate_test COMMAND dbgeng_xlate_test)

# Command-line frontend: type dbg_exec commands against a target.
add_executable(dbgeng_cli tools/cli.c)
target_link_libraries(dbgeng_cli PRIVATE dbgeng)

# Needs a running emstub_fake_target, so it is not registered with ctest.
add_executable(dbgeng_smoke tests/smoke.c)
target_link_libraries(dbgeng_smoke PRIVATE dbgeng)
target_include_directories(dbgeng_smoke PRIVATE src)
if(WIN32)
    target_compile_definitions(dbgeng_smoke PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()

# Needs a running emstub_fake_target --cpus 3, so it is not registered with ctest.
add_executable(dbgeng_smp tests/smp.c)
target_link_libraries(dbgeng_smp PRIVATE dbgeng)
target_include_directories(dbgeng_smp PRIVATE src)
