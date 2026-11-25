add_executable(emdbg_mcp emdbg_mcp.c)

if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(emdbg_mcp PRIVATE -Wall -Wextra -Wdeclaration-after-statement)
endif()
if(WIN32)
    target_compile_definitions(emdbg_mcp PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_link_libraries(emdbg_mcp PRIVATE ws2_32)
endif()
