set(jattach_source "${CMAKE_CURRENT_SOURCE_DIR}/src/windows/jattach.c")
set(jattach_vcvars_hints)
if(CMAKE_VS_INSTALLATION_PATH)
    list(APPEND jattach_vcvars_hints "${CMAKE_VS_INSTALLATION_PATH}/VC/Auxiliary/Build")
endif()
if(DEFINED ENV{VSINSTALLDIR})
    list(APPEND jattach_vcvars_hints "$ENV{VSINSTALLDIR}/VC/Auxiliary/Build")
endif()
get_filename_component(jattach_compiler_root "${CMAKE_C_COMPILER}" DIRECTORY)
foreach(level RANGE 1 6)
    get_filename_component(jattach_compiler_root "${jattach_compiler_root}" DIRECTORY)
endforeach()
list(APPEND jattach_vcvars_hints "${jattach_compiler_root}/Auxiliary/Build")
find_file(JATTACH_VCVARSALL NAMES vcvarsall.bat PATHS ${jattach_vcvars_hints} NO_DEFAULT_PATH REQUIRED)
mark_as_advanced(JATTACH_VCVARSALL)

set(jattach_outputs)
foreach(arch IN ITEMS x64 x86)
    set(output "${CMAKE_CURRENT_BINARY_DIR}/${arch}/jattach-${arch}.exe")
    add_custom_command(OUTPUT "${output}"
        COMMAND "${CMAKE_COMMAND}"
            "-DJATTACH_ARCH=${arch}"
            "-DJATTACH_VCVARSALL=${JATTACH_VCVARSALL}"
            "-DJATTACH_SOURCE=${jattach_source}"
            "-DJATTACH_OUTPUT=${output}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/build_windows.cmake"
        DEPENDS "${jattach_source}" "${CMAKE_CURRENT_SOURCE_DIR}/build_windows.cmake"
        COMMENT "Building standalone ${arch} jattach client"
        VERBATIM)
    list(APPEND jattach_outputs "${output}")
endforeach()

add_custom_target(investigator_jattach_clients
    COMMAND "${CMAKE_COMMAND}" -E make_directory "$<TARGET_FILE_DIR:investigator>/redist/java"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different ${jattach_outputs}
        "$<TARGET_FILE_DIR:investigator>/redist/java"
    DEPENDS ${jattach_outputs}
    VERBATIM)
add_dependencies(investigator investigator_jattach_clients)
