if(NOT JATTACH_ARCH MATCHES "^(x64|x86)$")
    message(FATAL_ERROR "JATTACH_ARCH must select x64 or x86")
endif()
foreach(parameter IN ITEMS JATTACH_VCVARSALL JATTACH_SOURCE JATTACH_OUTPUT)
    if(NOT DEFINED ${parameter})
        message(FATAL_ERROR "${parameter} is required")
    endif()
endforeach()

get_filename_component(output_directory "${JATTACH_OUTPUT}" DIRECTORY)
file(MAKE_DIRECTORY "${output_directory}")
set(object "${output_directory}/jattach.obj")
foreach(path IN ITEMS JATTACH_VCVARSALL JATTACH_SOURCE JATTACH_OUTPUT output_directory object)
    file(TO_NATIVE_PATH "${${path}}" ${path}_native)
    string(REPLACE "%" "%%" ${path}_batch "${${path}_native}")
endforeach()
set(batch "${output_directory}/build.cmd")
set(batch_template [=[@echo off
setlocal DisableDelayedExpansion
set "CL="
set "_CL_="
set "LINK="
set "_LINK_="
call "@JATTACH_VCVARSALL_batch@" @JATTACH_ARCH@ >nul
if errorlevel 1 exit /b %errorlevel%
set "VSLANG=1033"
cd /d "@output_directory_batch@"
cl.exe /nologo /TC /O2 /MT /GL- /Gy- /D_CRT_SECURE_NO_WARNINGS /DJATTACH_VERSION=\"2.2-investigator\" /Fo"@object_batch@" /Fe"@JATTACH_OUTPUT_batch@" "@JATTACH_SOURCE_batch@" /link advapi32.lib /INCREMENTAL:NO /OPT:NOICF
exit /b %errorlevel%
]=])
string(CONFIGURE "${batch_template}" batch_content @ONLY)
file(WRITE "${batch}" "${batch_content}")
execute_process(COMMAND cmd.exe /d /c call "${batch}"
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE errors
    ENCODING UTF-8)
if(NOT result STREQUAL "0")
    message(FATAL_ERROR "jattach ${JATTACH_ARCH} build failed (${result}):\n${output}\n${errors}")
endif()
message(STATUS "Built standalone jattach ${JATTACH_ARCH}: ${JATTACH_OUTPUT}")
