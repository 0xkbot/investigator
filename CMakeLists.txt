cmake_minimum_required(VERSION 3.24)
project(Investigator LANGUAGES C CXX)

if(NOT MSVC)
    message(FATAL_ERROR "Investigator requires MSVC on Windows")
endif()
if(CMAKE_SIZEOF_VOID_P LESS 8)
    message(FATAL_ERROR "Investigator requires a 64-bit target")
endif()
enable_language(RC)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

add_library(investigator_base STATIC
    src/common.cpp
    src/platform_win32.cpp
    src/config.cpp
    src/store.cpp
    src/runtime/exec.cpp
    src/runtime/startup.cpp
    src/data/registry.cpp
    src/data/signature.cpp
    src/data/eventlog.cpp
    src/data/wmi.cpp
    src/data/account.cpp
    src/data/file.cpp
    src/data/browser_360.cpp
    src/data/security_360.cpp
    src/data/process.cpp
    src/llm.cpp
    src/console.cpp
    src/agent.cpp
    src/tools/tools.cpp
    src/tools/agent.cpp
    src/tools/registry.cpp
    src/tools/file.cpp
    src/tools/script.cpp
    src/tools/process.cpp
    src/tools/log.cpp
    src/tools/java.cpp
    src/tools/safe360.cpp
    src/tools/command.cpp
    src/tools/autoruns.cpp
    src/tools/autoruns_collect.cpp
    src/tools/autoruns_targets.cpp
    src/tools/command_collect.cpp
    src/tools/command_activity.cpp
    src/tools/host_baseline.cpp
    src/tools/overview.cpp
    src/tools/overview_software.cpp
    src/tools/projection/process.cpp
    src/tools/projection/file.cpp
    src/tools/projection/autoruns.cpp
    src/tools/projection/security_log.cpp
    src/tools/overview_frequency.cpp
)
add_library(investigator_sqlite STATIC third_party/sqlite/sqlite3.c)
target_include_directories(investigator_sqlite PUBLIC third_party/sqlite)
target_compile_definitions(investigator_sqlite PRIVATE SQLITE_OMIT_LOAD_EXTENSION)
target_include_directories(investigator_base PUBLIC src)
target_include_directories(investigator_base SYSTEM PUBLIC third_party)
target_compile_definitions(investigator_base PUBLIC
    NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE WINVER=0x0A00 _WIN32_WINNT=0x0A00)
target_compile_features(investigator_base PUBLIC cxx_std_23)
target_compile_options(investigator_base PRIVATE /std:c++latest /utf-8 /W4 /WX /we4062)
target_link_libraries(investigator_base PUBLIC investigator_sqlite advapi32 user32 shell32 shlwapi wininet userenv ws2_32 wintrust crypt32 bcrypt wevtapi msxml6 ole32 oleaut32 uuid wbemuuid netapi32 secur32 iphlpapi psapi winhttp taskschd)

add_executable(investigator src/main.cpp src/investigator.rc)
target_link_libraries(investigator PRIVATE investigator_base)
target_include_directories(investigator PRIVATE "$<$<COMPILE_LANGUAGE:RC>:${CMAKE_CURRENT_SOURCE_DIR}/assets>")
target_compile_options(investigator PRIVATE "$<$<COMPILE_LANGUAGE:CXX>:/std:c++latest;/utf-8;/W4;/WX;/we4062>")
add_subdirectory(third_party/symbol_parser EXCLUDE_FROM_ALL)
add_executable(investigator_preview src/preview.cpp src/preview/render.cpp)
target_link_libraries(investigator_preview PRIVATE symbol_parser bcrypt)
target_compile_features(investigator_preview PRIVATE cxx_std_23)
target_compile_definitions(investigator_preview PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE)
target_compile_options(investigator_preview PRIVATE /std:c++latest /utf-8 /W4 /WX /we4062)
set_target_properties(investigator_preview PROPERTIES OUTPUT_NAME preview)
add_custom_command(TARGET investigator_preview POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:investigator_preview>/redist"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different "$<TARGET_FILE:investigator_preview>"
        "$<TARGET_FILE_DIR:investigator_preview>/redist/preview.exe")
add_dependencies(investigator investigator_preview)
add_custom_command(TARGET investigator POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        "${CMAKE_CURRENT_SOURCE_DIR}/redist" "$<TARGET_FILE_DIR:investigator>/redist"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_CURRENT_SOURCE_DIR}/config.example.json" "$<TARGET_FILE_DIR:investigator>/config.example.json")
set_property(TARGET investigator APPEND PROPERTY LINK_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/config.example.json")
add_subdirectory(third_party/jattach)

option(INVESTIGATOR_BUILD_TESTS "Build Windows regression tests" OFF)
if(INVESTIGATOR_BUILD_TESTS)
    enable_testing()
    add_library(investigator_process_marker SHARED tests/process_marker.cpp)
    add_executable(investigator_process_tests tests/process.cpp)
    target_link_libraries(investigator_process_tests PRIVATE investigator_base)
    target_compile_options(investigator_process_tests PRIVATE /std:c++latest /utf-8 /W4 /WX /we4062)
    add_dependencies(investigator_process_tests investigator_process_marker)
    add_test(NAME process_regression COMMAND investigator_process_tests)
    add_executable(investigator_frequency_tests tests/frequency.cpp src/tools/overview_frequency.cpp)
    target_include_directories(investigator_frequency_tests PRIVATE src)
    target_compile_features(investigator_frequency_tests PRIVATE cxx_std_23)
    target_compile_options(investigator_frequency_tests PRIVATE /std:c++latest /utf-8 /W4 /WX)
    add_test(NAME frequency_regression COMMAND investigator_frequency_tests)
    add_executable(investigator_security_projection_tests tests/security_log_projection.cpp)
    target_link_libraries(investigator_security_projection_tests PRIVATE investigator_base)
    target_compile_options(investigator_security_projection_tests PRIVATE /std:c++latest /utf-8 /W4 /WX)
    add_test(NAME security_projection_budget COMMAND investigator_security_projection_tests)
endif()
