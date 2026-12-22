cmake_minimum_required(VERSION 3.24)
project(symbol_parser LANGUAGES C CXX)

set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(PCRE2_BUILD_PCRE2_8 ON CACHE BOOL "" FORCE)
set(PCRE2_BUILD_PCRE2_16 OFF CACHE BOOL "" FORCE)
set(PCRE2_BUILD_PCRE2_32 OFF CACHE BOOL "" FORCE)
set(PCRE2_BUILD_PCRE2GREP OFF CACHE BOOL "" FORCE)
set(PCRE2_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(PCRE2_BUILD_PCRE2POSIX OFF CACHE BOOL "" FORCE)
set(PCRE2_STATIC_RUNTIME ON CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF)
add_subdirectory(vendor/pcre2 EXCLUDE_FROM_ALL)
add_subdirectory(vendor/dnmd/src/dnmd vendor/dnmd-build EXCLUDE_FROM_ALL)
add_subdirectory(vendor/marisa EXCLUDE_FROM_ALL)
target_compile_features(dnmd PRIVATE c_std_11)
if(WIN32)
    target_compile_definitions(dnmd PRIVATE BUILD_WINDOWS=1)
endif()

add_executable(symbol_parser_lexicon_builder EXCLUDE_FROM_ALL tools/build_lexicon.cpp)
target_link_libraries(symbol_parser_lexicon_builder PRIVATE symbol_parser_marisa)
target_compile_features(symbol_parser_lexicon_builder PRIVATE cxx_std_23)
if(MSVC)
    target_compile_options(symbol_parser_lexicon_builder PRIVATE /std:c++latest /utf-8 /W4 /WX)
endif()

add_library(symbol_parser_utf8proc STATIC vendor/utf8proc/utf8proc.c)
target_include_directories(symbol_parser_utf8proc PUBLIC vendor/utf8proc)
target_compile_definitions(symbol_parser_utf8proc PUBLIC UTF8PROC_STATIC)

add_library(symbol_parser_demangle STATIC
    vendor/llvm-demangle/lib/Demangle/ItaniumDemangle.cpp
    vendor/llvm-demangle/lib/Demangle/MicrosoftDemangle.cpp
    vendor/llvm-demangle/lib/Demangle/MicrosoftDemangleNodes.cpp
    vendor/llvm-demangle/lib/Demangle/RustDemangle.cpp)
target_include_directories(symbol_parser_demangle PUBLIC vendor/llvm-demangle/include)
target_compile_features(symbol_parser_demangle PRIVATE cxx_std_17)

add_library(symbol_parser STATIC
    src/internal.cpp
    src/pe.cpp
    src/names.cpp
    src/strings.cpp
    src/categories.cpp
    src/denoising.cpp
    src/language/dwarf.cpp
    src/language/cpp.cpp
    src/language/go.cpp
    src/language/rust.cpp
    src/language/delphi.cpp
    src/language/vb6.cpp
    src/language/nativeaot.cpp)
target_sources(symbol_parser PRIVATE src/language/managed.cpp)
target_compile_features(symbol_parser PUBLIC cxx_std_23)
target_include_directories(symbol_parser PUBLIC include)
target_link_libraries(symbol_parser PRIVATE pcre2-8-static symbol_parser_utf8proc symbol_parser_demangle dnmd symbol_parser_marisa)
target_compile_definitions(symbol_parser PRIVATE PCRE2_STATIC)
if(MSVC)
    target_compile_options(symbol_parser PRIVATE /std:c++latest /utf-8 /W4 /WX /we4062 /bigobj)
    target_compile_options(symbol_parser_demangle PRIVATE /utf-8)
    target_compile_definitions(symbol_parser PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
endif()
