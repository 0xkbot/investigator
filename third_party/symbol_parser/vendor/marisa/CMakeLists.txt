cmake_minimum_required(VERSION 3.24)
project(symbol_parser_marisa LANGUAGES CXX)

# Dictionary core only; upstream tools, tests and bindings are not vendored.
add_library(symbol_parser_marisa STATIC
    lib/marisa/agent.cc
    lib/marisa/grimoire/io/mapper.cc
    lib/marisa/grimoire/io/reader.cc
    lib/marisa/grimoire/io/writer.cc
    lib/marisa/grimoire/trie/louds-trie.cc
    lib/marisa/grimoire/trie/tail.cc
    lib/marisa/grimoire/vector/bit-vector.cc
    lib/marisa/keyset.cc
    lib/marisa/trie.cc)
target_include_directories(symbol_parser_marisa PUBLIC include PRIVATE lib)
target_compile_features(symbol_parser_marisa PUBLIC cxx_std_20)
if(MSVC)
    target_compile_options(symbol_parser_marisa PRIVATE /utf-8 /Zc:__cplusplus)
endif()
