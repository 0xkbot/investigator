#include <marisa.h>
#include <marisa/iostream.h>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
int build(const std::filesystem::path& input_path, const std::filesystem::path& dictionary_path,
          const std::filesystem::path& ids_path) {
    std::ifstream input(input_path);
    input.exceptions(std::ios::badbit);
    if (!input) throw std::runtime_error("Cannot open word list");
    std::vector<std::string> words;
    marisa::Keyset keys;
    for (std::string word; std::getline(input, word);) {
        std::string reversed(word.rbegin(), word.rend());
        keys.push_back(reversed.data(), reversed.size());
        words.push_back(std::move(word));
    }
    marisa::Trie trie;
    trie.build(keys, 3);
    if (trie.num_keys() != words.size()) throw std::runtime_error("Duplicate dictionary keys");

    std::ofstream dictionary(dictionary_path, std::ios::binary);
    dictionary.exceptions(std::ios::badbit | std::ios::failbit);
    marisa::write(dictionary, trie);
    dictionary.close();

    // Validate the serialized dictionary, not just the in-memory builder.
    std::ifstream serialized(dictionary_path, std::ios::binary);
    serialized.exceptions(std::ios::badbit | std::ios::failbit);
    marisa::Trie loaded;
    marisa::read(serialized, &loaded);
    std::ofstream ids(ids_path);
    ids.exceptions(std::ios::badbit | std::ios::failbit);
    marisa::Agent agent;
    for (const auto& word : words) {
        std::string reversed(word.rbegin(), word.rend());
        agent.set_query(reversed.data(), reversed.size());
        if (!loaded.lookup(agent)) throw std::runtime_error("Serialized dictionary key missing");
        ids << word << '\t' << agent.key().id() << '\n';
    }
    ids.close();
    return 0;
}

template<class Character>
int run(int argc, Character** argv) {
    if (argc != 4) {
        std::cerr << "Usage: symbol_parser_lexicon_builder <words.txt> <dictionary.bin> <ids.tsv>\n";
        return 2;
    }
    try {
        return build(std::filesystem::path(argv[1]), std::filesystem::path(argv[2]),
                     std::filesystem::path(argv[3]));
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) { return run(argc, argv); }
#else
int main(int argc, char** argv) { return run(argc, argv); }
#endif
