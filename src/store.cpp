#include "store.h"

#include <filesystem>
#include <fstream>
#include <format>
#include <iostream>
#include <random>

namespace investigator {

namespace {
struct StoreState {
    std::mutex write_mutex;
};
StoreState g_store;

std::string one_line(std::string_view text) {
    std::string out;
    for (const char ch : text) {
        if (ch == '\n') out += "\\n";
        else if (ch == '\r') out += "\\r";
        else if (ch == '\t') out += "\\t";
        else out += ch;
    }
    return out;
}

bool append_file(const std::filesystem::path& path, std::string_view line) {
    std::error_code error;
    std::filesystem::create_directories(path.parent_path(), error);
    if (error) return false;
    std::ofstream file(path, std::ios::binary | std::ios::app);
    if (!file) return false;
    file.write(line.data(), static_cast<std::streamsize>(line.size()));
    file.put('\n');
    file.close();
    return static_cast<bool>(file);
}
} // namespace

bool prepare_run_directory() {
    try {
        const auto directory = std::filesystem::current_path() / L"results" /
            to_utf16(format_time_directory(now_utc()));
        std::filesystem::create_directories(directory);
        std::filesystem::current_path(directory);
        std::cout << "Results directory: " << to_utf8(directory.wstring()) << '\n';
        return true;
    } catch (const std::exception& error) {
        std::cerr << "Investigator could not prepare its results directory: " << error.what() << '\n';
        return false;
    }
}

void log_failure(std::string_view context, std::string_view failure) {
    try {
        const auto line = std::format("{} {}: {}", format_time(now_utc()),
                                      one_line(context), one_line(failure));
        std::lock_guard lock(g_store.write_mutex);
        (void)append_file("logs/system.log", line);
    } catch (...) {
        // A failing logger cannot safely report its own failure.
    }
}

void append_task_record(TaskId task_id, std::string_view event, const nlohmann::json& data) {
    try {
        const nlohmann::json record = {
            {"time", format_time(now_utc())}, {"event", std::string(event)}, {"data", data}
        };
        const auto path = std::filesystem::path("logs/tasks") /
            std::format("task_{}.jsonl", task_id);
        bool written;
        {
            std::lock_guard lock(g_store.write_mutex);
            written = append_file(path, record.dump());
        }
        // The logger uses the same mutex; report a failed append only after releasing it.
        if (!written) log_failure(std::format("appending task record {}", task_id), "file write failed");
    } catch (const std::exception& error) {
        log_failure(std::format("appending task record {}", task_id), error.what());
    }
}

bool write_json_file(std::string_view relative_path, const nlohmann::json& document) {
    std::filesystem::path temporary;
    try {
        const std::filesystem::path target(to_utf16(relative_path));
        std::error_code error;
        std::filesystem::create_directories(target.parent_path(), error);
        if (error) throw std::filesystem::filesystem_error("creating parent", target.parent_path(), error);
        std::random_device random;
        temporary = target.wstring() + std::format(L".tmp{:08x}", random());
        {
            std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
            if (!output) throw std::runtime_error("temporary file cannot be opened");
            output << document.dump();
            output.close();
            if (!output) throw std::runtime_error("temporary file write failed");
        }
        if (!MoveFileExW(temporary.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            const auto failure = win32_failure(GetLastError());
            throw std::runtime_error("atomic replacement failed: " + failure);
        }
        return true;
    } catch (const std::exception& error) {
        if (!temporary.empty()) {
            std::error_code ignored;
            std::filesystem::remove(temporary, ignored);
        }
        log_failure(std::format("writing JSON file {}", relative_path), error.what());
        return false;
    }
}

} // namespace investigator
