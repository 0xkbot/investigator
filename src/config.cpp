#include "config.h"
#include "win32_internal.h"

#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <utility>

namespace investigator {

Config g_config;

namespace {
using Json = nlohmann::json;

std::uint32_t as_uint32(const Json& value) {
    const auto number = value.get<std::uint64_t>();
    if (!std::in_range<std::uint32_t>(number)) throw std::out_of_range("number exceeds uint32_t");
    return static_cast<std::uint32_t>(number);
}

} // namespace

bool load_config() {
    try {
        const auto directory = program_path().parent_path();
        const auto path = directory / L"config.json";
        std::ifstream input(path, std::ios::binary);
        if (!input) throw std::runtime_error("config.json cannot be opened beside the executable");
        const auto json = Json::parse(input);
        const auto& llm = json.at("llm");

        Config parsed;
        parsed.llm.endpoint = llm.at("endpoint").get<std::string>();
        parsed.llm.model = llm.at("model").get<std::string>();
        parsed.llm.api_key = llm.value("api_key", std::string{});
        parsed.llm.reasoning_effort = llm.value("reasoning_effort", std::string{"high"});
        const auto dialect = llm.at("dialect").get<std::string>();
        if (dialect == "deepseek") parsed.llm.dialect = LlmDialect::DeepSeek;
        else if (dialect == "qwen") parsed.llm.dialect = LlmDialect::Qwen;
        else if (dialect == "glm") parsed.llm.dialect = LlmDialect::Glm;
        else if (dialect == "ollama") parsed.llm.dialect = LlmDialect::Ollama;
        else if (dialect == "workbuddy") parsed.llm.dialect = LlmDialect::Workbuddy;
        else throw std::runtime_error("llm.dialect is unsupported");
        parsed.llm.stream = llm.value("stream", dialect == "workbuddy");
        parsed.llm.max_output_tokens = as_uint32(llm.at("max_output_tokens"));
        parsed.llm.working_context_tokens = as_uint32(llm.at("working_context_tokens"));
        if (parsed.llm.working_context_tokens == 0)
            throw std::invalid_argument("working_context_tokens cannot be zero");
        parsed.llm.eviction_trigger_percent = as_uint32(llm.value("eviction_trigger_percent", Json(80)));
        parsed.llm.call_timeout_seconds = as_uint32(llm.value("call_timeout_seconds", Json(300)));
        parsed.auto_mode = json.value("auto_mode", false);
        parsed.investigation_only = json.value("investigation_only", false);
        parsed.script_timeout_seconds = as_uint32(json.value("script_timeout_seconds", Json(600)));
        const auto command = json.value("initial_command", std::string{});
        if (!command.empty()) parsed.initial_command = command;
        // Publish only after the whole config is read; workers never observe partially loaded policy.
        g_config = std::move(parsed);
        return true;
    } catch (const std::exception& error) {
        std::cerr << "config.json: " << error.what() << '\n';
        return false;
    }
}

} // namespace investigator
