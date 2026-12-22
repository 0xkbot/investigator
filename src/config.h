#pragma once

#include "common.h"

namespace investigator {

enum class LlmDialect { DeepSeek, Qwen, Glm, Ollama, Workbuddy };

struct LlmConfig {
    std::string endpoint;
    std::string api_key;
    std::string model;
    LlmDialect dialect = LlmDialect::Ollama;
    bool stream = false;
    std::string reasoning_effort = "high";
    std::uint32_t max_output_tokens = 0;
    std::uint32_t working_context_tokens = 0; // Active budget, not the provider's full context window.
    std::uint32_t eviction_trigger_percent = 80;
    std::uint32_t call_timeout_seconds = 300; // WinHTTP phase-timeout basis, not a wall-clock deadline.
};

struct Config {
    LlmConfig llm;
    bool auto_mode = false;
    bool investigation_only = false;
    std::optional<std::string> initial_command; // Missing and empty config strings both normalize to nullopt.
    std::uint32_t script_timeout_seconds = 600;
};

extern Config g_config; // Published on successful startup load; read-only after that.
// Reads beside the executable, independent of the later run-directory CWD change.
bool load_config();

} // namespace investigator
