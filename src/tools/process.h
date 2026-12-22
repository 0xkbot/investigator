#pragma once

#include "tools/tools.h"
#include "data/process.h"
#include "data/signature.h"
#include "runtime/exec.h"

#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace investigator {

struct DriverRecord {
    std::string source_path;
    std::optional<std::string> disk_path;
    std::optional<bool> on_disk;
    std::optional<UtcTime> disk_modified;
    std::optional<UtcTime> loaded_at;
};
struct DriverCollection {
    std::vector<DriverRecord> records;
    bool identities_complete = true;
};
Result<DriverCollection> collect_drivers(StopEvents stop = {});

inline constexpr std::size_t kTreeRowsPerWindow = 400;
inline constexpr std::size_t kTsvRowsPerWindow = 200;
ToolExecution query_processes(ToolInvocation& invocation);
ToolExecution dump_memory(ToolInvocation& invocation);
std::vector<std::string_view> process_module_flags(const ProcessModule& module);
struct ProcessFileSignature {
    std::string path;
    SignatureInfo signature;
    bool module; // Main-image identity is excluded from inter-module signature relationships.
    std::vector<std::string_view> flags;
};
struct ProcessSignatures {
    bool complete = true;
    std::vector<ProcessFileSignature> files;
};
// Signature failures remain Unchecked with complete=false; diagnostics stay with the signature source.
ProcessSignatures check_process_signatures(const ProcessRecord& process, StopEvents stop = {},
    bool include_windows_modules = true);
// Unknown starts and incomplete module ranges cannot establish an outside thread.
bool process_thread_outside_module(const ProcessRecord& process, std::uint64_t start_address);
struct NetworkEndpointGroup {
    std::string protocol;
    std::string local_address;
    std::string local_ports; // Unique numeric ports in ascending order, comma-separated.
    std::string remote_address;
    std::uint16_t remote_port;
    std::string state;
    std::size_t count; // Original endpoints represented; not the number of displayed ports.
};
// Within one process only; listening and absent-remote endpoints remain individual.
std::vector<NetworkEndpointGroup> group_network_endpoints(std::span<const NetworkEndpoint> endpoints);
extern const Tool process_query_tool;
extern const Tool process_dump_tool;

} // namespace investigator
