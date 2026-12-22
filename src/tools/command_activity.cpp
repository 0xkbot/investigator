#include "tools/command_internal.h"
#include "tools/overview.h"

#include "store.h"
#include "tools/tools.h"
#include "win32_internal.h"

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <format>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>
#include <unordered_set>

namespace investigator {
namespace {
constexpr std::string_view kLibraryReferences = R"ps(param([string]$InputPath)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$OutputEncoding=[Console]::OutputEncoding
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$env:PSModulePath=Join-Path $PSHOME 'Modules'
$classes=[IO.File]::ReadAllText($InputPath)|Microsoft.PowerShell.Utility\ConvertFrom-Json
$wanted=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($name in $classes){[void]$wanted.Add([string]$name)}
[void][Reflection.Assembly]::Load('Microsoft.PowerShell.Commands.Management, Version=3.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35')
$type=[psobject].Assembly.GetType('Microsoft.PowerShell.Cmdletization.ScriptWriter',$true)
$ctor=$type.GetConstructors([Reflection.BindingFlags]'Public,NonPublic,Instance')[0]
$generate=$type.GetMethod('WriteScriptModule',[Reflection.BindingFlags]'Public,NonPublic,Instance')
$options=$type.GetNestedType('GenerationOptions',[Reflection.BindingFlags]'Public,NonPublic')
$adapter=[Microsoft.PowerShell.Cmdletization.Cim.CimCmdletAdapter].AssemblyQualifiedName
$hashes=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$sha=[Security.Cryptography.SHA256]::Create()
$settings=[Xml.XmlReaderSettings]::new()
$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
$settings.XmlResolver=$null
function Test-MicrosoftSignature([string]$Path){
    $signature=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $Path
    if($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate){return $false}
    $publisher=$signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false)
    return $publisher -in @('Microsoft Windows','Microsoft Corporation')
}
$moduleNames=@{}
foreach($file in [IO.Directory]::EnumerateFiles((Join-Path $PSHOME 'Modules'),'*.cdxml',[IO.SearchOption]::AllDirectories)){
    $source=$null
    try {
        $source=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $xml=[Xml.XmlReader]::Create($file,$settings)
        $className=$null
        try {while($xml.Read()){if($xml.NodeType -eq [Xml.XmlNodeType]::Element -and $xml.LocalName -eq 'Class'){$className=$xml.GetAttribute('ClassName');break}}}
        finally {$xml.Dispose()}
        if(-not $className -or -not $wanted.Contains($className)){continue}
        if(-not (Test-MicrosoftSignature $file)){continue}
        $directory=[IO.Path]::GetDirectoryName($file)
        if(-not $moduleNames.ContainsKey($directory)){
            $names=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
            $moduleNames[$directory]=$names
            foreach($manifest in [IO.Directory]::EnumerateFiles($directory,'*.psd1')){
                $manifestSource=$null
                try {
                    $manifestSource=[IO.File]::Open($manifest,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                    if(-not (Test-MicrosoftSignature $manifest)){continue}
                    $tokens=$null;$errors=$null
                    $ast=[Management.Automation.Language.Parser]::ParseFile($manifest,[ref]$tokens,[ref]$errors)
                    if($errors.Count){continue}
                    $table=$ast.Find({param($node) $node -is [Management.Automation.Language.HashtableAst]},$false)
                    if($null -eq $table){continue}
                    $data=$table.SafeGetValue()
                    foreach($entry in (@($data.NestedModules)+@($data.RequiredAssemblies))){
                        if($entry -isnot [string] -or [IO.Path]::GetFileName($entry) -cne $entry){continue}
                        if([IO.Path]::GetExtension($entry) -ieq '.cdxml'){$names[$entry]=[IO.Path]::GetFileNameWithoutExtension($entry)}
                        if([IO.Path]::GetExtension($entry) -ine '.dll'){continue}
                        $assemblySource=$null
                        try {
                            $assemblyPath=Join-Path $directory $entry
                            $assemblySource=[IO.File]::Open($assemblyPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                            if(Test-MicrosoftSignature $assemblyPath){[void][Reflection.Assembly]::LoadFrom($assemblyPath)}
                        } finally {if($assemblySource){$assemblySource.Dispose()}}
                    }
                } catch { continue }
                finally {if($manifestSource){$manifestSource.Dispose()}}
            }
        }
        $moduleName=[IO.Path]::GetFileNameWithoutExtension($file)
        $manifestName=$null
        [void]$moduleNames[$directory].TryGetValue([IO.Path]::GetFileName($file),[ref]$manifestName)
        $generationNames=@($moduleName)
        if($manifestName -and $manifestName -cne $moduleName){$generationNames+=$manifestName}
        foreach($name in $generationNames){
            foreach($flags in @(0,4)){
                $reader=[IO.StreamReader]::new($file)
                $output=[IO.StringWriter]::new()
                try {
                    $writer=$ctor.Invoke(@($reader,[string]$name,$adapter,$MyInvocation,[Enum]::ToObject($options,$flags)))
                    [void]$generate.Invoke($writer,@($output))
                    $body=$output.ToString().Replace("`r`n","`n").Trim([char[]]@(9,10,11,12,13,32))
                    [void]$hashes.Add([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($body))).Replace('-',''))
                } finally {$reader.Dispose();$output.Dispose()}
            }
        }
    } catch { continue }
    finally {if($source){$source.Dispose()}}
}
$sha.Dispose()
Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject @($hashes) -Compress
)ps";

std::atomic<std::uint64_t> g_filter_file_serial{1};
struct FilterInput {
    FilterInput() = default;
    FilterInput(const FilterInput&) = delete;
    FilterInput& operator=(const FilterInput&) = delete;
    std::filesystem::path path;
    ~FilterInput() {
        if (path.empty()) return;
        std::error_code error;
        std::filesystem::remove(path, error);
        if (error) log_failure("removing library-filter input", to_valid_utf8(error.message()));
    }
};

std::string normalized_script(std::string_view text) {
    std::string result;
    result.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\r' && i + 1 < text.size() && text[i + 1] == '\n') continue;
        result += text[i];
    }
    const auto first = result.find_first_not_of(" \t\r\n\v\f");
    if (first == std::string::npos) return {};
    return result.substr(first, result.find_last_not_of(" \t\r\n\v\f") - first + 1);
}


std::unordered_set<std::string> library_reference_hashes(const std::set<std::string>& classes, StopEvents stop) {
    std::filesystem::create_directories("artifacts");
    FilterInput input;
    const auto bytes = nlohmann::json(classes).dump();
    for (;;) {
        const auto path = std::filesystem::path("artifacts") / std::format("command_filter_{}_{}.json",
            GetCurrentProcessId(), g_filter_file_serial.fetch_add(1));
        HANDLE raw = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
            CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, nullptr);
        if (raw == INVALID_HANDLE_VALUE) {
            const auto error = GetLastError();
            if (error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS) continue;
            throw std::runtime_error("standard library comparison could not create its input");
        }
        UniqueHandle handle(raw);
        input.path = path;
        DWORD written = 0;
        if (bytes.size() > MAXDWORD || !WriteFile(handle.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) || written != bytes.size())
            throw std::runtime_error("standard library comparison could not write its input");
        break;
    }
    std::wstring quoted = L"'";
    for (wchar_t ch : std::filesystem::absolute(input.path).wstring()) { quoted += ch; if (ch == L'\'') quoted += ch; }
    quoted += L'\'';
    wchar_t directory[MAX_PATH]{};
    const auto length = GetSystemDirectoryW(directory, MAX_PATH);
    if (!length || length >= MAX_PATH) throw std::runtime_error("Windows PowerShell directory unavailable");
    const auto executable = std::filesystem::path(directory) / L"WindowsPowerShell/v1.0/powershell.exe";
    const auto command = quote_windows_argument(executable.wstring()) + L" -NoProfile -NonInteractive -Command " +
        quote_windows_argument(L"& {\n" + to_utf16(kLibraryReferences) + L"\n} " + quoted);
    auto reference = run_harness_child(command, 30, stop);
    if (!reference.data || reference.data->end != HarnessChildEnd::Exited || reference.data->exit_code != 0)
        throw std::runtime_error("standard library reference generation did not complete" +
            (reference.data ? ": " + reference.data->stderr_bytes : std::string{}));
    const auto hashes = nlohmann::json::parse(reference.data->stdout_bytes);
    if (!hashes.is_array()) throw std::runtime_error("invalid standard library reference output");
    std::unordered_set<std::string> known;
    for (const auto& hash : hashes) {
        if (!hash.is_string()) throw std::runtime_error("invalid standard library digest");
        const auto value = hash.get<std::string>();
        if (value.size() != 64 || value.find_first_not_of("0123456789ABCDEF") != std::string::npos)
            throw std::runtime_error("invalid standard library digest");
        known.insert(value);
    }
    return known;
}

std::optional<std::pair<std::string, std::string>> library_candidate(const CommandRecord& record, const CommandDigests& digests) {
    if (record.source != "4104" || !record.script_block_complete) return {};
    const auto body = normalized_script(record.text);
    constexpr std::string_view class_prefix = "$script:ClassName = '";
    if (!body.starts_with("#requires -version 3.0") ||
        body.find("$script:ObjectModelWrapper = [Microsoft.PowerShell.Cmdletization.Cim.CimCmdletAdapter]") == std::string::npos ||
        body.find("function __cmdletization_BindCommonParameters") == std::string::npos) return {};
    const auto start = body.find(class_prefix);
    if (start == std::string::npos) return {};
    const auto first = start + class_prefix.size(), end = body.find('\'', first);
    if (end == std::string::npos || first == end) return {};
    return std::pair{body.substr(first, end - first), digests.digest(body)};
}
}

// Recognize only records already selected for this query; the bitmap affects
// priority, never membership or the original source text.
std::vector<bool> recognize_library_records(std::span<const CommandRecord* const> records, StopEvents stop) {
    std::vector<bool> result(records.size(), false);
    if (records.empty() || stop.requested()) return result;
    try {
        CommandDigests digests;
        std::vector<std::pair<std::size_t, std::string>> candidates;
        std::set<std::string> classes;
        for (std::size_t i = 0; i < records.size(); ++i) {
            if (stop.requested()) return result;
            if (const auto candidate = library_candidate(*records[i], digests)) {
                classes.insert(candidate->first);
                candidates.emplace_back(i, candidate->second);
            }
        }
        if (candidates.empty()) return result;
        const auto known = library_reference_hashes(classes, stop);
        for (const auto& [index, hash] : candidates) if (known.contains(hash)) {
            result[index] = true;
        }
    } catch (const std::exception& error) {
        log_failure("standard library code filter", to_valid_utf8(error.what()));
    }
    return result;
}

std::array<CommandSourceActivity, 2> collect_command_activity(UtcTime until, StopEvents stop) {
    std::array<CommandSourceActivity, 2> result;
    if (stop.requested()) return result;
    CommandDigests digests;
    constexpr std::array<std::string_view, 2> sources{"4688", "4104"};
    using Key = std::pair<std::string, UtcTime>;
    struct Candidate { CommandRecord record; std::string activity; };
    struct Activity { std::size_t count = 0; std::string library_class, library_hash; };
    struct Hour {
        CommandActivityHour value;
        std::map<std::string, Activity> activities;
        std::vector<Candidate> candidates;
    };
    const auto account = [](const CommandRecord& record) {
        return record.user && !record.user->empty() && *record.user != "-" && *record.user != "S-1-0-0" ? *record.user : "";
    };
    const auto identity = [](const CommandRecord& record) {
        return record.script_block_id.value_or(record.record_ids.empty() ? "" : std::to_string(record.record_ids.front()));
    };
    const auto candidate_less = [&](const Candidate& a, const Candidate& b) {
        if (a.record.time != b.record.time) return a.record.time > b.record.time;
        return std::tie(a.activity, a.record.record_ids) < std::tie(b.activity, b.record.record_ids);
    };
    for (std::size_t source = 0; source < sources.size(); ++source) {
        if (stop.requested()) return result;
        auto& output = result[source];
        std::map<Key, Hour> hours;
        std::map<std::string, Key> sample_locations;
        const auto hour_for = [&](const CommandRecord& record) -> Hour& {
            const auto period = frequency_hour(*record.time);
            auto& hour = hours[{account(record), period.start}];
            hour.value.start = period.start;
            hour.value.end = period.end;
            hour.value.user = account(record);
            return hour;
        };
        // A small candidate pool survives later library filtering; it is not an all-record text cache.
        constexpr std::size_t candidate_limit = kActivitySampleLimit * 4;
        const auto retain_sample = [&](Hour& hour, Candidate sample) {
            const auto old = std::ranges::find(hour.candidates, sample.activity, &Candidate::activity);
            if (old != hour.candidates.end()) {
                if (!candidate_less(sample, *old)) return;
                sample_locations.erase(identity(old->record));
                hour.candidates.erase(old);
            }
            sample_locations[identity(sample.record)] = {hour.value.user, hour.value.start};
            hour.candidates.push_back(std::move(sample));
            std::sort(hour.candidates.begin(), hour.candidates.end(), candidate_less);
            while (hour.candidates.size() > candidate_limit) {
                sample_locations.erase(identity(hour.candidates.back().record));
                hour.candidates.pop_back();
            }
        };
        const auto summarize = [&](const CommandRecord& record) {
            CommandTextSummary summary;
            summary.activity_key = digests.digest(nlohmann::json::array({record.source, record.text,
                record.user ? nlohmann::json(*record.user) : nlohmann::json(nullptr), record.event_context,
                record.command_line_recorded, record.script_block_complete}).dump());
            if (const auto candidate = library_candidate(record, digests)) {
                summary.library_class = candidate->first;
                summary.library_hash = candidate->second;
            }
            auto& hour = hour_for(record);
            Candidate sample{record, summary.activity_key};
            if (account(record).empty() || !record.script_block_complete) sample.activity += ":" + identity(record);
            std::size_t prefix = 0;
            if (record.source == "4688") {
                for (unsigned count = 0; prefix < sample.record.text.size() && count < 256; ++count) {
                    ++prefix;
                    while (prefix < sample.record.text.size() && (static_cast<unsigned char>(sample.record.text[prefix]) & 0xc0) == 0x80) ++prefix;
                }
                std::string(record.text, 0, prefix).swap(sample.record.text);
            } else if (record.text.size() > kCommandPreviewBytes) {
                constexpr std::string_view omission = "\n[... omitted middle ...]\n";
                prefix = utf8_prefix_size(record.text, (kCommandPreviewBytes - omission.size()) / 2);
                auto tail = record.text.size() - (kCommandPreviewBytes - omission.size() - prefix);
                while (tail < record.text.size() && (static_cast<unsigned char>(record.text[tail]) & 0xc0) == 0x80) ++tail;
                sample.record.text = record.text.substr(0, prefix) + std::string(omission) + record.text.substr(tail);
            }
            sample.record.event_context.clear();
            retain_sample(hour, std::move(sample));
            return summary;
        };
        auto scanned = scan_command_activity(sources[source], until, summarize,
            [&](CommandObservation&& observation) {
                const auto& record = observation.record;
                auto& hour = hour_for(record);
                auto activity_key = observation.text.activity_key;
                if (account(record).empty() || !record.script_block_complete) activity_key += ":" + identity(record);
                auto& activity = hour.activities[activity_key];
                ++activity.count;
                activity.library_class = std::move(observation.text.library_class);
                activity.library_hash = std::move(observation.text.library_hash);
                // A later duplicate can change final time or completeness; move a retained sample with its identity.
                std::optional<Candidate> retained;
                const auto location = sample_locations.find(identity(record));
                if (location != sample_locations.end()) {
                    auto& prior = hours.at(location->second);
                    for (auto at = prior.candidates.begin(); at != prior.candidates.end(); ++at)
                        if (identity(at->record) == identity(record)) {
                            retained = std::move(*at);
                            prior.candidates.erase(at);
                            break;
                        }
                    sample_locations.erase(location);
                }
                if (retained) {
                    auto preview = std::move(retained->record.text);
                    retained->record = record;
                    retained->record.text = std::move(preview);
                    retained->record.event_context.clear();
                    retained->activity = activity_key;
                    retain_sample(hour, std::move(*retained));
                }
            }, stop);
        if (stop.requested()) return result;
        output.obtained = scanned.data.has_value();
        if (scanned.data) {
            output.frequency_complete = scanned.data->frequency_complete;
            output.first_seen = scanned.data->first_seen;
        }
        std::set<std::string> classes;
        for (const auto& [key, hour] : hours) {
            (void)key;
            for (const auto& [name, activity] : hour.activities) {
                (void)name;
                if (!activity.library_class.empty()) classes.insert(activity.library_class);
            }
        }
        std::unordered_set<std::string> known;
        if (!classes.empty()) try { known = library_reference_hashes(classes, stop); }
        catch (const std::exception& error) {
            if (stop.requested()) return result;
            log_failure("standard library activity filter", to_valid_utf8(error.what()));
            output.filter_note = "standard library filtering was unavailable; original activities were retained";
            output.frequency_complete = false;
        }
        for (auto& [key, hour] : hours) {
            (void)key;
            if (stop.requested()) return result;
            for (const auto& [name, activity] : hour.activities) {
                (void)name;
                if (activity.library_hash.empty() || !known.contains(activity.library_hash))
                    hour.value.records += activity.count;
            }
            std::set<std::string> sampled;
            for (auto& candidate : hour.candidates) {
                const auto at = hour.activities.find(candidate.activity);
                if (at == hour.activities.end() || (!at->second.library_hash.empty() && known.contains(at->second.library_hash)) ||
                    !sampled.insert(candidate.activity).second) continue;
                hour.value.samples.push_back({std::move(candidate.record), at->second.count, candidate.activity});
                if (hour.value.samples.size() == kActivitySampleLimit) break;
            }
            if (!hour.activities.empty()) output.hours.push_back(std::move(hour.value));
        }
    }
    return result;
}

} // namespace investigator
