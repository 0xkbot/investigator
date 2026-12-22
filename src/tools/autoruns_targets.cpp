#include "tools/autoruns.h"
#include "win32_internal.h"

#include <shellapi.h>
#include <algorithm>
#include <filesystem>

namespace investigator {
namespace {
void append_autorun_target(AutorunTargets& targets, AutorunTarget target) {
    if (!target.path.empty()) {
        const auto found = std::ranges::find_if(targets.targets, [&](const auto& existing) {
            return equals_ignore_case(to_utf16(existing.path), to_utf16(target.path));
        });
        if (found != targets.targets.end()) {
            if (found->kind == AutorunTargetKind::Unresolved) found->kind = target.kind;
            return;
        }
    }
    targets.targets.push_back(std::move(target));
}
}

AutorunTargets autorun_targets(std::string_view command) {
    auto parsed = split_command_line(to_utf16(command));
    if (parsed.executable.empty()) return {};
    const auto expand = [&](const std::wstring& value) {
        auto expanded = expand_system_variables(value);
        return expanded.data && *expanded.data ? **expanded.data : value;
    };
    const auto resolve = [&](std::wstring_view value) {
        auto path = value.empty() ? std::wstring{} : expand(std::wstring(value));
        if (!path.empty() && path.find_first_of(L"\\/") == std::wstring::npos) {
            const DWORD length = SearchPathW(nullptr, path.c_str(), nullptr, 0, nullptr, nullptr);
            if (length) {
                std::wstring full(length, L'\0');
                if (SearchPathW(nullptr, path.c_str(), nullptr, length, full.data(), nullptr)) {
                    full.resize(wcslen(full.c_str()));
                    path = std::move(full);
                }
            }
        }
        return device_path_to_dos(path);
    };
    constexpr std::array script_extensions{L".PS1", L".PSM1", L".PSD1", L".BAT", L".CMD", L".VBS", L".VBE",
        L".JS", L".JSE", L".WSF", L".WSH", L".HTA", L".SCT"};
    const auto script_carrier = [&](std::wstring_view value) {
        const auto folded = fold_case(value);
        if (folded.starts_with(L"JAVASCRIPT:") || folded.starts_with(L"VBSCRIPT:")) return true;
        const auto extension = fold_case(std::filesystem::path(value.substr(0, value.find_first_of(L"?#"))).extension().wstring());
        return std::ranges::any_of(script_extensions, [&](const auto* suffix) { return extension == suffix; });
    };
    const auto executable = expand(parsed.executable);
    auto launcher = fold_case(std::filesystem::path(executable).filename().wstring());
    if (launcher.ends_with(L".EXE")) launcher.resize(launcher.size() - 4);
    const bool interpreter = launcher == L"POWERSHELL" || launcher == L"PWSH" || launcher == L"CMD" ||
        launcher == L"WSCRIPT" || launcher == L"CSCRIPT" || launcher == L"MSHTA";
    const bool dll_loader = launcher == L"RUNDLL32" || launcher == L"REGSVR32";
    // A launcher is not evidence of its payload. Known hosts must locate the
    // script/DLL themselves; an unresolved payload cannot inherit host signing.
    std::wstring target = interpreter || dll_loader ? std::wstring{} : executable;
    bool additional_payload = false, explicit_script = false, inline_script = false, direct_program = false;
    int count = 0;
    int script_text_argument = -1;
    auto tokenized = quote_windows_argument(parsed.executable);
    if (!parsed.arguments.empty()) tokenized += L" " + parsed.arguments;
    LPWSTR* words = CommandLineToArgvW(tokenized.c_str(), &count);
    std::unique_ptr<wchar_t*, decltype(&LocalFree)> words_owner(words, &LocalFree);
    if (words && (interpreter || dll_loader)) {
        if (launcher == L"RUNDLL32" && count > 1) {
            target = words[1];
            explicit_script = script_carrier(target);
            const auto comma = target.find(L',');
            if (comma == std::wstring::npos) additional_payload = true;
            else {
                const auto entry = target.substr(comma + 1);
                const auto entry_start = entry.find_first_not_of(L" \t");
                const auto parameters = entry_start == std::wstring::npos ? std::wstring::npos :
                    entry.find_first_of(L" \t", entry_start);
                const auto payload_start = parameters == std::wstring::npos ? std::wstring::npos :
                    entry.find_first_not_of(L" \t", parameters);
                additional_payload = entry_start == std::wstring::npos || payload_start != std::wstring::npos;
                const auto payload = payload_start == std::wstring::npos ? std::wstring{} : entry.substr(payload_start);
                target.resize(comma);
                if (script_carrier(payload)) { explicit_script = true; target = payload; }
            }
            if (count > 2) {
                additional_payload = true;
                for (int i = 2; i < count; ++i) if (script_carrier(words[i])) {
                    explicit_script = true;
                    target = words[i];
                    break;
                }
            }
        } else if (launcher == L"REGSVR32") {
            unsigned files = 0;
            std::wstring payload;
            for (int i = 1; i < count; ++i) {
                const auto argument = fold_case(words[i]);
                if ((argument.starts_with(L"/I:") || argument.starts_with(L"-I:")) && argument.size() > 3) {
                    additional_payload = true;
                    payload = std::wstring(words[i]).substr(3);
                } else if (words[i][0] != L'/' && words[i][0] != L'-') { target = words[i]; ++files; }
            }
            additional_payload |= files > 1;
            if (script_carrier(payload)) { explicit_script = true; target = std::move(payload); }
        } else if (launcher == L"POWERSHELL" || launcher == L"PWSH") {
            for (int i = 1; i + 1 < count; ++i) {
                if (equals_ignore_case(words[i], L"-Command") || equals_ignore_case(words[i], L"-c") ||
                    equals_ignore_case(words[i], L"-EncodedCommand") || equals_ignore_case(words[i], L"-ec") ||
                    equals_ignore_case(words[i], L"-e")) {
                    inline_script = true;
                    script_text_argument = i + 1;
                    break;
                }
                if (equals_ignore_case(words[i], L"-File") || equals_ignore_case(words[i], L"-f")) {
                    target = words[i + 1];
                    break;
                }
            }
        } else if (launcher == L"CMD") {
            inline_script = count > 2 && (equals_ignore_case(words[1], L"/c") || equals_ignore_case(words[1], L"/k"));
            if (inline_script && std::wstring_view(words[2]).find_first_of(L" \t") != std::wstring_view::npos &&
                !std::filesystem::path(words[2]).is_absolute()) script_text_argument = 2;
            if (inline_script && script_carrier(words[2])) {
                bool plain = true;
                for (int i = 2; i < count; ++i)
                    plain &= std::wstring_view(words[i]).find_first_of(L"&|<>^()%!\r\n") == std::wstring_view::npos;
                if (plain) { target = words[2]; inline_script = false; }
            }
            if (inline_script && count == 3) {
                const auto nested = split_command_line(words[2]);
                const auto suffix = std::filesystem::path(nested.executable).extension().wstring();
                if (!nested.arguments.empty()) script_text_argument = 2;
                if (nested.arguments.empty() && (equals_ignore_case(suffix, L".exe") || equals_ignore_case(suffix, L".com"))) {
                    target = nested.executable;
                    direct_program = true;
                    inline_script = false;
                }
            }
        } else {
            for (int i = 1; i < count; ++i)
                if (words[i][0] != L'/' && words[i][0] != L'-') { target = words[i]; break; }
        }
    }
    const auto normalized = resolve(target);
    const auto path = normalized ? *normalized : target.empty() ? std::wstring{} : expand(target);
    AutorunTarget result{normalized ? to_utf8(path) : std::string{}, {}, {}, AutorunTargetKind::Unresolved};
    const auto extension = fold_case(std::filesystem::path(path).extension().wstring());
    constexpr std::array executable_extensions{L".EXE", L".COM", L".DLL", L".SYS", L".SCR", L".CPL", L".OCX", L".DRV"};
    if ((interpreter && !direct_program) || explicit_script || script_carrier(path))
        result.kind = AutorunTargetKind::Script;
    else if (!additional_payload && normalized && std::ranges::any_of(executable_extensions, [&](const auto* value) { return extension == value; }))
        result.kind = AutorunTargetKind::Executable;
    const bool remote_script = interpreter && (target.starts_with(L"http:") || target.starts_with(L"https:") ||
        target.starts_with(L"javascript:") || target.starts_with(L"vbscript:"));
    const bool complete = !additional_payload &&
        ((result.kind != AutorunTargetKind::Unresolved && !result.path.empty()) || inline_script || remote_script);
    AutorunTargets results{{std::move(result)}, complete};
    if (!words) {
        results.targets.push_back({{}, {}, {}, AutorunTargetKind::Unresolved});
        results.complete = false;
        return results;
    }
    // Independent EXE/DLL arguments are file observations, not proof of execution.
    // Do not reinterpret inline script text or option assignments as file paths.
    for (int i = 0; i < count; ++i) {
        if (i == script_text_argument) continue;
        std::wstring_view file(words[i]);
        if (file.empty() || file.front() == L'-' || (file.front() == L'/' && !file.starts_with(L"//"))) continue;
        const auto comma = file.find(L',');
        if (launcher == L"RUNDLL32" && i == 1 && comma != std::wstring_view::npos && equals_ignore_case(
                std::filesystem::path(file.substr(0, comma)).extension().wstring(), L".dll"))
            file = file.substr(0, comma);
        const auto suffix = std::filesystem::path(file).extension().wstring();
        if (!equals_ignore_case(suffix, L".exe") && !equals_ignore_case(suffix, L".dll")) continue;
        if (!std::filesystem::path(file).is_absolute() && file.find(L'=') != std::wstring_view::npos) continue;
        const auto located = resolve(file);
        if (!located) {
            results.targets.push_back({{}, {}, {}, AutorunTargetKind::Unresolved});
            results.complete = false;
            continue;
        }
        append_autorun_target(results, {to_utf8(*located), {}, {}, AutorunTargetKind::Executable});
    }
    return results;
}

bool valid_signed_targets(const AutorunTargets& targets) {
    return targets.complete && !targets.targets.empty() && std::ranges::all_of(targets.targets, [](const auto& target) {
        return !target.path.empty() && target.signature && target.signature->state == SignatureState::Valid;
    });
}

void verify_autorun_targets(AutorunTargets& targets, StopEvents stop) {
    for (auto& target : targets.targets) {
        if (stop.requested()) {
            targets.complete = false;
            break;
        }
        if (target.path.empty() || target.kind == AutorunTargetKind::Unresolved) continue;
        auto signature = verify_file(target.path);
        if (signature.data) target.signature = std::move(*signature.data);
    }
}

AutorunTargets service_targets(const ServiceRecord& service) {
    if (!service.image_path_known) return {};
    auto targets = autorun_targets(service.image_path);
    const auto parsed = split_command_line(to_utf16(service.image_path));
    auto expanded = expand_system_variables(parsed.executable);
    const auto executable = expanded.data && *expanded.data ? **expanded.data : parsed.executable;
    const auto launcher = fold_case(std::filesystem::path(executable).filename().wstring());
    if (launcher == L"SVCHOST.EXE" || launcher == L"SVCHOST") {
        AutorunTargets loaded;
        if (service.service_dll && *service.service_dll && !(**service.service_dll).empty())
            loaded = autorun_targets(to_utf8(quote_windows_argument(to_utf16(**service.service_dll))));
        else loaded.targets.push_back({{}, {}, {}, AutorunTargetKind::Unresolved});
        loaded.complete &= !targets.targets.empty() && std::ranges::all_of(targets.targets, [](const auto& target) {
            return !target.path.empty() && target.kind != AutorunTargetKind::Unresolved;
        });
        for (auto& target : targets.targets) append_autorun_target(loaded, std::move(target));
        targets = std::move(loaded);
    }
    if (service_configuration_conflict(service) ||
        (service.registry_differences.image_path && !service.registry_differences.image_path->equivalent.has_value()))
        targets.complete = false;
    return targets;
}

bool service_configuration_conflict(const ServiceRecord& service) {
    const auto& differences = service.registry_differences;
    const auto numbers_differ = [](const auto& difference) {
        return difference && difference->scm && difference->registry && *difference->scm != *difference->registry;
    };
    return (differences.image_path && differences.image_path->equivalent == false) ||
        (differences.account && differences.account->equivalent == false) ||
        numbers_differ(differences.start_type) || numbers_differ(differences.service_type);
}

} // namespace investigator
