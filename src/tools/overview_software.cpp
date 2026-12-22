#include "tools/overview.h"

#include "data/file.h"
#include "store.h"

#include <algorithm>
#include <array>
#include <filesystem>
#include <format>
#include <iterator>

namespace investigator {
namespace {
constexpr std::size_t kSoftwareAncestorLimit = 32;
constexpr std::size_t kSoftwareParentLimit = 64;
constexpr std::size_t kSoftwareDirectoryLimit = 512;
constexpr std::size_t kSoftwareWorkLimit = 32768;

std::string common_software_directory(const std::filesystem::path& image, std::wstring_view installation) {
    std::filesystem::path inferred;
    if (!installation.empty()) {
        inferred = std::filesystem::path(installation);
    } else for (auto child = image.parent_path(); !child.empty();) {
        // Walking outward lets a real outer software root override similarly named inner folders.
        const auto anchor = child.parent_path();
        if (anchor.empty() || anchor == child) break;
        const auto name = fold_case(anchor.filename().wstring());
        const bool appdata = (name == L"LOCAL" || name == L"ROAMING") &&
            fold_case(anchor.parent_path().filename().wstring()) == L"APPDATA";
        const bool program_files = name == L"PROGRAM FILES" || name == L"PROGRAM FILES (X86)";
        const bool program_data = name == L"PROGRAMDATA";
        if (appdata || program_files || program_data) {
            const auto child_name = fold_case(child.filename().wstring());
            if ((appdata && child_name == L"TEMP") || (program_files && child_name == L"COMMON FILES")) {
                // Shared locations invalidate inner guesses, but an outer software root may still apply.
                inferred.clear();
                child = anchor;
                continue;
            }
            auto root = child;
            if ((appdata && (child_name == L"PROGRAMS" || child_name == L"PACKAGES")) ||
                (program_files && child_name == L"WINDOWSAPPS")) {
                const auto relative = image.lexically_relative(child);
                auto next = relative.begin();
                if (next == relative.end()) { child = anchor; continue; }
                root /= *next;
                // A container must contain a directory before the image filename.
                if (++next == relative.end()) { child = anchor; continue; }
            }
            inferred = std::move(root);
        }
        child = anchor;
    }
    while (!inferred.empty() && inferred != inferred.root_path() && inferred.filename().empty()) inferred = inferred.parent_path();
    return to_utf8(inferred.wstring());
}


bool app_version(std::wstring_view name) {
    return name.starts_with(L"APP-") && name.size() > 4 && name[4] >= L'0' && name[4] <= L'9';
}

bool inno_uninstaller(std::wstring_view name) {
    return name.size() == 12 && name.starts_with(L"UNINS") && name.ends_with(L".EXE") &&
        std::ranges::all_of(name.substr(5, 3), [](wchar_t c) { return c >= L'0' && c <= L'9'; });
}

// UNC share roots cannot be queried as ordinary directory entries. Volume-GUID
// roots are local namespace roots, not UNC server/share pairs.
std::wstring_view namespace_boundary(std::wstring_view path) {
    if (starts_with_ignore_case(path, LR"(\\?\Volume{)")) {
        const auto end = path.find(L'}');
        if (end != std::wstring_view::npos && (end + 1 == path.size() || path[end + 1] == L'\\'))
            return path.substr(0, end + 1);
        return {};
    }
    if (!path.starts_with(LR"(\\)") || path.starts_with(LR"(\\?\)") || path.starts_with(LR"(\\.\)")) return {};
    const auto server = path.find(L'\\', 2);
    if (server == std::wstring_view::npos || server == 2 || server + 1 == path.size()) return {};
    const auto share = path.find(L'\\', server + 1);
    if (share == server + 1) return {};
    return path.substr(0, share);
}

bool profile_directory(const std::filesystem::path& path, const std::filesystem::path& profile) {
    const auto spelling = path.wstring();
    return equals_ignore_case(spelling, profile.wstring()) ||
        equals_ignore_case(spelling, (profile / L"Downloads").wstring()) ||
        equals_ignore_case(spelling, (profile / L"Desktop").wstring()) ||
        equals_ignore_case(spelling, (profile / L"AppData" / L"Local" / L"Temp").wstring()) ||
        equals_ignore_case(spelling, (profile / L"AppData" / L"Roaming" / L"Temp").wstring());
}

bool shared_directory(const std::filesystem::path& path) {
    if (path == path.root_path()) return true;
    const auto spelling = path.wstring();
    const auto boundary = namespace_boundary(spelling);
    if (!boundary.empty() && equals_ignore_case(spelling, boundary)) return true;
    const auto name = fold_case(path.filename().wstring());
    if (name == L"COMMON FILES") {
        const auto parent = path.parent_path();
        const auto parent_name = fold_case(parent.filename().wstring());
        const auto base = parent.parent_path();
        const auto root_name = base.root_name().wstring();
        const auto base_spelling = base.wstring();
        const bool drive_root = root_name.size() == 2 && root_name[1] == L':' && base == base.root_path();
        const bool guid_root = starts_with_ignore_case(base_spelling, LR"(\\?\Volume{)") &&
            equals_ignore_case(base_spelling, namespace_boundary(base_spelling));
        if ((parent_name == L"PROGRAM FILES" || parent_name == L"PROGRAM FILES (X86)") &&
            (drive_root || guid_root)) return true;
    }
    constexpr std::array variables{L"TEMP", L"TMP", L"USERPROFILE", L"PUBLIC", L"PROGRAMDATA",
        L"APPDATA", L"LOCALAPPDATA", L"ProgramFiles", L"ProgramFiles(x86)", L"CommonProgramFiles", L"CommonProgramFiles(x86)"};
    for (const auto variable : variables) {
        const auto size = GetEnvironmentVariableW(variable, nullptr, 0);
        if (!size) continue;
        std::wstring value(size, L'\0');
        const auto copied = GetEnvironmentVariableW(variable, value.data(), size);
        if (!copied || copied >= size) continue;
        value.resize(copied);
        if (value.find(L'%') != std::wstring::npos) continue;
        const auto normalized = device_path_to_dos(value);
        if (!normalized) continue;
        auto directory = std::filesystem::path(*normalized);
        while (directory != directory.root_path() && directory.filename().empty()) directory = directory.parent_path();
        if (std::wstring_view(variable) == L"USERPROFILE" ? profile_directory(path, directory) :
            equals_ignore_case(spelling, directory.wstring())) return true;
    }
    return false;
}
} // namespace

std::vector<std::wstring> collect_installation_directories(StopEvents stop) {
    std::vector<std::wstring> directories;
    std::set<std::wstring> seen;
    DevicePathMappings mappings;
    std::vector<std::string> roots{
        "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        "HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"};
    auto profiles = profile_sids(stop);
    if (profiles.data) for (const auto& sid : profiles.data->names) {
        if (stop.requested()) break;
        const auto mounted = registry_key_exists("HKU\\" + sid);
        if (mounted.data && *mounted.data)
            roots.push_back("HKU\\" + sid + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
    }
    for (const auto& root : roots) {
        if (stop.requested()) break;
        auto keys = query_subkeys(root, stop);
        if (!keys.data || !*keys.data) continue;
        for (const auto& name : (**keys.data).names) {
            if (stop.requested()) break;
            const auto key = root + "\\" + name;
            auto read = query_value(key, "InstallLocation");
            if (!read.data || !*read.data) continue;
            const auto& value = **read.data;
            if (value.type != REG_SZ && value.type != REG_EXPAND_SZ) {
                log_failure(std::format("decoding registry {} value InstallLocation", key), "expected REG_SZ or REG_EXPAND_SZ");
                continue;
            }
            if (!value.text || value.text->empty() || value.text->find('%') != std::string::npos) continue;
            const auto normalized = device_path_to_dos(to_utf16(*value.text), &mappings);
            if (!normalized) continue;
            auto directory = std::filesystem::path(*normalized);
            while (directory != directory.root_path() && directory.filename().empty()) directory = directory.parent_path();
            auto path = directory.wstring();
            if (seen.insert(fold_case(path)).second) directories.push_back(std::move(path));
        }
    }
    std::stable_sort(directories.begin(), directories.end(), [](const auto& a, const auto& b) {
        return a.size() > b.size();
    });
    return directories;
}

std::wstring_view installed_for_path(std::string_view path, std::span<const std::wstring> roots) {
    if (path.find('%') != std::string_view::npos) return {};
    const auto normalized = device_path_to_dos(to_utf16(path));
    if (!normalized) return {};
    for (const auto& root : roots)
        if (path_under(*normalized, root, false)) return root;
    return {};
}

SoftwareDirectoryResolver::SoftwareDirectoryResolver(StopEvents stop) : stop_(stop) {}

std::optional<std::uint32_t> SoftwareDirectoryResolver::attributes(const std::wstring& path) {
    if (stop_.requested()) return std::nullopt;
    const auto key = fold_case(path);
    const auto known = attributes_.find(key);
    if (known != attributes_.end()) {
        if (known->second && !(*known->second & FILE_ATTRIBUTE_REPARSE_POINT)) return known->second;
        return std::nullopt;
    }
    // Metadata APIs follow intermediate junctions. Establish every uncached parent
    // inside this source namespace; never query a UNC server/share as a directory.
    const auto boundary = namespace_boundary(path);
    std::vector<std::filesystem::path> pending;
    auto current = std::filesystem::path(path);
    while (!current.empty()) {
        if (!boundary.empty() && equals_ignore_case(current.wstring(), boundary)) break;
        const auto found = attributes_.find(fold_case(current.wstring()));
        if (found != attributes_.end()) {
            if (!found->second || !(*found->second & FILE_ATTRIBUTE_DIRECTORY) ||
                (*found->second & FILE_ATTRIBUTE_REPARSE_POINT)) return std::nullopt;
            break;
        }
        if (pending.size() == kSoftwareParentLimit) return std::nullopt;
        pending.push_back(current);
        const auto parent = current.parent_path();
        if (parent == current) break;
        current = parent;
    }
    if (pending.empty()) return std::nullopt;
    for (auto at = pending.rbegin(); at != pending.rend(); ++at) {
        if (stop_.requested() || work_ == kSoftwareWorkLimit) return std::nullopt;
        ++work_;
        const auto spelling = at->wstring();
        const auto result = query_file_entry(to_utf8(spelling));
        const auto value = result.data && *result.data ? (**result.data).attributes : std::nullopt;
        attributes_.emplace(fold_case(spelling), value);
        if (!value || (*value & FILE_ATTRIBUTE_REPARSE_POINT) ||
            (std::next(at) != pending.rend() && !(*value & FILE_ATTRIBUTE_DIRECTORY))) return std::nullopt;
    }
    return attributes_.at(key);
}

bool SoftwareDirectoryResolver::file(const std::wstring& path) {
    const auto value = attributes(path);
    return value && !(*value & FILE_ATTRIBUTE_DIRECTORY);
}

bool SoftwareDirectoryResolver::directory(const std::wstring& path) {
    const auto value = attributes(path);
    return value && (*value & FILE_ATTRIBUTE_DIRECTORY);
}

std::vector<std::wstring> SoftwareDirectoryResolver::children(const std::wstring& path) {
    const auto key = fold_case(path);
    if (!directory(path)) return {};
    if (!listed_.contains(key) && !stop_.requested() && work_ < kSoftwareWorkLimit) {
        listed_.insert(key);
        const auto limit = std::min(kSoftwareDirectoryLimit, kSoftwareWorkLimit - work_ - 1);
        ++work_;
        const auto listed = list_directory(to_utf8(path), stop_, limit);
        if (listed.data && *listed.data) for (const auto& entry : (**listed.data).entries) {
            ++work_;
            attributes_.insert_or_assign(fold_case(to_utf16(entry.path)), entry.attributes);
        }
    }
    std::vector<std::wstring> names;
    const auto prefix = key + L'\\';
    for (auto at = attributes_.lower_bound(prefix); at != attributes_.end() && at->first.starts_with(prefix); ++at) {
        if (stop_.requested()) return {};
        const auto name = std::wstring_view(at->first).substr(prefix.size());
        if (name.find(L'\\') == std::wstring_view::npos && at->second && !(*at->second & FILE_ATTRIBUTE_REPARSE_POINT))
            names.emplace_back(name);
    }
    return names;
}

std::string SoftwareDirectoryResolver::resolve(std::string_view path, std::wstring_view installation) {
    if (stop_.requested()) return {};
    if (path.find('%') != std::string_view::npos) return {};
    const auto normalized = device_path_to_dos(to_utf16(path), &mappings_);
    if (!normalized) return {};
    const auto image = std::filesystem::path(*normalized);
    if (image.filename().empty()) return {};
    const auto common = common_software_directory(image, installation);
    if (!common.empty()) return stop_.requested() ? std::string{} : common;
    const auto selected = [&](const std::filesystem::path& value) {
        return stop_.requested() ? std::string{} : to_utf8(value.wstring());
    };
    if (!profile_roots_) {
        profile_roots_.emplace();
        const auto profiles = query_profiles(stop_);
        if (profiles.data) for (const auto& profile : *profiles.data) {
            if (stop_.requested()) return {};
            if (!profile.profile_path || profile.profile_path->find('%') != std::string::npos) continue;
            const auto normalized_profile = device_path_to_dos(to_utf16(*profile.profile_path), &mappings_);
            if (!normalized_profile) continue;
            auto directory = std::filesystem::path(*normalized_profile);
            while (directory != directory.root_path() && directory.filename().empty()) directory = directory.parent_path();
            profile_roots_->push_back(fold_case(directory.wstring()));
        }
        std::sort(profile_roots_->begin(), profile_roots_->end());
        profile_roots_->erase(std::unique(profile_roots_->begin(), profile_roots_->end()), profile_roots_->end());
    }
    std::filesystem::path application;
    auto root = image.parent_path();
    for (std::size_t depth = 0; !root.empty() && depth < kSoftwareAncestorLimit; ++depth) {
        if (stop_.requested()) return {};
        if (shared_directory(root) || std::ranges::any_of(*profile_roots_, [&](const auto& profile) {
                return profile_directory(root, std::filesystem::path(profile));
            })) break;
        // This checks the carrier's whole directory chain too; a target behind a junction
        // must not be grouped from marker probes outside that lexical carrier path.
        if (!directory(image.parent_path().wstring())) break;
        if (!directory(root.wstring())) break;
        const auto relative = image.lexically_relative(root);
        auto component = relative.begin();
        if (component == relative.end()) break;
        const auto branch = fold_case(component->wstring());
        const bool direct = ++component == relative.end();
        const auto name = fold_case(image.filename().wstring());
        const auto child = [&](std::wstring_view suffix) { return (root / suffix).wstring(); };
        const bool updater = direct && name == L"UPDATE.EXE";

        if (file(child(L"Update.exe"))) {
            if ((branch == L"CURRENT" || updater) && file(child(L"current\\sq.version")))
                return selected(root);
            if ((app_version(branch) || branch == L"PACKAGES" || updater) && file(child(L"packages\\RELEASES"))) {
                bool version = app_version(branch) && directory(child(branch));
                if (!version) for (const auto& entry : children(root.wstring())) {
                    if (app_version(entry) && directory(child(entry))) { version = true; break; }
                }
                if (version) return selected(root);
            }
        }
        if (file(child(L".install4j\\response.varfile")) ||
            (file(child(L"maintenancetool.exe")) && file(child(L"maintenancetool.ini")) && file(child(L"components.xml"))) ||
            (file(child(L"uninstall.exe")) && file(child(L"uninstall.dat"))))
            return selected(root);

        const bool portable = file(child(L"App\\AppInfo\\appinfo.ini"));
        const bool electron = application.empty() &&
            (file(child(L"resources\\app.asar")) || file(child(L"resources\\app\\package.json")));
        const bool unity = application.empty() && file(child(L"UnityPlayer.dll"));
        const bool java = application.empty() && directory(child(L"app")) && directory(child(L"runtime"));
        // Numbered uninstallers and rebranded application launchers need only one
        // bounded shallow listing. Other marker checks remain literal metadata reads.
        const auto entries = children(root.wstring());
        bool launcher = false;
        bool java_application = false;
        bool unity_application = false;
        for (const auto& entry : entries) {
            if (stop_.requested()) return {};
            if (!entry.ends_with(L".EXE") || !file(child(entry))) continue;
            if (inno_uninstaller(entry)) {
                const auto data = entry.substr(0, entry.size() - 4) + L".dat";
                if (file(child(data))) return selected(root);
                continue;
            }
            if (entry == L"UPDATE.EXE" || entry == L"UNINSTALL.EXE" || entry == L"MAINTENANCETOOL.EXE") continue;
            launcher = true;
            const auto stem = entry.substr(0, entry.size() - 4);
            if (java && file(child(L"app\\" + stem + L".cfg"))) java_application = true;
            if (unity && directory(child(stem + L"_Data"))) unity_application = true;
        }
        if (portable && launcher && (branch == L"APP" || branch == L"DATA" || branch == L"OTHER" ||
            (direct && name.ends_with(L".EXE") && name != L"UPDATE.EXE" && name != L"UNINSTALL.EXE" && !inno_uninstaller(name))))
            return selected(root);
        if (application.empty() && ((electron && launcher) || java_application || unity_application)) application = root;
        const auto parent = root.parent_path();
        if (parent == root) break;
        root = parent;
    }
    return selected(application);
}
} // namespace investigator
