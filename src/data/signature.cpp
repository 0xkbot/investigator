#include "data/signature.h"

#include "store.h"
#include "win32_internal.h"

#include <wincrypt.h>
#include <mscat.h>
#include <bcrypt.h>
#include <softpub.h>
#include <wintrust.h>

#include <array>
#include <bit>
#include <format>
#include <utility>

namespace investigator {
namespace {

SignatureState signature_state(LONG status) {
    if (status == ERROR_SUCCESS) return SignatureState::Valid;
    if (status == TRUST_E_NOSIGNATURE || status == TRUST_E_SUBJECT_FORM_UNKNOWN)
        return SignatureState::Unsigned;
    if (status == TRUST_E_PROVIDER_UNKNOWN || status == TRUST_E_ACTION_UNKNOWN || status == TRUST_E_SYSTEM_ERROR)
        return SignatureState::Unchecked;
    return SignatureState::Invalid;
}

std::string signer_from_state(HANDLE state) {
    auto* provider = WTHelperProvDataFromStateData(state);
    if (!provider) return {};
    auto* signer = WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
    if (!signer || !signer->pasCertChain || !signer->csCertChain) return {};
    const auto certificate = signer->pasCertChain[0].pCert;
    if (!certificate) return {};
    const DWORD count = CertGetNameStringW(certificate, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0,
        nullptr, nullptr, 0);
    if (count <= 1) return {};
    std::wstring name(count, L'\0');
    if (!CertGetNameStringW(certificate, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr,
        name.data(), count)) return {};
    name.resize(count - 1);
    return to_utf8(name);
}

LONG trust(WINTRUST_DATA& data, std::string& signer) {
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    const LONG status = WinVerifyTrust(nullptr, &action, &data);
    if (signature_state(status) == SignatureState::Unchecked) {
        const auto path = data.dwUnionChoice == WTD_CHOICE_FILE ?
            data.pFile->pcwszFilePath : data.pCatalog->pcwszMemberFilePath;
        log_failure("WinVerifyTrust " + to_utf8(path), hresult_failure(static_cast<std::uint32_t>(status)));
    }
    // Provider/certificate pointers borrow the verification state; extract a successful
    // signer's name before closing it. Verification failures still require closing state.
    if (status == ERROR_SUCCESS) signer = signer_from_state(data.hWVTStateData);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)WinVerifyTrust(nullptr, &action, &data);
    return status;
}

LONG catalog_trust(const std::wstring& path, HANDLE file, std::string& signer) {
    static const auto functions = [] {
        const auto library = GetModuleHandleW(L"wintrust.dll");
        const auto acquire = library ? std::bit_cast<decltype(&CryptCATAdminAcquireContext2)>(
            GetProcAddress(library, "CryptCATAdminAcquireContext2")) : nullptr;
        const auto hash = library ? std::bit_cast<decltype(&CryptCATAdminCalcHashFromFileHandle2)>(
            GetProcAddress(library, "CryptCATAdminCalcHashFromFileHandle2")) : nullptr;
        return std::pair{acquire, hash};
    }();
    const auto [acquire2, hash2] = functions;
    if (!acquire2 || !hash2) {
        log_failure("binding catalog signature functions", "CryptCATAdminAcquireContext2 or CryptCATAdminCalcHashFromFileHandle2 is unavailable");
        return TRUST_E_SYSTEM_ERROR;
    }
    LONG result = TRUST_E_NOSIGNATURE;
    const auto remember_failure = [&](LONG status) {
        const auto state = signature_state(status);
        if (state == SignatureState::Unchecked ||
            (state == SignatureState::Invalid && signature_state(result) == SignatureState::Unsigned))
            result = status;
    };
    constexpr std::array algorithms{BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA1_ALGORITHM};
    for (const auto algorithm : algorithms) {
        const auto target = to_utf8(algorithm) + " " + to_utf8(path);
        HCATADMIN admin = nullptr;
        if (!acquire2(&admin, nullptr, algorithm, nullptr, 0)) {
            const DWORD error = GetLastError();
            log_failure("CryptCATAdminAcquireContext2 " + target, win32_failure(error));
            remember_failure(TRUST_E_SYSTEM_ERROR);
            continue;
        }
        std::unique_ptr<std::remove_pointer_t<HCATADMIN>,
            decltype([](HCATADMIN handle) { CryptCATAdminReleaseContext(handle, 0); })> owner(admin);
        DWORD size = 0;
        if (!hash2(admin, file, &size, nullptr, 0)) {
            const DWORD error = GetLastError();
            log_failure("CryptCATAdminCalcHashFromFileHandle2 sizing " + target, win32_failure(error));
            remember_failure(TRUST_E_SYSTEM_ERROR);
            continue;
        }
        std::vector<BYTE> hash(size);
        if (!hash2(admin, file, &size, hash.data(), 0)) {
            const DWORD error = GetLastError();
            log_failure("CryptCATAdminCalcHashFromFileHandle2 " + target, win32_failure(error));
            remember_failure(TRUST_E_SYSTEM_ERROR);
            continue;
        }
        hash.resize(size);
        std::wstring tag;
        tag.reserve(hash.size() * 2);
        for (BYTE byte : hash) tag += std::format(L"{:02X}", byte);
        const auto close_catalog = [admin](HCATINFO handle) { CryptCATAdminReleaseCatalogContext(admin, handle, 0); };
        std::unique_ptr<std::remove_pointer_t<HCATINFO>, decltype(close_catalog)> catalog(nullptr, close_catalog);
        for (;;) {
            // Advancing enumeration transfers the previous context to the API.
            HCATINFO previous = catalog.release();
            SetLastError(ERROR_SUCCESS);
            const HCATINFO next = CryptCATAdminEnumCatalogFromHash(admin, hash.data(), size, 0, &previous);
            const DWORD error = next ? ERROR_SUCCESS : GetLastError();
            catalog.reset(next);
            if (!catalog) {
                if (error != ERROR_SUCCESS && error != ERROR_NOT_FOUND) {
                    log_failure("CryptCATAdminEnumCatalogFromHash " + target, win32_failure(error));
                    remember_failure(TRUST_E_SYSTEM_ERROR);
                }
                break;
            }
            CATALOG_INFO info{};
            info.cbStruct = sizeof(info);
            if (!CryptCATCatalogInfoFromContext(catalog.get(), &info, 0)) {
                const DWORD info_error = GetLastError();
                log_failure("CryptCATCatalogInfoFromContext " + target, win32_failure(info_error));
                remember_failure(TRUST_E_SYSTEM_ERROR);
                continue;
            }
            WINTRUST_CATALOG_INFO catalog_info{};
            catalog_info.cbStruct = sizeof(catalog_info);
            catalog_info.pcwszCatalogFilePath = info.wszCatalogFile;
            catalog_info.pcwszMemberTag = tag.c_str();
            catalog_info.pcwszMemberFilePath = path.c_str();
            catalog_info.hMemberFile = file;
            catalog_info.pbCalculatedFileHash = hash.data();
            catalog_info.cbCalculatedFileHash = size;
            catalog_info.hCatAdmin = admin;
            WINTRUST_DATA data{};
            data.dwUnionChoice = WTD_CHOICE_CATALOG;
            data.pCatalog = &catalog_info;
            const LONG status = trust(data, signer);
            if (status == ERROR_SUCCESS) return status;
            remember_failure(status);
        }
    }
    return result;
}

} // namespace

Result<SignatureInfo> verify_file(std::string_view path) {
    Result<SignatureInfo> result;
    const auto wide = to_utf16(path);
    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    if (!GetFileAttributesExW(wide.c_str(), GetFileExInfoStandard, &attributes)) {
        const DWORD error = GetLastError();
        result.data = SignatureInfo{SignatureState::Unchecked, {}, win32_failure(error)};
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) {
            log_failure("GetFileAttributesExW for signature " + std::string(path), win32_failure(error));
            result.gap.insert(std::format("Signature of {} was not checked because the file could not be read.", path));
        }
        return result;
    }
    WINTRUST_FILE_INFO file_info{};
    file_info.cbStruct = sizeof(file_info);
    file_info.pcwszFilePath = wide.c_str();
    WINTRUST_DATA data{};
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file_info;
    std::string signer;
    LONG status = trust(data, signer);
    // Catalog lookup supplements absent embedded signatures only for Windows files;
    // a present invalid signature must not become valid through this fallback.
    if (signature_state(status) == SignatureState::Unsigned && path_in_windows(path)) {
        HANDLE opened = CreateFileW(wide.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE |
            FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (opened != INVALID_HANDLE_VALUE) {
            UniqueHandle file(opened);
            status = catalog_trust(wide, file.get(), signer);
        } else {
            const DWORD error = GetLastError();
            log_failure("CreateFileW catalog signature " + std::string(path), win32_failure(error));
            status = TRUST_E_SYSTEM_ERROR;
        }
    }
    SignatureInfo info{signature_state(status), {}, {}};
    if (info.state == SignatureState::Valid) info.signer = std::move(signer);
    else if (info.state == SignatureState::Invalid || info.state == SignatureState::Unchecked)
        info.reason = hresult_failure(static_cast<std::uint32_t>(status));
    if (info.state == SignatureState::Unchecked)
        result.gap.insert(std::format("Signature of {} was not checked because validation was unavailable: {}.", path, info.reason));
    result.data = std::move(info);
    return result;
}

} // namespace investigator
