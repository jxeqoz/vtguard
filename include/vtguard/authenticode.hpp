#pragma once

#include "pe.hpp"

#include <wincrypt.h>
#include <mscat.h>
#include <softpub.h>
#include <wintrust.h>

#include <map>
#include <mutex>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace vtguard::authenticode {

enum class signature_kind {
    none,
    embedded,
    catalog,
};

struct signature {
    signature_kind kind = signature_kind::none;
    bool trusted = false;
    LONG status = TRUST_E_NOSIGNATURE;
    std::wstring signer;
};

inline std::string_view to_string(signature_kind kind) noexcept
{
    switch (kind) {
    case signature_kind::none: return "unsigned";
    case signature_kind::embedded: return "embedded";
    case signature_kind::catalog: return "catalog";
    }
    return "unknown";
}

inline std::wstring signer_of(HANDLE state_data)
{
    CRYPT_PROVIDER_DATA* provider = WTHelperProvDataFromStateData(state_data);
    if (!provider) {
        return {};
    }
    CRYPT_PROVIDER_SGNR* signer = WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
    if (!signer || !signer->csCertChain || !signer->pasCertChain || !signer->pasCertChain[0].pCert) {
        return {};
    }
    wchar_t name[256]{};
    CertGetNameStringW(signer->pasCertChain[0].pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name, static_cast<DWORD>(std::size(name)));
    return name;
}

inline LONG run_trust(WINTRUST_DATA& data, std::wstring& signer)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);
    if (status == ERROR_SUCCESS) {
        signer = signer_of(data.hWVTStateData);
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);
    return status;
}

inline signature verify_embedded(const std::wstring& path)
{
    signature result;
    WINTRUST_FILE_INFO file{};
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = path.c_str();
    WINTRUST_DATA data{};
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file;
    result.status = run_trust(data, result.signer);
    result.trusted = result.status == ERROR_SUCCESS;
    result.kind = result.trusted ? signature_kind::embedded : signature_kind::none;
    return result;
}

inline signature verify_catalog(const std::wstring& path)
{
    signature result;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return result;
    }
    HCATADMIN admin = nullptr;
    if (!CryptCATAdminAcquireContext2(&admin, nullptr, L"SHA256", nullptr, 0)) {
        CloseHandle(file);
        return result;
    }
    DWORD hash_size = 0;
    CryptCATAdminCalcHashFromFileHandle2(admin, file, &hash_size, nullptr, 0);
    std::vector<BYTE> hash(hash_size);
    HCATINFO catalog = nullptr;
    if (hash_size && CryptCATAdminCalcHashFromFileHandle2(admin, file, &hash_size, hash.data(), 0)) {
        catalog = CryptCATAdminEnumCatalogFromHash(admin, hash.data(), hash_size, 0, nullptr);
    }
    if (catalog) {
        CATALOG_INFO info{};
        info.cbStruct = sizeof(info);
        if (CryptCATCatalogInfoFromContext(catalog, &info, 0)) {
            std::wstring tag;
            for (BYTE value : hash) {
                tag += std::format(L"{:02X}", value);
            }
            WINTRUST_CATALOG_INFO member{};
            member.cbStruct = sizeof(member);
            member.pcwszCatalogFilePath = info.wszCatalogFile;
            member.pcwszMemberFilePath = path.c_str();
            member.pcwszMemberTag = tag.c_str();
            member.pbCalculatedFileHash = hash.data();
            member.cbCalculatedFileHash = hash_size;
            member.hMemberFile = file;
            WINTRUST_DATA data{};
            data.dwUnionChoice = WTD_CHOICE_CATALOG;
            data.pCatalog = &member;
            result.status = run_trust(data, result.signer);
            result.trusted = result.status == ERROR_SUCCESS;
            result.kind = result.trusted ? signature_kind::catalog : signature_kind::none;
        }
        CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
    }
    CryptCATAdminReleaseContext(admin, 0);
    CloseHandle(file);
    return result;
}

inline signature verify_file(const std::wstring& path)
{
    static std::mutex cache_mutex;
    static std::map<std::wstring, signature> cache;
    {
        std::scoped_lock lock(cache_mutex);
        auto found = cache.find(path);
        if (found != cache.end()) {
            return found->second;
        }
    }
    signature result = verify_embedded(path);
    if (!result.trusted) {
        signature catalog = verify_catalog(path);
        if (catalog.trusted) {
            result = catalog;
        }
    }
    std::scoped_lock lock(cache_mutex);
    cache.emplace(path, result);
    return result;
}

inline std::string describe(const signature& value)
{
    if (!value.trusted) {
        return std::format("unsigned or untrusted (0x{:08x})", static_cast<std::uint32_t>(value.status));
    }
    return std::format("{} signature, signer \"{}\"", to_string(value.kind), narrow(value.signer));
}

}
