#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vtguard {

using address = std::uintptr_t;
using vtable_pointer = const void* const*;

inline address to_address(const void* pointer) noexcept
{
    return reinterpret_cast<address>(pointer);
}

template <typename T>
inline T* from_address(address value) noexcept
{
    return reinterpret_cast<T*>(value);
}

inline bool try_copy(const void* source, void* destination, std::size_t size) noexcept
{
    __try {
        std::memcpy(destination, source, size);
        return true;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return false;
    }
}

template <typename T>
inline bool try_load(address source, T& destination) noexcept
{
    __try {
        std::memcpy(&destination, reinterpret_cast<const void*>(source), sizeof(T));
        return true;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return false;
    }
}

template <typename T>
inline std::optional<T> try_read(address source) noexcept
{
    T value{};
    if (!try_load(source, value)) {
        return std::nullopt;
    }
    return value;
}

inline std::string narrow(std::wstring_view text)
{
    if (text.empty()) {
        return {};
    }
    int length = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    std::string result(static_cast<std::size_t>(length), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), length, nullptr, nullptr);
    return result;
}

inline std::wstring file_name_of(std::wstring_view path)
{
    auto separator = path.find_last_of(L"\\/");
    return std::wstring(separator == std::wstring_view::npos ? path : path.substr(separator + 1));
}

inline bool iequals(std::wstring_view left, std::wstring_view right) noexcept
{
    return left.size() == right.size() &&
           CompareStringOrdinal(left.data(), static_cast<int>(left.size()), right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

constexpr DWORD protection_mask = 0xFF;

inline bool protection_is_writable(DWORD protection) noexcept
{
    DWORD base = protection & protection_mask;
    return base == PAGE_READWRITE || base == PAGE_WRITECOPY || base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

inline bool protection_is_executable(DWORD protection) noexcept
{
    DWORD base = protection & protection_mask;
    return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

inline std::string protection_name(DWORD protection)
{
    std::string name;
    switch (protection & protection_mask) {
    case PAGE_NOACCESS: name = "PAGE_NOACCESS"; break;
    case PAGE_READONLY: name = "PAGE_READONLY"; break;
    case PAGE_READWRITE: name = "PAGE_READWRITE"; break;
    case PAGE_WRITECOPY: name = "PAGE_WRITECOPY"; break;
    case PAGE_EXECUTE: name = "PAGE_EXECUTE"; break;
    case PAGE_EXECUTE_READ: name = "PAGE_EXECUTE_READ"; break;
    case PAGE_EXECUTE_READWRITE: name = "PAGE_EXECUTE_READWRITE"; break;
    case PAGE_EXECUTE_WRITECOPY: name = "PAGE_EXECUTE_WRITECOPY"; break;
    default: name = std::format("0x{:x}", protection & protection_mask); break;
    }
    if (protection & PAGE_GUARD) {
        name += "|PAGE_GUARD";
    }
    return name;
}

inline std::optional<MEMORY_BASIC_INFORMATION> query_memory(address value) noexcept
{
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(from_address<const void>(value), &info, sizeof(info)) != sizeof(info) || info.State != MEM_COMMIT) {
        return std::nullopt;
    }
    return info;
}

inline bool is_executable_memory(address value) noexcept
{
    auto info = query_memory(value);
    return info && protection_is_executable(info->Protect) && !(info->Protect & PAGE_GUARD);
}

struct section {
    std::string name;
    address begin = 0;
    address end = 0;
    std::uint32_t characteristics = 0;

    bool contains(address value) const noexcept { return value >= begin && value < end; }
    bool executable() const noexcept { return (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0; }
    bool writable() const noexcept { return (characteristics & IMAGE_SCN_MEM_WRITE) != 0; }
    bool readonly_data() const noexcept
    {
        return !executable() && !writable() && (characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) != 0;
    }
    DWORD expected_protection() const noexcept
    {
        if (executable()) {
            return writable() ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
        }
        return writable() ? PAGE_READWRITE : PAGE_READONLY;
    }
};

inline const IMAGE_NT_HEADERS64* nt_headers_of(address base) noexcept
{
    auto dos = try_read<IMAGE_DOS_HEADER>(base);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
        return nullptr;
    }
    address nt_address = base + static_cast<address>(dos->e_lfanew);
    auto nt = try_read<IMAGE_NT_HEADERS64>(nt_address);
    if (!nt || nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return nullptr;
    }
    return from_address<const IMAGE_NT_HEADERS64>(nt_address);
}

class module_view {
public:
    static std::optional<module_view> from_handle(HMODULE handle)
    {
        if (!handle) {
            return std::nullopt;
        }
        address base = to_address(handle);
        const IMAGE_NT_HEADERS64* nt = nt_headers_of(base);
        if (!nt) {
            return std::nullopt;
        }
        module_view view;
        view.handle_ = handle;
        view.base_ = base;
        view.size_ = nt->OptionalHeader.SizeOfImage;
        view.time_stamp_ = nt->FileHeader.TimeDateStamp;
        const IMAGE_SECTION_HEADER* headers = IMAGE_FIRST_SECTION(nt);
        for (WORD index = 0; index < nt->FileHeader.NumberOfSections; ++index) {
            const IMAGE_SECTION_HEADER& header = headers[index];
            section entry;
            entry.name.assign(reinterpret_cast<const char*>(header.Name), strnlen(reinterpret_cast<const char*>(header.Name), IMAGE_SIZEOF_SHORT_NAME));
            DWORD virtual_size = header.Misc.VirtualSize ? header.Misc.VirtualSize : header.SizeOfRawData;
            entry.begin = base + header.VirtualAddress;
            entry.end = entry.begin + virtual_size;
            entry.characteristics = header.Characteristics;
            view.sections_.push_back(std::move(entry));
        }
        return view;
    }

    static std::optional<module_view> from_address(const void* pointer)
    {
        HMODULE handle = nullptr;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                static_cast<LPCWSTR>(pointer), &handle)) {
            return std::nullopt;
        }
        return from_handle(handle);
    }

    static std::optional<module_view> from_address(address value) { return from_address(::vtguard::from_address<const void>(value)); }

    static std::optional<module_view> from_name(const wchar_t* name) { return from_handle(GetModuleHandleW(name)); }

    HMODULE handle() const noexcept { return handle_; }
    address base() const noexcept { return base_; }
    std::size_t size() const noexcept { return size_; }
    std::uint32_t time_stamp() const noexcept { return time_stamp_; }
    const std::vector<section>& sections() const noexcept { return sections_; }

    bool contains(address value) const noexcept { return value >= base_ && value < base_ + size_; }

    const section* section_of(address value) const noexcept
    {
        for (const section& entry : sections_) {
            if (entry.contains(value)) {
                return &entry;
            }
        }
        return nullptr;
    }

    bool is_executable(address value) const noexcept
    {
        const section* entry = section_of(value);
        return entry && entry->executable();
    }

    bool is_readonly_data(address value) const noexcept
    {
        const section* entry = section_of(value);
        return entry && entry->readonly_data();
    }

    std::uint32_t rva_of(address value) const noexcept { return static_cast<std::uint32_t>(value - base_); }

    std::wstring path() const
    {
        std::wstring buffer(MAX_PATH, L'\0');
        for (;;) {
            DWORD length = GetModuleFileNameW(handle_, buffer.data(), static_cast<DWORD>(buffer.size()));
            if (length == 0) {
                return {};
            }
            if (length < buffer.size()) {
                buffer.resize(length);
                return buffer;
            }
            buffer.resize(buffer.size() * 2);
        }
    }

    std::wstring file_name() const { return file_name_of(path()); }
    std::string name() const { return narrow(file_name()); }

    bool operator==(const module_view& other) const noexcept { return handle_ == other.handle_; }

private:
    HMODULE handle_ = nullptr;
    address base_ = 0;
    std::size_t size_ = 0;
    std::uint32_t time_stamp_ = 0;
    std::vector<section> sections_;
};

inline bool same_module(address left, address right)
{
    auto first = module_view::from_address(left);
    auto second = module_view::from_address(right);
    return first && second && *first == *second;
}

inline std::optional<std::string> nearest_export(const module_view& module, address value)
{
    const IMAGE_NT_HEADERS64* nt = nt_headers_of(module.base());
    if (!nt) {
        return std::nullopt;
    }
    const IMAGE_DATA_DIRECTORY& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!directory.VirtualAddress || !directory.Size) {
        return std::nullopt;
    }
    auto* exports = from_address<const IMAGE_EXPORT_DIRECTORY>(module.base() + directory.VirtualAddress);
    auto* functions = from_address<const DWORD>(module.base() + exports->AddressOfFunctions);
    auto* names = from_address<const DWORD>(module.base() + exports->AddressOfNames);
    auto* ordinals = from_address<const WORD>(module.base() + exports->AddressOfNameOrdinals);
    std::uint32_t target = module.rva_of(value);
    std::uint32_t best_rva = 0;
    const char* best_name = nullptr;
    for (DWORD index = 0; index < exports->NumberOfNames; ++index) {
        std::uint32_t function_rva = functions[ordinals[index]];
        if (function_rva <= target && function_rva >= best_rva) {
            best_rva = function_rva;
            best_name = from_address<const char>(module.base() + names[index]);
        }
    }
    constexpr std::uint32_t max_symbol_distance = 0x400;
    if (!best_name || target - best_rva > max_symbol_distance) {
        return std::nullopt;
    }
    return std::format("{}+0x{:x}", best_name, target - best_rva);
}

inline std::string describe_address(address value)
{
    if (!value) {
        return "null";
    }
    if (auto module = module_view::from_address(value)) {
        const section* entry = module->section_of(value);
        std::string text = std::format("{}+0x{:x}", module->name(), value - module->base());
        if (entry && entry->executable()) {
            if (auto symbol = nearest_export(*module, value)) {
                text = std::format("{}!{}", module->name(), *symbol);
            }
        }
        return std::format("{} [{}]", text, entry ? entry->name : std::string("headers"));
    }
    if (auto info = query_memory(value)) {
        std::string_view kind = info->Type == MEM_PRIVATE ? "private" : info->Type == MEM_MAPPED ? "mapped" : "image";
        return std::format("0x{:x} [{} {}, no module]", value, kind, protection_name(info->Protect));
    }
    return std::format("0x{:x} [unmapped]", value);
}

inline std::string describe_address(const void* pointer)
{
    return describe_address(to_address(pointer));
}

}
