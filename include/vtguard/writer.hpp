#pragma once

#include "pe.hpp"

#include <mutex>
#include <span>

namespace vtguard {

enum class write_status {
    written,
    unchanged,
    unaligned,
    protect_failed,
    faulted,
};

inline std::string_view to_string(write_status status) noexcept
{
    switch (status) {
    case write_status::written: return "written";
    case write_status::unchanged: return "unchanged";
    case write_status::unaligned: return "unaligned";
    case write_status::protect_failed: return "protect_failed";
    case write_status::faulted: return "faulted";
    }
    return "unknown";
}

struct write_result {
    write_status status = write_status::faulted;
    address previous = 0;

    bool ok() const noexcept { return status == write_status::written || status == write_status::unchanged; }
};

inline std::mutex& protection_mutex()
{
    static std::mutex instance;
    return instance;
}

inline bool guarded_exchange(void* slot, void* desired, void** previous) noexcept
{
    __try {
        *previous = InterlockedExchangePointer(static_cast<PVOID volatile*>(slot), desired);
        return true;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return false;
    }
}

inline bool guarded_copy(void* destination, const void* source, std::size_t size) noexcept
{
    __try {
        std::memcpy(destination, source, size);
        return true;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        return false;
    }
}

inline DWORD intended_protection(address value, DWORD current) noexcept
{
    if (auto module = module_view::from_address(value)) {
        if (const section* entry = module->section_of(value)) {
            return entry->expected_protection() | (current & PAGE_GUARD);
        }
    }
    return current;
}

inline bool set_protection(address begin, std::size_t size, DWORD protection) noexcept
{
    DWORD previous = 0;
    return VirtualProtect(from_address<void>(begin), size, protection, &previous) != FALSE;
}

inline write_result exchange_pointer(void* slot, const void* desired)
{
    write_result result;
    address target = to_address(slot);
    if (target % alignof(void*)) {
        result.status = write_status::unaligned;
        return result;
    }
    std::scoped_lock lock(protection_mutex());
    for (int attempt = 0; attempt < 8; ++attempt) {
        auto info = query_memory(target);
        if (!info) {
            result.status = write_status::protect_failed;
            return result;
        }
        DWORD original = info->Protect;
        bool needs_unlock = !protection_is_writable(original) || (original & PAGE_GUARD);
        DWORD temporary = protection_is_executable(original) ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
        if (needs_unlock && !set_protection(target, sizeof(void*), temporary)) {
            result.status = write_status::protect_failed;
            return result;
        }
        void* previous = nullptr;
        bool written = guarded_exchange(slot, const_cast<void*>(desired), &previous);
        DWORD final_protection = intended_protection(target, original);
        if (needs_unlock || final_protection != original) {
            set_protection(target, sizeof(void*), final_protection);
        }
        if (written) {
            result.previous = to_address(previous);
            result.status = previous == desired ? write_status::unchanged : write_status::written;
            return result;
        }
    }
    result.status = write_status::faulted;
    return result;
}

inline bool write_code(address target, std::span<const std::byte> bytes)
{
    std::scoped_lock lock(protection_mutex());
    auto info = query_memory(target);
    if (!info) {
        return false;
    }
    DWORD original = info->Protect;
    if (!set_protection(target, bytes.size(), PAGE_EXECUTE_READWRITE)) {
        return false;
    }
    bool copied = guarded_copy(from_address<void>(target), bytes.data(), bytes.size());
    set_protection(target, bytes.size(), intended_protection(target, original));
    FlushInstructionCache(GetCurrentProcess(), from_address<void>(target), bytes.size());
    return copied;
}

inline bool reprotect_to_intended(address begin, std::size_t size)
{
    std::scoped_lock lock(protection_mutex());
    auto info = query_memory(begin);
    if (!info) {
        return false;
    }
    DWORD intended = intended_protection(begin, info->Protect);
    return intended == info->Protect || set_protection(begin, size, intended);
}

}
