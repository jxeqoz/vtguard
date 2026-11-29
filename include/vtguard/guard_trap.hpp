#pragma once

#include "pe.hpp"

#include <intrin.h>

#include <array>
#include <atomic>
#include <mutex>

namespace vtguard {

enum class access_kind : std::uint32_t {
    read = 0,
    write = 1,
    execute = 8,
};

inline std::string_view to_string(access_kind kind) noexcept
{
    switch (kind) {
    case access_kind::read: return "read";
    case access_kind::write: return "write";
    case access_kind::execute: return "execute";
    }
    return "access";
}

struct trap_event {
    access_kind access = access_kind::read;
    address instruction = 0;
    address target = 0;
    DWORD thread_id = 0;
};

inline std::string describe(const trap_event& event)
{
    return std::format("{} of {} by {} on thread {}", to_string(event.access), describe_address(event.target), describe_address(event.instruction), event.thread_id);
}

class guard_trap {
public:
    static constexpr std::size_t page_size = 0x1000;
    static constexpr std::size_t max_pages = 16;
    static constexpr std::size_t max_ranges = 32;
    static constexpr std::size_t max_trusted = 16;
    static constexpr std::uint32_t capacity = 256;
    static constexpr DWORD trap_flag = 0x100;

    static guard_trap& instance()
    {
        static guard_trap trap;
        return trap;
    }

    guard_trap(const guard_trap&) = delete;
    guard_trap& operator=(const guard_trap&) = delete;

    bool watch(const void* begin, std::size_t size)
    {
        std::scoped_lock lock(mutex_);
        if (!install() || state().range_count >= max_ranges) {
            return false;
        }
        address first = to_address(begin);
        address last = first + size;
        state().ranges[state().range_count++] = {first, last};
        for (address page = first & ~(page_size - 1); page < last; page += page_size) {
            if (!owns_page(page)) {
                if (state().page_count >= max_pages) {
                    return false;
                }
                state().pages[state().page_count++] = page;
            }
            arm(page);
        }
        state().armed.store(true);
        return true;
    }

    bool trust(HMODULE module)
    {
        std::scoped_lock lock(mutex_);
        auto view = module_view::from_handle(module);
        if (!view || state().trusted_count >= max_trusted) {
            return false;
        }
        state().trusted[state().trusted_count++] = {view->base(), view->base() + view->size()};
        return true;
    }

    void rearm()
    {
        std::scoped_lock lock(mutex_);
        for (std::size_t index = 0; index < state().page_count; ++index) {
            arm(state().pages[index]);
        }
    }

    std::vector<address> stripped_pages() const
    {
        std::scoped_lock lock(mutex_);
        std::vector<address> result;
        for (std::size_t index = 0; index < state().page_count; ++index) {
            auto info = query_memory(state().pages[index]);
            if (info && !(info->Protect & PAGE_GUARD)) {
                result.push_back(state().pages[index]);
            }
        }
        return result;
    }

    std::vector<trap_event> drain()
    {
        std::scoped_lock lock(mutex_);
        std::vector<trap_event> result;
        std::uint32_t end = state().write_index.load();
        std::uint32_t begin = end - state().read_index > capacity ? end - capacity : state().read_index;
        for (std::uint32_t index = begin; index != end; ++index) {
            result.push_back(state().events[index & (capacity - 1)]);
        }
        state().read_index = end;
        return result;
    }

    void disarm_all()
    {
        std::scoped_lock lock(mutex_);
        state().armed.store(false);
        for (std::size_t index = 0; index < state().page_count; ++index) {
            auto info = query_memory(state().pages[index]);
            if (info && (info->Protect & PAGE_GUARD)) {
                DWORD previous = 0;
                VirtualProtect(from_address<void>(state().pages[index]), 1, info->Protect & ~PAGE_GUARD, &previous);
            }
        }
        state().page_count = 0;
        state().range_count = 0;
        state().trusted_count = 0;
    }

private:
    struct span_range {
        address begin;
        address end;
    };

    struct trap_state {
        std::array<address, max_pages> pages{};
        std::size_t page_count = 0;
        std::array<span_range, max_ranges> ranges{};
        std::size_t range_count = 0;
        std::array<span_range, max_trusted> trusted{};
        std::size_t trusted_count = 0;
        std::array<trap_event, capacity> events{};
        std::atomic<std::uint32_t> write_index{0};
        std::uint32_t read_index = 0;
        std::atomic<bool> armed{false};
        decltype(&VirtualProtect) protect = nullptr;
        decltype(&VirtualQuery) query = nullptr;
        PVOID handle = nullptr;
    };

    static inline trap_state state_storage{};
    static inline thread_local address pending_page = 0;

    guard_trap() = default;

    static trap_state& state() noexcept { return state_storage; }

    bool install()
    {
        if (state().handle) {
            return true;
        }
        state().protect = &VirtualProtect;
        state().query = &VirtualQuery;
        state().handle = AddVectoredExceptionHandler(1, &guard_trap::handle);
        return state().handle != nullptr;
    }

    static bool owns_page(address page) noexcept
    {
        for (std::size_t index = 0; index < state().page_count; ++index) {
            if (state().pages[index] == page) {
                return true;
            }
        }
        return false;
    }

    static bool in_ranges(const span_range* ranges, std::size_t count, address value) noexcept
    {
        for (std::size_t index = 0; index < count; ++index) {
            if (value >= ranges[index].begin && value < ranges[index].end) {
                return true;
            }
        }
        return false;
    }

    static void arm(address page) noexcept
    {
        MEMORY_BASIC_INFORMATION info{};
        if (state().query(from_address<const void>(page), &info, sizeof(info)) == sizeof(info) && !(info.Protect & PAGE_GUARD)) {
            DWORD previous = 0;
            state().protect(from_address<void>(page), 1, info.Protect | PAGE_GUARD, &previous);
        }
    }

    static LONG CALLBACK handle(EXCEPTION_POINTERS* pointers)
    {
        trap_state& current = state();
        DWORD code = pointers->ExceptionRecord->ExceptionCode;
        if (code == STATUS_GUARD_PAGE_VIOLATION && pointers->ExceptionRecord->NumberParameters >= 2) {
            address target = static_cast<address>(pointers->ExceptionRecord->ExceptionInformation[1]);
            address page = target & ~(page_size - 1);
            if (!owns_page(page)) {
                return EXCEPTION_CONTINUE_SEARCH;
            }
            auto access = static_cast<access_kind>(pointers->ExceptionRecord->ExceptionInformation[0]);
            address instruction = static_cast<address>(pointers->ContextRecord->Rip);
            bool interesting = access == access_kind::write || !in_ranges(current.trusted.data(), current.trusted_count, instruction);
            if (interesting && in_ranges(current.ranges.data(), current.range_count, target)) {
                std::uint32_t slot = current.write_index.fetch_add(1) & (capacity - 1);
                current.events[slot] = {access, instruction, target, static_cast<DWORD>(__readgsqword(0x48))};
            }
            pending_page = page;
            pointers->ContextRecord->EFlags |= trap_flag;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (code == STATUS_SINGLE_STEP && pending_page) {
            address page = pending_page;
            pending_page = 0;
            if (current.armed.load()) {
                arm(page);
            }
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    mutable std::mutex mutex_;
};

}
