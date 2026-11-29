#include <windows.h>
#include <dxgi.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <thread>

#include "attacker_api.hpp"

#define ATTACKER_API extern "C" __declspec(dllexport)

namespace {

using method_fn = void* (*)(void*);
using present_fn = HRESULT(STDMETHODCALLTYPE*)(IDXGISwapChain*, UINT, UINT);

std::atomic<unsigned> hits{0};
method_fn original_method = nullptr;
present_fn original_present = nullptr;

std::atomic<bool> rehook_running{false};
std::atomic<unsigned> rehook_writes{0};
std::thread rehook_thread;

void* hooked_method(void* self)
{
    hits.fetch_add(1);
    if (original_method) {
        return original_method(self);
    }
    return nullptr;
}

void* detour_marker(void* self)
{
    hits.fetch_add(1);
    return self;
}

HRESULT STDMETHODCALLTYPE hooked_present(IDXGISwapChain* self, UINT sync_interval, UINT flags)
{
    hits.fetch_add(1);
    return original_present(self, sync_interval, flags);
}

template <typename T>
T read_slot(void* vtable, std::size_t slot)
{
    T value{};
    std::memcpy(&value, static_cast<void**>(vtable) + slot, sizeof(value));
    return value;
}

bool write_pointer(void* location, const void* value, bool leave_writable)
{
    DWORD old_protection = 0;
    if (!VirtualProtect(location, sizeof(void*), PAGE_READWRITE, &old_protection)) {
        return false;
    }
    InterlockedExchangePointer(static_cast<PVOID volatile*>(location), const_cast<void*>(value));
    if (!leave_writable) {
        VirtualProtect(location, sizeof(void*), old_protection, &old_protection);
    }
    return true;
}

bool write_pointer_tolerant(void* location, const void* value) noexcept
{
    __try {
        InterlockedExchangePointer(static_cast<PVOID volatile*>(location), const_cast<void*>(value));
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void* make_relay_stub(const void* destination)
{
    auto* stub = static_cast<std::uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!stub) {
        return nullptr;
    }
    stub[0] = 0x48;
    stub[1] = 0xB8;
    std::memcpy(stub + 2, &destination, sizeof(destination));
    stub[10] = 0xFF;
    stub[11] = 0xE0;
    return stub;
}

}

ATTACKER_API unsigned attack_hits(void)
{
    return hits.load();
}

ATTACKER_API void attack_reset(void)
{
    hits.store(0);
}

ATTACKER_API bool attack_patch_entry(void* vtable, std::size_t slot, bool leave_writable)
{
    original_method = read_slot<method_fn>(vtable, slot);
    return write_pointer(static_cast<void**>(vtable) + slot, reinterpret_cast<const void*>(&hooked_method), leave_writable);
}

ATTACKER_API bool attack_patch_entry_private(void* vtable, std::size_t slot)
{
    original_method = read_slot<method_fn>(vtable, slot);
    void* stub = make_relay_stub(reinterpret_cast<const void*>(&hooked_method));
    return stub && write_pointer(static_cast<void**>(vtable) + slot, stub, true);
}

ATTACKER_API bool attack_redirect_entry(void* vtable, std::size_t slot, const void* target)
{
    return write_pointer(static_cast<void**>(vtable) + slot, target, false);
}

ATTACKER_API void* attack_shadow_vmt(void* object, std::size_t entries, std::size_t slot)
{
    void** original = *static_cast<void***>(object);
    auto** shadow = static_cast<void**>(HeapAlloc(GetProcessHeap(), 0, (entries + 1) * sizeof(void*)));
    if (!shadow) {
        return nullptr;
    }
    std::memcpy(shadow, original - 1, (entries + 1) * sizeof(void*));
    original_method = reinterpret_cast<method_fn>(shadow[1 + slot]);
    shadow[1 + slot] = reinterpret_cast<void*>(&hooked_method);
    *static_cast<void***>(object) = shadow + 1;
    return shadow + 1;
}

ATTACKER_API bool attack_type_confusion(void* object, const void* foreign_vtable)
{
    *static_cast<const void**>(object) = foreign_vtable;
    return true;
}

ATTACKER_API bool attack_inline_hook(void* function)
{
    std::uint8_t patch[12] = {0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0};
    const void* destination = reinterpret_cast<const void*>(&detour_marker);
    std::memcpy(patch + 2, &destination, sizeof(destination));
    DWORD old_protection = 0;
    if (!VirtualProtect(function, sizeof(patch), PAGE_EXECUTE_READWRITE, &old_protection)) {
        return false;
    }
    std::memcpy(function, patch, sizeof(patch));
    VirtualProtect(function, sizeof(patch), old_protection, &old_protection);
    FlushInstructionCache(GetCurrentProcess(), function, sizeof(patch));
    return true;
}

ATTACKER_API bool attack_hook_present(void* swapchain)
{
    void* vtable = *static_cast<void**>(swapchain);
    constexpr std::size_t present_slot = 8;
    original_present = read_slot<present_fn>(vtable, present_slot);
    return write_pointer(static_cast<void**>(vtable) + present_slot, reinterpret_cast<const void*>(&hooked_present), false);
}

ATTACKER_API bool attack_rehook_start(void* vtable, std::size_t slot)
{
    if (rehook_running.exchange(true)) {
        return false;
    }
    rehook_writes.store(0);
    void** location = static_cast<void**>(vtable) + slot;
    original_method = read_slot<method_fn>(vtable, slot);
    rehook_thread = std::thread([location] {
        const void* hook = reinterpret_cast<const void*>(&hooked_method);
        while (rehook_running.load()) {
            if (*location != hook) {
                DWORD old_protection = 0;
                if (VirtualProtect(location, sizeof(void*), PAGE_READWRITE, &old_protection)) {
                    if (write_pointer_tolerant(location, hook)) {
                        rehook_writes.fetch_add(1);
                    }
                    VirtualProtect(location, sizeof(void*), old_protection, &old_protection);
                }
            }
            Sleep(1);
        }
    });
    return true;
}

ATTACKER_API unsigned attack_rehook_stop(void)
{
    rehook_running.store(false);
    if (rehook_thread.joinable()) {
        rehook_thread.join();
    }
    return rehook_writes.load();
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}
