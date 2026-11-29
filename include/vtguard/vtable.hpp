#pragma once

#include "disk_image.hpp"
#include "rtti.hpp"

namespace vtguard {

inline vtable_pointer read_vptr(const void* slot) noexcept
{
    auto value = try_read<address>(to_address(slot));
    return value ? from_address<const void* const>(*value) : nullptr;
}

inline bool looks_like_locator(address value)
{
    auto module = module_view::from_address(value);
    if (!module || !module->is_readonly_data(value)) {
        return false;
    }
    auto header = try_read<rtti::complete_object_locator>(value);
    return header && header->signature == rtti::locator_signature_x64 && value - static_cast<address>(header->self) == module->base();
}

inline std::size_t count_live_entries(vtable_pointer vtable, std::size_t limit = 1024)
{
    std::size_t count = 0;
    for (; count < limit; ++count) {
        auto entry = try_read<address>(to_address(vtable + count));
        if (!entry || !*entry || looks_like_locator(*entry) || !is_executable_memory(*entry)) {
            break;
        }
    }
    return count;
}

inline std::size_t count_entries(vtable_pointer vtable)
{
    if (auto module = module_view::from_address(vtable)) {
        if (auto image = disk_image::of_module(*module)) {
            std::size_t on_disk = image->count_vtable_entries(module->rva_of(to_address(vtable)));
            if (on_disk) {
                return on_disk;
            }
        }
    }
    return count_live_entries(vtable);
}

struct vtable_snapshot {
    std::string label;
    vtable_pointer table = nullptr;
    std::vector<address> entries;
    address locator = 0;
    HMODULE owner = nullptr;
    std::string decorated_name;
    std::uint32_t subobject_offset = 0;

    static vtable_snapshot capture(vtable_pointer table, std::size_t count, std::string label)
    {
        vtable_snapshot snapshot;
        snapshot.label = std::move(label);
        snapshot.table = table;
        snapshot.entries.resize(count);
        for (std::size_t index = 0; index < count; ++index) {
            snapshot.entries[index] = try_read<address>(to_address(table + index)).value_or(0);
        }
        snapshot.locator = try_read<address>(to_address(table) - sizeof(void*)).value_or(0);
        if (auto module = module_view::from_address(table)) {
            snapshot.owner = module->handle();
        }
        rtti::info details = rtti::inspect(table);
        if (details.ok()) {
            snapshot.decorated_name = details.decorated_name;
            snapshot.subobject_offset = details.offset;
        }
        return snapshot;
    }

    std::size_t size() const noexcept { return entries.size(); }
};

struct vptr_binding {
    std::string label;
    void* slot = nullptr;
    vtable_pointer expected = nullptr;
    HMODULE owner = nullptr;
    std::string decorated_name;
    std::uint32_t subobject_offset = 0;
};

}
