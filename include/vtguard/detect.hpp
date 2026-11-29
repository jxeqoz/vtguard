#pragma once

#include "code.hpp"
#include "report.hpp"
#include "vtable.hpp"

namespace vtguard {

namespace check {
inline constexpr unsigned vptr = 1u << 0;
inline constexpr unsigned entries = 1u << 1;
inline constexpr unsigned snapshot = 1u << 2;
inline constexpr unsigned protection = 1u << 3;
inline constexpr unsigned rtti = 1u << 4;
inline constexpr unsigned disk = 1u << 5;
inline constexpr unsigned code = 1u << 6;
inline constexpr unsigned all = vptr | entries | snapshot | protection | rtti | disk | code;
inline constexpr unsigned memory_only = all & ~(disk | code);
}

inline constexpr std::size_t prologue_length = 16;

inline void check_vptr(const vptr_binding& binding, report& out)
{
    address vptr = to_address(read_vptr(binding.slot));
    auto module = module_view::from_address(vptr);
    if (!module) {
        out.add({violation::vptr_outside_image, binding.label, no_slot, to_address(binding.slot), vptr, to_address(binding.expected), "vptr does not point into any loaded image"});
    } else if (!module->is_readonly_data(vptr)) {
        const section* entry = module->section_of(vptr);
        out.add({violation::vptr_not_readonly, binding.label, no_slot, to_address(binding.slot), vptr, to_address(binding.expected),
                 std::format("vptr lands in {} which is not read-only data", entry ? entry->name : "headers")});
    } else if (binding.owner && module->handle() != binding.owner) {
        out.add({violation::vptr_outside_image, binding.label, no_slot, to_address(binding.slot), vptr, to_address(binding.expected), "vptr points into a different module"});
    }
    if (binding.expected && vptr != to_address(binding.expected)) {
        out.add({violation::vptr_changed, binding.label, no_slot, to_address(binding.slot), vptr, to_address(binding.expected), {}});
    }
}

inline void check_vptr_rtti(const vptr_binding& binding, report& out)
{
    if (binding.decorated_name.empty()) {
        return;
    }
    vtable_pointer vptr = read_vptr(binding.slot);
    rtti::info details = rtti::inspect(vptr);
    if (!details.ok()) {
        out.add({violation::rtti_invalid, binding.label, no_slot, to_address(binding.slot), to_address(vptr), 0, std::string(rtti::to_string(details.status))});
    } else if (details.decorated_name != binding.decorated_name || details.offset != binding.subobject_offset) {
        out.add({violation::rtti_type_mismatch, binding.label, no_slot, to_address(binding.slot), to_address(vptr), 0,
                 std::format("vtable says {} at +0x{:x}, expected {} at +0x{:x}", details.name(), details.offset, binding.decorated_name, binding.subobject_offset)});
    }
}

inline void check_entries(const vtable_snapshot& snapshot, report& out)
{
    auto owner = module_view::from_handle(snapshot.owner);
    for (std::size_t index = 0; index < snapshot.size(); ++index) {
        address entry = try_read<address>(to_address(snapshot.table + index)).value_or(0);
        if (owner && owner->is_executable(entry)) {
            continue;
        }
        address expected = snapshot.entries[index] != entry ? snapshot.entries[index] : 0;
        if (!is_executable_memory(entry)) {
            out.add({violation::entry_not_executable, snapshot.label, index, to_address(snapshot.table + index), entry, expected, {}});
        } else {
            out.add({violation::entry_outside_module, snapshot.label, index, to_address(snapshot.table + index), entry, expected,
                     owner ? std::format("not in an executable section of {}", owner->name()) : std::string("owner module unknown")});
        }
    }
}

inline void check_snapshot(const vtable_snapshot& snapshot, report& out)
{
    for (std::size_t index = 0; index < snapshot.size(); ++index) {
        address entry = try_read<address>(to_address(snapshot.table + index)).value_or(0);
        if (entry != snapshot.entries[index]) {
            out.add({violation::entry_changed, snapshot.label, index, to_address(snapshot.table + index), entry, snapshot.entries[index], {}});
        }
    }
    address locator = try_read<address>(to_address(snapshot.table) - sizeof(void*)).value_or(0);
    if (locator != snapshot.locator) {
        out.add({violation::rtti_invalid, snapshot.label, no_slot, to_address(snapshot.table) - sizeof(void*), locator, snapshot.locator, "vtable[-1] changed"});
    }
}

inline void check_protection(const vtable_snapshot& snapshot, report& out)
{
    address begin = to_address(snapshot.table) - sizeof(void*);
    address end = to_address(snapshot.table + snapshot.size());
    while (begin < end) {
        auto info = query_memory(begin);
        if (!info) {
            break;
        }
        if (protection_is_writable(info->Protect) || protection_is_executable(info->Protect)) {
            out.add({violation::table_writable, snapshot.label, no_slot, to_address(info->BaseAddress), 0, 0,
                     std::format("page {} is {}", describe_address(info->BaseAddress), protection_name(info->Protect))});
        }
        begin = to_address(info->BaseAddress) + info->RegionSize;
    }
}

inline void check_rtti(const vtable_snapshot& snapshot, report& out)
{
    if (snapshot.decorated_name.empty()) {
        return;
    }
    rtti::info details = rtti::inspect(snapshot.table);
    if (!details.ok()) {
        out.add({violation::rtti_invalid, snapshot.label, no_slot, to_address(snapshot.table), 0, 0, std::string(rtti::to_string(details.status))});
    } else if (details.decorated_name != snapshot.decorated_name) {
        out.add({violation::rtti_type_mismatch, snapshot.label, no_slot, to_address(snapshot.table), 0, 0,
                 std::format("{} instead of {}", details.decorated_name, snapshot.decorated_name)});
    }
}

inline void check_disk(const vtable_snapshot& snapshot, report& out)
{
    auto owner = module_view::from_handle(snapshot.owner);
    if (!owner) {
        return;
    }
    auto image = disk_image::of_module(*owner);
    if (!image) {
        return;
    }
    std::uint32_t rva = owner->rva_of(to_address(snapshot.table));
    for (std::size_t index = 0; index < snapshot.size(); ++index) {
        auto expected = image->pointer_at(rva + static_cast<std::uint32_t>(index * sizeof(void*)), owner->base());
        address entry = try_read<address>(to_address(snapshot.table + index)).value_or(0);
        if (expected && entry != *expected) {
            out.add({violation::entry_differs_from_disk, snapshot.label, index, to_address(snapshot.table + index), entry, static_cast<address>(*expected), {}});
        }
    }
}

inline void check_code(const vtable_snapshot& snapshot, report& out)
{
    auto owner = module_view::from_handle(snapshot.owner);
    if (!owner) {
        return;
    }
    for (std::size_t index = 0; index < snapshot.size(); ++index) {
        address entry = try_read<address>(to_address(snapshot.table + index)).value_or(0);
        if (!owner->is_executable(entry)) {
            continue;
        }
        code_comparison comparison = compare_code_with_disk(entry, prologue_length);
        if (comparison.compared && !comparison.matches) {
            address destination = follow_jumps(entry);
            out.add({violation::code_differs_from_disk, snapshot.label, index, entry, entry, 0,
                     std::format("byte +{} differs from disk, code now flows to {}", comparison.first_difference, describe_address(destination))});
        }
    }
}

inline report verify_table(const vtable_snapshot& snapshot, unsigned checks = check::all)
{
    report out;
    if (checks & check::entries) {
        check_entries(snapshot, out);
    }
    if (checks & check::snapshot) {
        check_snapshot(snapshot, out);
    }
    if (checks & check::protection) {
        check_protection(snapshot, out);
    }
    if (checks & check::rtti) {
        check_rtti(snapshot, out);
    }
    if (checks & check::disk) {
        check_disk(snapshot, out);
    }
    if (checks & check::code) {
        check_code(snapshot, out);
    }
    return out;
}

inline report verify_binding(const vptr_binding& binding, unsigned checks = check::all)
{
    report out;
    if (checks & check::vptr) {
        check_vptr(binding, out);
    }
    if (checks & check::rtti) {
        check_vptr_rtti(binding, out);
    }
    return out;
}

}
