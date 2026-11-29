#pragma once

#include "detect.hpp"

namespace vtguard {

enum class restore_source {
    snapshot,
    disk,
};

inline std::string_view to_string(restore_source source) noexcept
{
    return source == restore_source::snapshot ? "snapshot" : "disk";
}

struct repair_action {
    std::string subject;
    std::size_t slot = no_slot;
    address location = 0;
    address previous = 0;
    address restored = 0;
    write_status status = write_status::faulted;
    std::string what;
};

inline std::string describe(const repair_action& action)
{
    std::string target = action.slot == no_slot ? action.what : std::format("{} slot {}", action.what, action.slot);
    if (action.status == write_status::written && action.previous) {
        return std::format("{} {}: {} -> {}", action.subject, target, describe_address(action.previous), describe_address(action.restored));
    }
    return std::format("{} {}: {}", action.subject, target, to_string(action.status));
}

struct repair_summary {
    std::vector<repair_action> actions;

    std::size_t repaired() const noexcept
    {
        std::size_t count = 0;
        for (const repair_action& action : actions) {
            count += action.status == write_status::written ? 1 : 0;
        }
        return count;
    }

    std::size_t failed() const noexcept
    {
        std::size_t count = 0;
        for (const repair_action& action : actions) {
            count += action.status == write_status::written || action.status == write_status::unchanged ? 0 : 1;
        }
        return count;
    }

    void append(const repair_summary& other) { actions.insert(actions.end(), other.actions.begin(), other.actions.end()); }
};

inline repair_action write_slot(std::string subject, std::size_t slot, std::string what, void* location, address desired)
{
    repair_action action;
    action.subject = std::move(subject);
    action.slot = slot;
    action.what = std::move(what);
    action.location = to_address(location);
    action.restored = desired;
    write_result result = exchange_pointer(location, from_address<const void>(desired));
    action.status = result.status;
    action.previous = result.previous;
    return action;
}

inline std::vector<address> disk_entries(vtable_pointer table, std::size_t count)
{
    std::vector<address> entries;
    auto owner = module_view::from_address(table);
    if (!owner) {
        return entries;
    }
    auto image = disk_image::of_module(*owner);
    if (!image) {
        return entries;
    }
    std::uint32_t rva = owner->rva_of(to_address(table));
    for (std::size_t index = 0; index < count; ++index) {
        auto expected = image->pointer_at(rva + static_cast<std::uint32_t>(index * sizeof(void*)), owner->base());
        if (!expected) {
            entries.clear();
            return entries;
        }
        entries.push_back(static_cast<address>(*expected));
    }
    return entries;
}

inline repair_summary restore_entries(const std::string& label, vtable_pointer table, const std::vector<address>& expected)
{
    repair_summary summary;
    for (std::size_t index = 0; index < expected.size(); ++index) {
        address live = try_read<address>(to_address(table + index)).value_or(0);
        if (live != expected[index]) {
            summary.actions.push_back(write_slot(label, index, "entry", const_cast<void*>(static_cast<const void*>(table + index)), expected[index]));
        }
    }
    address page = to_address(table) - sizeof(void*);
    auto info = query_memory(page);
    if (info && protection_is_writable(info->Protect)) {
        repair_action action;
        action.subject = label;
        action.what = "page protection";
        action.location = page;
        action.status = reprotect_to_intended(to_address(info->BaseAddress), info->RegionSize) ? write_status::written : write_status::protect_failed;
        summary.actions.push_back(std::move(action));
    }
    return summary;
}

inline repair_summary restore_from_snapshot(const vtable_snapshot& snapshot)
{
    repair_summary summary = restore_entries(snapshot.label, snapshot.table, snapshot.entries);
    address locator = try_read<address>(to_address(snapshot.table) - sizeof(void*)).value_or(0);
    if (snapshot.locator && locator != snapshot.locator) {
        summary.actions.push_back(write_slot(snapshot.label, no_slot, "vtable[-1]", const_cast<void*>(static_cast<const void*>(snapshot.table - 1)), snapshot.locator));
    }
    return summary;
}

inline repair_summary restore_from_disk(const std::string& label, vtable_pointer table, std::size_t count)
{
    std::vector<address> expected = disk_entries(table, count);
    if (expected.empty()) {
        repair_summary summary;
        summary.actions.push_back({label, no_slot, to_address(table), 0, 0, write_status::faulted, "disk image unavailable"});
        return summary;
    }
    return restore_entries(label, table, expected);
}

inline repair_summary restore_from_disk(const vtable_snapshot& snapshot)
{
    return restore_from_disk(snapshot.label, snapshot.table, snapshot.size());
}

inline repair_summary restore_code(const vtable_snapshot& snapshot)
{
    repair_summary summary;
    auto owner = module_view::from_handle(snapshot.owner);
    if (!owner) {
        return summary;
    }
    for (std::size_t index = 0; index < snapshot.size(); ++index) {
        address entry = try_read<address>(to_address(snapshot.table + index)).value_or(0);
        if (!owner->is_executable(entry)) {
            continue;
        }
        code_comparison comparison = compare_code_with_disk(entry, prologue_length);
        if (!comparison.compared || comparison.matches) {
            continue;
        }
        repair_action action;
        action.subject = snapshot.label;
        action.slot = index;
        action.what = "code of";
        action.location = entry;
        action.previous = follow_jumps(entry);
        action.restored = entry;
        action.status = write_code(entry, comparison.expected) ? write_status::written : write_status::faulted;
        summary.actions.push_back(std::move(action));
    }
    return summary;
}

inline std::optional<vtable_pointer> genuine_vtable_from_disk(HMODULE owner_handle, std::string_view decorated_name, std::uint32_t subobject_offset)
{
    auto owner = module_view::from_handle(owner_handle);
    if (!owner || decorated_name.empty()) {
        return std::nullopt;
    }
    auto image = disk_image::of_module(*owner);
    if (!image) {
        return std::nullopt;
    }
    auto rva = image->find_vtable_rva(decorated_name, subobject_offset);
    if (!rva) {
        return std::nullopt;
    }
    return from_address<const void* const>(owner->base() + *rva);
}

inline repair_summary restore_vptr(const vptr_binding& binding, restore_source source)
{
    repair_summary summary;
    vtable_pointer desired = binding.expected;
    if (source == restore_source::disk) {
        if (auto genuine = genuine_vtable_from_disk(binding.owner, binding.decorated_name, binding.subobject_offset)) {
            desired = *genuine;
        }
    }
    if (!desired || read_vptr(binding.slot) == desired) {
        return summary;
    }
    summary.actions.push_back(write_slot(binding.label, no_slot, "vptr", binding.slot, to_address(desired)));
    return summary;
}

}
