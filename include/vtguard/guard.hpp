#pragma once

#include "restore.hpp"

#include <mutex>

namespace vtguard {

class guard {
public:
    std::size_t protect_table(vtable_pointer table, std::size_t count, std::string label)
    {
        std::scoped_lock lock(mutex_);
        for (std::size_t index = 0; index < tables_.size(); ++index) {
            if (tables_[index].table == table) {
                return index;
            }
        }
        tables_.push_back(vtable_snapshot::capture(table, count ? count : count_entries(table), std::move(label)));
        return tables_.size() - 1;
    }

    std::size_t protect_object(void* object, const std::string& label)
    {
        std::vector<rtti::subobject> subobjects = rtti::enumerate_subobjects(object);
        if (subobjects.empty()) {
            return protect_interface(object, label);
        }
        const void* complete = rtti::complete_object_of(object);
        for (const rtti::subobject& part : subobjects) {
            std::string part_label = std::format("{}+0x{:x}", label, part.offset);
            protect_table(part.vtable, 0, std::format("{} vftable", part_label));
            void* slot = from_address<void>(to_address(complete) + part.offset);
            bind(slot, part.vtable, part_label);
        }
        return subobjects.size();
    }

    std::size_t protect_interface(void* object, const std::string& label)
    {
        vtable_pointer table = read_vptr(object);
        protect_table(table, 0, std::format("{} vftable", label));
        bind(object, table, label);
        return 1;
    }

    report verify(unsigned checks = check::all) const
    {
        std::scoped_lock lock(mutex_);
        report out;
        for (const vptr_binding& binding : bindings_) {
            out.append(verify_binding(binding, checks));
        }
        for (const vtable_snapshot& snapshot : tables_) {
            out.append(verify_table(snapshot, checks));
        }
        return out;
    }

    repair_summary repair(restore_source source, unsigned checks = check::all)
    {
        std::scoped_lock lock(mutex_);
        repair_summary summary;
        for (const vptr_binding& binding : bindings_) {
            if (!verify_binding(binding, checks).clean()) {
                summary.append(restore_vptr(binding, source));
            }
        }
        for (vtable_snapshot& snapshot : tables_) {
            report table_report = verify_table(snapshot, checks);
            if (table_report.clean()) {
                continue;
            }
            summary.append(source == restore_source::snapshot ? restore_from_snapshot(snapshot) : restore_from_disk(snapshot));
            if (table_report.has(violation::code_differs_from_disk)) {
                summary.append(restore_code(snapshot));
            }
            if (source == restore_source::disk) {
                rebaseline(snapshot);
            }
        }
        return summary;
    }

    const std::vector<vtable_snapshot>& tables() const noexcept { return tables_; }
    const std::vector<vptr_binding>& bindings() const noexcept { return bindings_; }

    void clear()
    {
        std::scoped_lock lock(mutex_);
        tables_.clear();
        bindings_.clear();
    }

private:
    static void rebaseline(vtable_snapshot& snapshot)
    {
        std::vector<address> truth = disk_entries(snapshot.table, snapshot.size());
        if (truth.size() == snapshot.size()) {
            snapshot.entries = std::move(truth);
        }
        if (auto owner = module_view::from_handle(snapshot.owner)) {
            if (auto image = disk_image::of_module(*owner)) {
                std::uint32_t locator_rva = owner->rva_of(to_address(snapshot.table)) - static_cast<std::uint32_t>(sizeof(void*));
                if (auto locator = image->pointer_at(locator_rva, owner->base())) {
                    snapshot.locator = static_cast<address>(*locator);
                }
            }
        }
    }

    void bind(void* slot, vtable_pointer table, std::string label)
    {
        std::scoped_lock lock(mutex_);
        vptr_binding binding;
        binding.label = std::move(label);
        binding.slot = slot;
        binding.expected = table;
        rtti::info details = rtti::inspect(table);
        if (details.ok()) {
            binding.decorated_name = details.decorated_name;
            binding.subobject_offset = details.offset;
        }
        if (auto module = module_view::from_address(details.ok() ? details.locator : to_address(table))) {
            binding.owner = module->handle();
        }
        if (auto genuine = genuine_vtable_from_disk(binding.owner, binding.decorated_name, binding.subobject_offset)) {
            binding.expected = *genuine;
        }
        bindings_.push_back(std::move(binding));
    }

    mutable std::recursive_mutex mutex_;
    std::vector<vtable_snapshot> tables_;
    std::vector<vptr_binding> bindings_;
};

}
