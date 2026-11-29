#pragma once

#include "authenticode.hpp"
#include "restore.hpp"

#include <dxgi.h>

namespace vtguard::dxgi {

inline constexpr std::size_t present_index = 8;
inline constexpr std::size_t resize_buffers_index = 13;

struct overlay_rule {
    std::wstring module;
    std::vector<std::wstring> signers;
    bool require_signature = true;
};

inline constexpr std::wstring_view any_module = L"*";

inline std::vector<overlay_rule> default_overlay_rules()
{
    return {
        {L"DiscordHook64.dll", {L"Discord Inc."}, true},
        {L"GameOverlayRenderer64.dll", {L"Valve Corp."}, true},
        {std::wstring(any_module), {L"TeamSpeak Systems GmbH"}, true},
        {L"graphics-hook64.dll", {}, true},
        {L"RTSSHooks64.dll", {}, false},
    };
}

enum class verdict {
    genuine,
    allowed_overlay,
    foreign,
};

inline std::string_view to_string(verdict value) noexcept
{
    switch (value) {
    case verdict::genuine: return "genuine";
    case verdict::allowed_overlay: return "allowed overlay";
    case verdict::foreign: return "FOREIGN";
    }
    return "unknown";
}

struct slot_report {
    std::string name;
    std::size_t index = 0;
    address entry = 0;
    address destination = 0;
    bool inline_patched = false;
    verdict result = verdict::foreign;
    std::string reason;
};

struct swapchain_report {
    address vtable = 0;
    bool vtable_in_dxgi = false;
    std::vector<slot_report> slots;

    bool clean() const noexcept
    {
        if (!vtable_in_dxgi) {
            return false;
        }
        for (const slot_report& slot : slots) {
            if (slot.result == verdict::foreign) {
                return false;
            }
        }
        return true;
    }
};

class swapchain_inspector {
public:
    explicit swapchain_inspector(std::vector<overlay_rule> rules = default_overlay_rules()) : rules_(std::move(rules)) {}

    const std::vector<overlay_rule>& rules() const noexcept { return rules_; }

    swapchain_report inspect(IDXGISwapChain* chain) const
    {
        swapchain_report out;
        auto dxgi = module_view::from_name(L"dxgi.dll");
        vtable_pointer table = read_vptr(chain);
        out.vtable = to_address(table);
        out.vtable_in_dxgi = dxgi && dxgi->is_readonly_data(out.vtable);
        const std::pair<const char*, std::size_t> slots[] = {{"Present", present_index}, {"ResizeBuffers", resize_buffers_index}};
        for (const auto& [name, index] : slots) {
            slot_report slot;
            slot.name = name;
            slot.index = index;
            slot.entry = try_read<address>(to_address(table + index)).value_or(0);
            slot.destination = follow_jumps(slot.entry);
            if (dxgi && dxgi->is_executable(slot.entry)) {
                code_comparison comparison = compare_code_with_disk(slot.entry, prologue_length);
                if (comparison.compared && comparison.matches) {
                    slot.result = verdict::genuine;
                    slot.reason = "points into dxgi.dll, prologue matches the file on disk";
                } else {
                    slot.inline_patched = true;
                    classify(slot.destination, slot, "inline patch inside dxgi.dll, ");
                }
            } else {
                classify(slot.entry, slot, "vtable slot redirected, ");
            }
            out.slots.push_back(std::move(slot));
        }
        return out;
    }

    repair_summary restore(IDXGISwapChain* chain) const
    {
        repair_summary summary;
        swapchain_report found = inspect(chain);
        vtable_pointer table = read_vptr(chain);
        std::vector<address> expected = disk_entries(table, resize_buffers_index + 1);
        for (const slot_report& slot : found.slots) {
            if (slot.result != verdict::foreign) {
                continue;
            }
            if (slot.inline_patched) {
                repair_action action;
                action.subject = "IDXGISwapChain";
                action.slot = slot.index;
                action.what = "code of";
                action.location = slot.entry;
                action.previous = slot.destination;
                action.restored = slot.entry;
                action.status = restore_code_from_disk(slot.entry, prologue_length) ? write_status::written : write_status::faulted;
                summary.actions.push_back(std::move(action));
            } else if (slot.index < expected.size()) {
                summary.actions.push_back(write_slot("IDXGISwapChain", slot.index, "entry",
                                                     const_cast<void*>(static_cast<const void*>(table + slot.index)), expected[slot.index]));
            }
        }
        return summary;
    }

private:
    void classify(address target, slot_report& slot, std::string_view prefix) const
    {
        auto module = module_view::from_address(target);
        if (!module) {
            slot.result = verdict::foreign;
            slot.reason = std::format("{}target is not inside any loaded module", prefix);
            return;
        }
        std::wstring file = module->file_name();
        authenticode::signature signature = authenticode::verify_file(module->path());
        const overlay_rule* rule = nullptr;
        for (const overlay_rule& candidate : rules_) {
            if (candidate.module != any_module && iequals(candidate.module, file)) {
                rule = &candidate;
                break;
            }
        }
        for (const overlay_rule& candidate : rules_) {
            if (rule || candidate.module != any_module || !signature.trusted) {
                continue;
            }
            for (const std::wstring& signer : candidate.signers) {
                if (iequals(signer, signature.signer)) {
                    rule = &candidate;
                }
            }
        }
        if (!rule) {
            slot.result = verdict::foreign;
            slot.reason = std::format("{}{} is not an allowlisted overlay, {}", prefix, module->name(), authenticode::describe(signature));
            return;
        }
        if (rule->require_signature && !signature.trusted) {
            slot.result = verdict::foreign;
            slot.reason = std::format("{}{} matches an overlay name but is {}", prefix, module->name(), authenticode::describe(signature));
            return;
        }
        if (!rule->signers.empty()) {
            bool accepted = false;
            for (const std::wstring& signer : rule->signers) {
                accepted = accepted || iequals(signer, signature.signer);
            }
            if (!accepted) {
                slot.result = verdict::foreign;
                slot.reason = std::format("{}{} is signed by \"{}\" which is not an expected signer", prefix, module->name(), narrow(signature.signer));
                return;
            }
        }
        slot.result = verdict::allowed_overlay;
        slot.reason = std::format("{}{}, {}", prefix, module->name(), authenticode::describe(signature));
    }

    std::vector<overlay_rule> rules_;
};

}
