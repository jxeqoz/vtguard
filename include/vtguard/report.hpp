#pragma once

#include "pe.hpp"

namespace vtguard {

enum class violation {
    vptr_outside_image,
    vptr_not_readonly,
    vptr_changed,
    entry_outside_module,
    entry_not_executable,
    entry_changed,
    entry_differs_from_disk,
    code_differs_from_disk,
    table_writable,
    rtti_invalid,
    rtti_type_mismatch,
    guard_stripped,
};

inline std::string_view to_string(violation kind) noexcept
{
    switch (kind) {
    case violation::vptr_outside_image: return "vptr_outside_image";
    case violation::vptr_not_readonly: return "vptr_not_readonly";
    case violation::vptr_changed: return "vptr_changed";
    case violation::entry_outside_module: return "entry_outside_module";
    case violation::entry_not_executable: return "entry_not_executable";
    case violation::entry_changed: return "entry_changed";
    case violation::entry_differs_from_disk: return "entry_differs_from_disk";
    case violation::code_differs_from_disk: return "code_differs_from_disk";
    case violation::table_writable: return "table_writable";
    case violation::rtti_invalid: return "rtti_invalid";
    case violation::rtti_type_mismatch: return "rtti_type_mismatch";
    case violation::guard_stripped: return "guard_stripped";
    }
    return "unknown";
}

constexpr std::size_t no_slot = static_cast<std::size_t>(-1);

struct finding {
    violation kind{};
    std::string subject;
    std::size_t slot = no_slot;
    address location = 0;
    address observed = 0;
    address expected = 0;
    std::string detail;
};

inline std::string describe(const finding& item)
{
    std::string text = std::format("[{}] {}", to_string(item.kind), item.subject);
    if (item.slot != no_slot) {
        text += std::format(" slot {}", item.slot);
    }
    if (item.observed) {
        text += std::format(": {}", describe_address(item.observed));
    }
    if (item.expected) {
        text += std::format(", expected {}", describe_address(item.expected));
    }
    if (!item.detail.empty()) {
        text += std::format(" ({})", item.detail);
    }
    return text;
}

struct report {
    std::vector<finding> findings;

    bool clean() const noexcept { return findings.empty(); }
    std::size_t size() const noexcept { return findings.size(); }

    void add(finding item) { findings.push_back(std::move(item)); }

    void append(const report& other) { findings.insert(findings.end(), other.findings.begin(), other.findings.end()); }

    bool has(violation kind) const noexcept
    {
        for (const finding& item : findings) {
            if (item.kind == kind) {
                return true;
            }
        }
        return false;
    }
};

}
