#pragma once

#include "pe.hpp"

#include <algorithm>
#include <typeinfo>

namespace vtguard::rtti {

struct pmd {
    std::int32_t mdisp;
    std::int32_t pdisp;
    std::int32_t vdisp;
};

struct complete_object_locator {
    std::uint32_t signature;
    std::uint32_t offset;
    std::uint32_t cd_offset;
    std::int32_t type_descriptor;
    std::int32_t class_descriptor;
    std::int32_t self;
};

struct class_hierarchy_descriptor {
    std::uint32_t signature;
    std::uint32_t attributes;
    std::uint32_t base_count;
    std::int32_t base_array;
};

struct base_class_descriptor {
    std::int32_t type_descriptor;
    std::uint32_t contained_bases;
    pmd where;
    std::uint32_t attributes;
    std::int32_t class_descriptor;
};

constexpr std::uint32_t locator_signature_x64 = 1;
constexpr std::size_t type_descriptor_name_offset = 2 * sizeof(void*);

enum class status {
    ok,
    locator_unreadable,
    locator_outside_image,
    bad_signature,
    self_mismatch,
    image_mismatch,
    type_descriptor_invalid,
    hierarchy_invalid,
};

inline std::string_view to_string(status value) noexcept
{
    switch (value) {
    case status::ok: return "ok";
    case status::locator_unreadable: return "vtable[-1] unreadable";
    case status::locator_outside_image: return "vtable[-1] does not point into a module";
    case status::bad_signature: return "locator signature is not 1 (x64)";
    case status::self_mismatch: return "locator pSelf does not match its own RVA";
    case status::image_mismatch: return "locator belongs to a different image than the vtable";
    case status::type_descriptor_invalid: return "type descriptor invalid";
    case status::hierarchy_invalid: return "class hierarchy descriptor invalid";
    }
    return "unknown";
}

struct base_class {
    std::string decorated_name;
    pmd where{};
    std::uint32_t attributes = 0;
};

struct info {
    rtti::status status = status::locator_unreadable;
    address locator = 0;
    address image_base = 0;
    address type_descriptor = 0;
    std::uint32_t offset = 0;
    std::uint32_t cd_offset = 0;
    std::string decorated_name;
    std::vector<base_class> bases;

    bool ok() const noexcept { return status == status::ok; }

    std::string name() const
    {
        if (!ok()) {
            return {};
        }
        return reinterpret_cast<const std::type_info*>(type_descriptor)->name();
    }
};

inline std::string read_decorated_name(address type_descriptor)
{
    std::string name;
    for (std::size_t index = 0; index < 512; ++index) {
        auto value = try_read<char>(type_descriptor + type_descriptor_name_offset + index);
        if (!value || *value == '\0') {
            break;
        }
        name.push_back(*value);
    }
    return name;
}

inline bool plausible_decorated_name(std::string_view name) noexcept
{
    return name.size() > 4 && name.starts_with(".?A") && name.ends_with("@@");
}

inline info inspect(vtable_pointer vtable)
{
    info result;
    auto locator = try_read<address>(to_address(vtable) - sizeof(void*));
    if (!locator) {
        return result;
    }
    result.locator = *locator;
    auto locator_module = module_view::from_address(*locator);
    auto vtable_module = module_view::from_address(vtable);
    if (!locator_module || !locator_module->is_readonly_data(*locator)) {
        result.status = status::locator_outside_image;
        return result;
    }
    auto header = try_read<complete_object_locator>(*locator);
    if (!header) {
        result.status = status::locator_unreadable;
        return result;
    }
    if (header->signature != locator_signature_x64) {
        result.status = status::bad_signature;
        return result;
    }
    result.image_base = *locator - static_cast<address>(header->self);
    if (result.image_base != locator_module->base()) {
        result.status = status::self_mismatch;
        return result;
    }
    if (vtable_module && *vtable_module != *locator_module) {
        result.status = status::image_mismatch;
        return result;
    }
    result.offset = header->offset;
    result.cd_offset = header->cd_offset;
    result.type_descriptor = result.image_base + static_cast<address>(header->type_descriptor);
    if (!locator_module->contains(result.type_descriptor)) {
        result.status = status::type_descriptor_invalid;
        return result;
    }
    result.decorated_name = read_decorated_name(result.type_descriptor);
    if (!plausible_decorated_name(result.decorated_name)) {
        result.status = status::type_descriptor_invalid;
        return result;
    }
    address hierarchy_address = result.image_base + static_cast<address>(header->class_descriptor);
    auto hierarchy = try_read<class_hierarchy_descriptor>(hierarchy_address);
    if (!locator_module->contains(hierarchy_address) || !hierarchy || hierarchy->base_count == 0 || hierarchy->base_count > 4096) {
        result.status = status::hierarchy_invalid;
        return result;
    }
    address array = result.image_base + static_cast<address>(hierarchy->base_array);
    for (std::uint32_t index = 0; index < hierarchy->base_count; ++index) {
        auto descriptor_rva = try_read<std::int32_t>(array + index * sizeof(std::int32_t));
        if (!descriptor_rva) {
            result.status = status::hierarchy_invalid;
            return result;
        }
        auto descriptor = try_read<base_class_descriptor>(result.image_base + static_cast<address>(*descriptor_rva));
        if (!descriptor) {
            result.status = status::hierarchy_invalid;
            return result;
        }
        base_class base;
        base.decorated_name = read_decorated_name(result.image_base + static_cast<address>(descriptor->type_descriptor));
        base.where = descriptor->where;
        base.attributes = descriptor->attributes;
        result.bases.push_back(std::move(base));
    }
    if (result.bases.front().decorated_name != result.decorated_name) {
        result.status = status::hierarchy_invalid;
        return result;
    }
    result.status = status::ok;
    return result;
}

inline info inspect_object(const void* object)
{
    auto vptr = try_read<address>(to_address(object));
    if (!vptr) {
        return {};
    }
    return inspect(from_address<const void* const>(*vptr));
}

template <typename T>
inline std::string_view decorated_name_of() noexcept
{
    return typeid(T).raw_name();
}

inline std::ptrdiff_t resolve_offset(const void* complete_object, const pmd& where) noexcept
{
    std::ptrdiff_t result = 0;
    if (where.pdisp >= 0) {
        result = where.pdisp;
        auto vbtable = try_read<address>(to_address(complete_object) + static_cast<address>(where.pdisp));
        if (!vbtable) {
            return -1;
        }
        auto displacement = try_read<std::int32_t>(*vbtable + static_cast<address>(where.vdisp));
        if (!displacement) {
            return -1;
        }
        result += *displacement;
    }
    return result + where.mdisp;
}

struct subobject {
    std::uint32_t offset = 0;
    vtable_pointer vtable = nullptr;
    std::vector<std::string> bases;
};

inline const void* complete_object_of(const void* object)
{
    info details = inspect_object(object);
    if (!details.ok()) {
        return object;
    }
    address top = to_address(object) - details.offset;
    if (details.cd_offset) {
        auto displacement = try_read<std::int32_t>(to_address(object) - details.cd_offset);
        if (displacement) {
            top -= static_cast<address>(static_cast<std::ptrdiff_t>(*displacement));
        }
    }
    return from_address<const void>(top);
}

inline std::vector<subobject> enumerate_subobjects(const void* object)
{
    std::vector<subobject> result;
    const void* complete = complete_object_of(object);
    info complete_info = inspect_object(complete);
    if (!complete_info.ok()) {
        return result;
    }
    for (const base_class& base : complete_info.bases) {
        std::ptrdiff_t offset = resolve_offset(complete, base.where);
        if (offset < 0) {
            continue;
        }
        address slot = to_address(complete) + static_cast<address>(offset);
        auto vptr = try_read<address>(slot);
        if (!vptr) {
            continue;
        }
        info candidate = inspect(from_address<const void* const>(*vptr));
        if (!candidate.ok() || candidate.decorated_name != complete_info.decorated_name) {
            continue;
        }
        auto existing = std::find_if(result.begin(), result.end(), [&](const subobject& entry) { return entry.offset == static_cast<std::uint32_t>(offset); });
        if (existing == result.end()) {
            subobject entry;
            entry.offset = static_cast<std::uint32_t>(offset);
            entry.vtable = from_address<const void* const>(*vptr);
            entry.bases.push_back(base.decorated_name);
            result.push_back(std::move(entry));
        } else {
            existing->bases.push_back(base.decorated_name);
        }
    }
    std::sort(result.begin(), result.end(), [](const subobject& left, const subobject& right) { return left.offset < right.offset; });
    return result;
}

}
