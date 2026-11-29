#pragma once

#include "disk_image.hpp"
#include "writer.hpp"

#include <array>

namespace vtguard {

inline std::optional<address> jump_target(address code)
{
    std::array<std::uint8_t, 16> bytes{};
    if (!try_copy(from_address<const void>(code), bytes.data(), bytes.size())) {
        return std::nullopt;
    }
    auto rel32 = [&](std::size_t at) {
        std::int32_t value = 0;
        std::memcpy(&value, bytes.data() + at, sizeof(value));
        return static_cast<std::ptrdiff_t>(value);
    };
    auto imm64 = [&](std::size_t at) {
        std::uint64_t value = 0;
        std::memcpy(&value, bytes.data() + at, sizeof(value));
        return static_cast<address>(value);
    };
    if (bytes[0] == 0xE9) {
        return code + 5 + static_cast<address>(rel32(1));
    }
    if (bytes[0] == 0xEB) {
        return code + 2 + static_cast<address>(static_cast<std::ptrdiff_t>(static_cast<std::int8_t>(bytes[1])));
    }
    if (bytes[0] == 0xFF && bytes[1] == 0x25) {
        return try_read<address>(code + 6 + static_cast<address>(rel32(2)));
    }
    if (bytes[0] == 0x48 && bytes[1] == 0xFF && bytes[2] == 0x25) {
        return try_read<address>(code + 7 + static_cast<address>(rel32(3)));
    }
    if (bytes[0] == 0x48 && bytes[1] == 0xB8 && bytes[10] == 0xFF && bytes[11] == 0xE0) {
        return imm64(2);
    }
    if (bytes[0] == 0x49 && bytes[1] == 0xBB && bytes[10] == 0x41 && bytes[11] == 0xFF && bytes[12] == 0xE3) {
        return imm64(2);
    }
    if (bytes[0] == 0x68 && bytes[5] == 0xC7 && bytes[6] == 0x44 && bytes[7] == 0x24 && bytes[8] == 0x04 && bytes[13] == 0xC3) {
        std::uint32_t low = 0;
        std::uint32_t high = 0;
        std::memcpy(&low, bytes.data() + 1, sizeof(low));
        std::memcpy(&high, bytes.data() + 9, sizeof(high));
        return (static_cast<address>(high) << 32) | low;
    }
    return std::nullopt;
}

inline address follow_jumps(address code, int max_hops = 8)
{
    for (int hop = 0; hop < max_hops; ++hop) {
        auto next = jump_target(code);
        if (!next || *next == code) {
            break;
        }
        code = *next;
    }
    return code;
}

struct adjustor_thunk {
    std::ptrdiff_t adjustment = 0;
    address target = 0;
};

inline std::optional<adjustor_thunk> as_adjustor_thunk(address code)
{
    std::array<std::uint8_t, 16> bytes{};
    if (!try_copy(from_address<const void>(code), bytes.data(), bytes.size())) {
        return std::nullopt;
    }
    if (bytes[0] != 0x48 || (bytes[1] != 0x83 && bytes[1] != 0x81) || (bytes[2] != 0xE9 && bytes[2] != 0xC1)) {
        return std::nullopt;
    }
    std::size_t immediate_size = bytes[1] == 0x83 ? 1 : 4;
    std::ptrdiff_t immediate = 0;
    if (immediate_size == 1) {
        immediate = static_cast<std::int8_t>(bytes[3]);
    } else {
        std::int32_t value = 0;
        std::memcpy(&value, bytes.data() + 3, sizeof(value));
        immediate = value;
    }
    std::size_t jump_at = 3 + immediate_size;
    if (bytes[jump_at] != 0xE9) {
        return std::nullopt;
    }
    std::int32_t displacement = 0;
    std::memcpy(&displacement, bytes.data() + jump_at + 1, sizeof(displacement));
    adjustor_thunk thunk;
    thunk.adjustment = bytes[2] == 0xE9 ? -immediate : immediate;
    thunk.target = code + jump_at + 5 + static_cast<address>(static_cast<std::ptrdiff_t>(displacement));
    return thunk;
}

struct code_comparison {
    bool compared = false;
    bool matches = true;
    std::size_t first_difference = 0;
    std::vector<std::byte> expected;
};

inline code_comparison compare_code_with_disk(address function, std::size_t length)
{
    code_comparison result;
    auto module = module_view::from_address(function);
    if (!module || !module->is_executable(function)) {
        return result;
    }
    auto image = disk_image::of_module(*module);
    if (!image) {
        return result;
    }
    const section* code_section = module->section_of(function);
    length = std::min<std::size_t>(length, code_section->end - function);
    result.expected.resize(length);
    if (!image->read(module->rva_of(function), result.expected, module->base())) {
        return result;
    }
    std::vector<std::byte> live(length);
    if (!try_copy(from_address<const void>(function), live.data(), length)) {
        return result;
    }
    result.compared = true;
    for (std::size_t index = 0; index < length; ++index) {
        if (live[index] != result.expected[index]) {
            result.matches = false;
            result.first_difference = index;
            break;
        }
    }
    return result;
}

inline bool restore_code_from_disk(address function, std::size_t length)
{
    code_comparison comparison = compare_code_with_disk(function, length);
    if (!comparison.compared) {
        return false;
    }
    if (comparison.matches) {
        return true;
    }
    return write_code(function, comparison.expected);
}

}
