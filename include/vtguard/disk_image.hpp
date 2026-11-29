#pragma once

#include "pe.hpp"

#include <algorithm>
#include <map>
#include <memory>
#include <mutex>
#include <span>

namespace vtguard {

struct disk_section {
    std::string name;
    std::uint32_t virtual_address = 0;
    std::uint32_t virtual_size = 0;
    std::uint32_t raw_offset = 0;
    std::uint32_t raw_size = 0;
    std::uint32_t characteristics = 0;

    bool contains(std::uint32_t rva) const noexcept { return rva >= virtual_address && rva < virtual_address + virtual_size; }
    bool executable() const noexcept { return (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0; }
    bool readonly_data() const noexcept
    {
        return !(characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)) && (characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA);
    }
};

class disk_image {
public:
    static std::shared_ptr<const disk_image> load(const std::wstring& path)
    {
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            return nullptr;
        }
        LARGE_INTEGER size{};
        auto image = std::shared_ptr<disk_image>(new disk_image());
        bool ok = GetFileSizeEx(file, &size) && size.QuadPart > 0 && size.QuadPart < (1ll << 31);
        if (ok) {
            image->bytes_.resize(static_cast<std::size_t>(size.QuadPart));
            DWORD read = 0;
            ok = ReadFile(file, image->bytes_.data(), static_cast<DWORD>(image->bytes_.size()), &read, nullptr) && read == image->bytes_.size();
        }
        CloseHandle(file);
        if (!ok || !image->parse()) {
            return nullptr;
        }
        image->path_ = path;
        return image;
    }

    static std::shared_ptr<const disk_image> of_module(const module_view& module)
    {
        static std::mutex cache_mutex;
        static std::map<std::wstring, std::shared_ptr<const disk_image>> cache;
        std::wstring path = module.path();
        std::scoped_lock lock(cache_mutex);
        auto found = cache.find(path);
        if (found != cache.end()) {
            return found->second;
        }
        auto image = load(path);
        if (image && (image->time_stamp_ != module.time_stamp() || image->size_of_image_ != module.size())) {
            image = nullptr;
        }
        cache.emplace(path, image);
        return image;
    }

    const std::wstring& path() const noexcept { return path_; }
    std::uint64_t preferred_base() const noexcept { return preferred_base_; }
    std::uint32_t size_of_image() const noexcept { return size_of_image_; }
    const std::vector<disk_section>& sections() const noexcept { return sections_; }
    std::size_t relocation_count() const noexcept { return dir64_relocations_.size(); }

    const disk_section* section_of(std::uint32_t rva) const noexcept
    {
        for (const disk_section& entry : sections_) {
            if (entry.contains(rva)) {
                return &entry;
            }
        }
        return nullptr;
    }

    bool is_relocated(std::uint32_t rva) const noexcept
    {
        return std::binary_search(dir64_relocations_.begin(), dir64_relocations_.end(), rva);
    }

    std::optional<std::uint64_t> raw_qword(std::uint32_t rva) const noexcept
    {
        std::uint64_t value = 0;
        std::span<std::byte> out(reinterpret_cast<std::byte*>(&value), sizeof(value));
        if (!read_raw(rva, out)) {
            return std::nullopt;
        }
        return value;
    }

    std::optional<std::uint64_t> pointer_at(std::uint32_t rva, address loaded_base) const noexcept
    {
        auto raw = raw_qword(rva);
        if (!raw) {
            return std::nullopt;
        }
        return is_relocated(rva) ? *raw + (loaded_base - preferred_base_) : *raw;
    }

    bool read(std::uint32_t rva, std::span<std::byte> out, address loaded_base) const noexcept
    {
        if (!read_raw(rva, out)) {
            return false;
        }
        std::uint64_t delta = loaded_base - preferred_base_;
        std::uint32_t end = rva + static_cast<std::uint32_t>(out.size());
        auto first = std::lower_bound(dir64_relocations_.begin(), dir64_relocations_.end(), rva >= 7 ? rva - 7 : 0u);
        for (auto it = first; it != dir64_relocations_.end() && *it < end; ++it) {
            auto original = raw_qword(*it);
            if (!original) {
                continue;
            }
            std::uint64_t patched = *original + delta;
            auto* bytes = reinterpret_cast<const std::byte*>(&patched);
            for (std::uint32_t index = 0; index < sizeof(patched); ++index) {
                std::uint32_t target = *it + index;
                if (target >= rva && target < end) {
                    out[target - rva] = bytes[index];
                }
            }
        }
        return true;
    }

    std::size_t count_vtable_entries(std::uint32_t vtable_rva, std::size_t limit = 1024) const noexcept
    {
        std::size_t count = 0;
        for (; count < limit; ++count) {
            std::uint32_t slot = vtable_rva + static_cast<std::uint32_t>(count * sizeof(std::uint64_t));
            if (!is_relocated(slot)) {
                break;
            }
            auto raw = raw_qword(slot);
            if (!raw || *raw < preferred_base_) {
                break;
            }
            const disk_section* target = section_of(static_cast<std::uint32_t>(*raw - preferred_base_));
            if (!target || !target->executable()) {
                break;
            }
        }
        return count;
    }

    std::optional<std::uint32_t> find_vtable_rva(std::string_view decorated_name, std::uint32_t subobject_offset) const
    {
        for (const disk_section& entry : sections_) {
            if (!entry.readonly_data()) {
                continue;
            }
            std::uint32_t limit = entry.virtual_address + std::min(entry.virtual_size, entry.raw_size);
            for (std::uint32_t rva = entry.virtual_address; rva + 24 <= limit; rva += 4) {
                std::uint32_t fields[6]{};
                if (!read_raw(rva, std::span<std::byte>(reinterpret_cast<std::byte*>(fields), sizeof(fields)))) {
                    break;
                }
                if (fields[0] != 1 || fields[5] != rva || fields[1] != subobject_offset) {
                    continue;
                }
                if (decorated_name_at(fields[3]) != decorated_name) {
                    continue;
                }
                if (auto vtable = find_slot_referencing(rva)) {
                    return *vtable + static_cast<std::uint32_t>(sizeof(std::uint64_t));
                }
            }
        }
        return std::nullopt;
    }

    std::string decorated_name_at(std::uint32_t type_descriptor_rva) const
    {
        std::string name;
        for (std::uint32_t index = 0; index < 512; ++index) {
            std::byte value{};
            if (!read_raw(type_descriptor_rva + 16 + index, std::span<std::byte>(&value, 1)) || value == std::byte{0}) {
                break;
            }
            name.push_back(static_cast<char>(value));
        }
        return name;
    }

private:
    disk_image() = default;

    std::optional<std::uint32_t> file_offset_of(std::uint32_t rva) const noexcept
    {
        if (rva < header_size_) {
            return rva;
        }
        for (const disk_section& entry : sections_) {
            if (rva >= entry.virtual_address && rva < entry.virtual_address + entry.raw_size) {
                return entry.raw_offset + (rva - entry.virtual_address);
            }
        }
        return std::nullopt;
    }

    bool read_raw(std::uint32_t rva, std::span<std::byte> out) const noexcept
    {
        for (const disk_section& entry : sections_) {
            if (rva >= entry.virtual_address && rva + out.size() <= static_cast<std::size_t>(entry.virtual_address) + entry.raw_size) {
                std::size_t offset = entry.raw_offset + (rva - entry.virtual_address);
                if (offset + out.size() > bytes_.size()) {
                    return false;
                }
                std::memcpy(out.data(), bytes_.data() + offset, out.size());
                return true;
            }
        }
        for (std::size_t index = 0; index < out.size(); ++index) {
            std::uint32_t current = rva + static_cast<std::uint32_t>(index);
            auto offset = file_offset_of(current);
            if (offset) {
                if (*offset >= bytes_.size()) {
                    return false;
                }
                out[index] = bytes_[*offset];
                continue;
            }
            const disk_section* entry = section_of(current);
            if (!entry) {
                return false;
            }
            out[index] = std::byte{0};
        }
        return true;
    }

    std::optional<std::uint32_t> find_slot_referencing(std::uint32_t target_rva) const noexcept
    {
        std::uint64_t wanted = preferred_base_ + target_rva;
        for (std::uint32_t rva : dir64_relocations_) {
            auto value = raw_qword(rva);
            if (value && *value == wanted) {
                const disk_section* entry = section_of(rva);
                if (entry && entry->readonly_data()) {
                    return rva;
                }
            }
        }
        return std::nullopt;
    }

    template <typename T>
    const T* at_offset(std::size_t offset) const noexcept
    {
        if (offset + sizeof(T) > bytes_.size()) {
            return nullptr;
        }
        return reinterpret_cast<const T*>(bytes_.data() + offset);
    }

    bool parse()
    {
        auto* dos = at_offset<IMAGE_DOS_HEADER>(0);
        if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) {
            return false;
        }
        auto* nt = at_offset<IMAGE_NT_HEADERS64>(static_cast<std::size_t>(dos->e_lfanew));
        if (!nt || nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
            return false;
        }
        preferred_base_ = nt->OptionalHeader.ImageBase;
        size_of_image_ = nt->OptionalHeader.SizeOfImage;
        header_size_ = nt->OptionalHeader.SizeOfHeaders;
        time_stamp_ = nt->FileHeader.TimeDateStamp;
        std::size_t section_offset = static_cast<std::size_t>(dos->e_lfanew) + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
        for (WORD index = 0; index < nt->FileHeader.NumberOfSections; ++index) {
            auto* header = at_offset<IMAGE_SECTION_HEADER>(section_offset + index * sizeof(IMAGE_SECTION_HEADER));
            if (!header) {
                return false;
            }
            disk_section entry;
            entry.name.assign(reinterpret_cast<const char*>(header->Name), strnlen(reinterpret_cast<const char*>(header->Name), IMAGE_SIZEOF_SHORT_NAME));
            entry.virtual_address = header->VirtualAddress;
            entry.virtual_size = header->Misc.VirtualSize ? header->Misc.VirtualSize : header->SizeOfRawData;
            entry.raw_offset = header->PointerToRawData;
            entry.raw_size = header->SizeOfRawData;
            entry.characteristics = header->Characteristics;
            sections_.push_back(std::move(entry));
        }
        const IMAGE_DATA_DIRECTORY& relocations = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        std::uint32_t cursor = relocations.VirtualAddress;
        std::uint32_t end = relocations.VirtualAddress + relocations.Size;
        while (relocations.Size && cursor + sizeof(IMAGE_BASE_RELOCATION) <= end) {
            auto block_offset = file_offset_of(cursor);
            auto* block = block_offset ? at_offset<IMAGE_BASE_RELOCATION>(*block_offset) : nullptr;
            if (!block || block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) {
                break;
            }
            std::size_t entry_count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            auto* entries = at_offset<WORD>(*block_offset + sizeof(IMAGE_BASE_RELOCATION));
            for (std::size_t index = 0; entries && index < entry_count; ++index) {
                WORD value = entries[index];
                if ((value >> 12) == IMAGE_REL_BASED_DIR64) {
                    dir64_relocations_.push_back(block->VirtualAddress + (value & 0x0FFF));
                }
            }
            cursor += block->SizeOfBlock;
        }
        std::sort(dir64_relocations_.begin(), dir64_relocations_.end());
        return true;
    }

    std::wstring path_;
    std::vector<std::byte> bytes_;
    std::vector<disk_section> sections_;
    std::vector<std::uint32_t> dir64_relocations_;
    std::uint64_t preferred_base_ = 0;
    std::uint32_t size_of_image_ = 0;
    std::uint32_t header_size_ = 0;
    std::uint32_t time_stamp_ = 0;
};

}
