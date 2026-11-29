#include <vtguard/vtguard.hpp>

#include <d3d11.h>
#include <wrl/client.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <new>
#include <stdexcept>
#include <thread>

#include "../attacker/attacker_api.hpp"

#pragma comment(lib, "d3d11.lib")

namespace {

int passed = 0;
int failed = 0;

constexpr std::size_t what_slot = 1;

template <typename... Args>
void say(std::format_string<Args...> format, Args&&... args)
{
    std::string line = std::format(format, std::forward<Args>(args)...);
    std::fputs(line.c_str(), stdout);
    std::fputc('\n', stdout);
}

void heading(std::string_view title)
{
    say("");
    say("== {} ==", title);
}

void expect(bool condition, std::string_view what)
{
    (condition ? passed : failed) += 1;
    say("  {} {}", condition ? "PASS" : "FAIL", what);
}

void print_report(const vtguard::report& found)
{
    if (found.clean()) {
        say("  verify: clean");
        return;
    }
    say("  verify: {} finding(s)", found.size());
    for (const vtguard::finding& item : found.findings) {
        say("    {}", vtguard::describe(item));
    }
}

void print_repairs(const vtguard::repair_summary& summary)
{
    say("  repair: {} write(s), {} failure(s)", summary.repaired(), summary.failed());
    for (const vtguard::repair_action& action : summary.actions) {
        say("    {}", vtguard::describe(action));
    }
}

struct attacker {
#define ATTACKER_MEMBER(name, result, parameters) name##_fn name = nullptr;
    ATTACKER_EXPORTS(ATTACKER_MEMBER)
#undef ATTACKER_MEMBER

    bool load()
    {
        std::wstring path(MAX_PATH, L'\0');
        path.resize(GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())));
        path = path.substr(0, path.find_last_of(L'\\') + 1) + L"attacker.dll";
        HMODULE module = LoadLibraryW(path.c_str());
        if (!module) {
            return false;
        }
#define ATTACKER_RESOLVE(name, result, parameters) name = reinterpret_cast<name##_fn>(reinterpret_cast<void*>(GetProcAddress(module, #name)));
        ATTACKER_EXPORTS(ATTACKER_RESOLVE)
#undef ATTACKER_RESOLVE
        return attack_hits && attack_rehook_stop;
    }
};

void* as_mutable(vtguard::vtable_pointer table)
{
    return const_cast<void*>(static_cast<const void*>(table));
}

void* slot_address(vtguard::vtable_pointer table, std::size_t slot)
{
    return const_cast<void*>(static_cast<const void*>(table + slot));
}

void show_layout(const std::exception& object)
{
    heading("layout of a real runtime vtable: std::runtime_error (MSVC x64)");
    vtguard::rtti::info complete = vtguard::rtti::inspect_object(&object);
    say("  object {} type {} ({})", vtguard::describe_address(&object), complete.name(), complete.decorated_name);
    auto owner = vtguard::module_view::from_address(vtguard::read_vptr(&object));
    say("  the vtable belongs to {} and that module is on disk: this is the anticheat protecting its own image",
        owner ? owner->name() : "?");
    say("  hierarchy:");
    for (const vtguard::rtti::base_class& base : complete.bases) {
        say("    {:<28} mdisp={} pdisp={} vdisp={}", base.decorated_name, base.where.mdisp, base.where.pdisp, base.where.vdisp);
    }
    for (const vtguard::rtti::subobject& part : vtguard::rtti::enumerate_subobjects(&object)) {
        vtguard::rtti::info details = vtguard::rtti::inspect(part.vtable);
        say("  +0x{:02x} vptr -> {}", part.offset, vtguard::describe_address(part.vtable));
        say("        vtable[-1] COL {} signature=1 offset=0x{:x} pSelf rva=0x{:x}", vtguard::describe_address(details.locator), details.offset,
            details.locator - details.image_base);
        std::size_t count = vtguard::count_entries(part.vtable);
        for (std::size_t index = 0; index < count; ++index) {
            vtguard::address entry = vtguard::to_address(part.vtable[index]);
            std::string note = index == 0 ? "  (scalar deleting destructor)" : index == what_slot ? "  (what)" : "";
            say("        [{}] {}{}", index, vtguard::describe_address(entry), note);
        }
    }
}

void scenario_baseline(vtguard::guard& guard, std::exception& object)
{
    heading("1. baseline snapshot of the real runtime vtable");
    std::size_t parts = guard.protect_object(&object, "runtime_error");
    say("  protected {} subobject vtable(s) and their vptr slot(s)", parts);
    for (const vtguard::vtable_snapshot& snapshot : guard.tables()) {
        say("    {} entries={} type={}", snapshot.label, snapshot.size(), snapshot.decorated_name);
    }
    vtguard::report found = guard.verify();
    print_report(found);
    expect(found.clean(), "untouched process verifies clean");
}

void scenario_entry_patch(vtguard::guard& guard, attacker& attack, std::exception& object)
{
    heading("2. vtable entry patch into a loaded module");
    void* table = as_mutable(vtguard::read_vptr(&object));
    attack.attack_patch_entry(table, what_slot, false);
    say("  attacker overwrote slot {} (what) with a pointer into attacker.dll", what_slot);
    vtguard::report found = guard.verify();
    print_report(found);
    expect(found.has(vtguard::violation::entry_outside_module), "entry outside the owning module detected");
    expect(found.has(vtguard::violation::entry_changed), "snapshot difference detected");
    expect(found.has(vtguard::violation::entry_differs_from_disk), "disk image difference detected");
    print_repairs(guard.repair(vtguard::restore_source::snapshot));
    expect(guard.verify().clean() && object.what() != nullptr, "restored from snapshot, what() callable again");
}

void scenario_private_memory(vtguard::guard& guard, attacker& attack, std::exception& object)
{
    heading("3. entry patch into private executable memory, page left writable");
    void* table = as_mutable(vtguard::read_vptr(&object));
    attack.attack_patch_entry_private(table, what_slot);
    say("  slot {} now points at a stub in unbacked PAGE_EXECUTE_READWRITE memory", what_slot);
    vtguard::report found = guard.verify();
    print_report(found);
    expect(found.has(vtguard::violation::entry_outside_module), "relay stub in unbacked memory detected");
    expect(found.has(vtguard::violation::table_writable), "writable vtable page detected");
    print_repairs(guard.repair(vtguard::restore_source::disk));
    auto page = vtguard::query_memory(vtguard::to_address(table));
    say("  page protection after repair: {}", vtguard::protection_name(page ? page->Protect : 0));
    expect(guard.verify().clean(), "restored from disk and re-protected");
}

void scenario_shadow_vmt(vtguard::guard& guard, attacker& attack, std::exception& object)
{
    heading("4. vptr swap to a shadow vtable (VMT copy on the heap)");
    HMODULE owner_handle = vtguard::module_view::from_address(vtguard::read_vptr(&object))->handle();
    std::size_t entries = vtguard::count_entries(vtguard::read_vptr(&object));
    void* shadow = attack.attack_shadow_vmt(&object, entries, what_slot);
    say("  vptr now {}", vtguard::describe_address(shadow));
    vtguard::rtti::info fooled = vtguard::rtti::inspect(static_cast<vtguard::vtable_pointer>(shadow));
    say("  RTTI through the copied vtable[-1] still reads {} ({})", fooled.name(), vtguard::rtti::to_string(fooled.status));
    vtguard::report found = guard.verify();
    print_report(found);
    expect(found.has(vtguard::violation::vptr_outside_image), "vptr outside any image detected");
    expect(found.has(vtguard::violation::vptr_changed), "vptr change detected");
    auto genuine = vtguard::genuine_vtable_from_disk(owner_handle, vtguard::rtti::decorated_name_of<std::runtime_error>(), 0);
    say("  genuine vtable located from RTTI in the file on disk: {}", genuine ? vtguard::describe_address(*genuine) : "not found");
    print_repairs(guard.repair(vtguard::restore_source::disk));
    expect(guard.verify().clean() && object.what() != nullptr, "vptr restored to the genuine vtable");
}

void scenario_type_confusion(vtguard::guard& guard, attacker& attack, std::exception& object, std::exception& other)
{
    heading("5. vptr swap to another genuine vtable (type confusion)");
    attack.attack_type_confusion(&object, vtguard::read_vptr(&other));
    vtguard::rtti::info now = vtguard::rtti::inspect(vtguard::read_vptr(&object));
    say("  vptr now {} RTTI reads {}", vtguard::describe_address(vtguard::read_vptr(&object)), now.name());
    vtguard::report found = guard.verify();
    print_report(found);
    expect(!found.has(vtguard::violation::vptr_outside_image), "location checks alone are fooled (vptr is in .rdata)");
    expect(found.has(vtguard::violation::rtti_type_mismatch), "RTTI type mismatch detected");
    print_repairs(guard.repair(vtguard::restore_source::snapshot));
    expect(guard.verify().clean(), "vptr restored");
}

void scenario_pre_snapshot(attacker& attack, std::exception& object)
{
    heading("6. hook installed before the snapshot (redirect inside the same module)");
    void* table = as_mutable(vtguard::read_vptr(&object));
    vtguard::vtable_pointer live = vtguard::read_vptr(&object);
    vtguard::address decoy = vtguard::to_address(live[0]);
    attack.attack_redirect_entry(table, what_slot, vtguard::from_address<const void>(decoy));
    say("  slot {} redirected to {} before the guard started", what_slot, vtguard::describe_address(decoy));
    vtguard::guard late;
    late.protect_object(&object, "runtime_error");
    vtguard::report memory_only = late.verify(vtguard::check::memory_only);
    say("  memory-only checks (module range, snapshot, protection, RTTI):");
    print_report(memory_only);
    expect(memory_only.clean(), "memory-only checks miss it, as expected");
    vtguard::report full = late.verify();
    say("  with ground truth from disk:");
    print_report(full);
    expect(full.has(vtguard::violation::entry_differs_from_disk), "disk image comparison catches it");
    print_repairs(late.repair(vtguard::restore_source::disk));
    expect(late.verify().clean(), "restored from the relocated disk image");
}

void scenario_inline_hook(vtguard::guard& guard, attacker& attack, std::exception& object)
{
    heading("7. vtable intact, target function inline-hooked");
    const char* before = object.what();
    vtguard::vtable_pointer table = vtguard::read_vptr(&object);
    void* function = as_mutable(static_cast<vtguard::vtable_pointer>(table[what_slot]));
    attack.attack_inline_hook(function);
    say("  {} now starts with mov rax, imm64; jmp rax", vtguard::describe_address(function));
    vtguard::report memory_only = guard.verify(vtguard::check::memory_only);
    say("  memory-only checks:");
    print_report(memory_only);
    vtguard::report full = guard.verify();
    say("  with code comparison against disk:");
    print_report(full);
    expect(memory_only.clean() && full.has(vtguard::violation::code_differs_from_disk), "inline hook found only by code comparison");
    print_repairs(guard.repair(vtguard::restore_source::disk));
    expect(guard.verify().clean() && object.what() == before, "prologue restored from disk, what() unchanged");
}

void scenario_watchdog(vtguard::guard& guard, attacker& attack, std::exception& object)
{
    heading("8. watchdog vs. a thread that keeps re-hooking");
    vtguard::watchdog dog(guard, std::chrono::milliseconds(2));
    dog.start();
    attack.attack_rehook_start(as_mutable(vtguard::read_vptr(&object)), what_slot);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    unsigned rehooks = attack.attack_rehook_stop();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    dog.stop();
    say("  attacker re-hooks: {}", rehooks);
    say("  watchdog passes: {}, detections: {}, slot writes: {}", dog.passes(), dog.detections(), dog.repairs());
    vtguard::report found = guard.verify();
    print_report(found);
    expect(rehooks > 0 && dog.repairs() > 0, "watchdog repaired concurrent re-hooks");
    expect(found.clean(), "table clean after the attacker stops");
}

void scenario_guard_trap(vtguard::guard& guard, attacker& attack, std::exception& object)
{
    heading("9. PAGE_GUARD + vectored handler write trap");
    vtguard::guard_trap& trap = vtguard::guard_trap::instance();
    HMODULE self = GetModuleHandleW(nullptr);

    void* storage = VirtualAlloc(nullptr, vtguard::guard_trap::page_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    auto* guarded = new (storage) std::runtime_error("guarded object on its own page");
    vtguard::guard local;
    local.protect_object(guarded, "guarded runtime_error");
    trap.trust(self);
    trap.watch(guarded, sizeof(void*));
    std::size_t entries = vtguard::count_entries(vtguard::read_vptr(guarded));
    attack.attack_shadow_vmt(guarded, entries, what_slot);
    vtguard::report object_report = local.verify();
    vtguard::repair_summary object_repair = local.repair(vtguard::restore_source::disk);
    trap.disarm_all();
    std::vector<vtguard::trap_event> object_events = trap.drain();
    say("  a) object placed on its own page, vptr slot watched");
    for (const vtguard::trap_event& event : object_events) {
        say("    trap: {}", vtguard::describe(event));
    }
    print_report(object_report);
    print_repairs(object_repair);
    bool writer_named = false;
    for (const vtguard::trap_event& event : object_events) {
        auto module = vtguard::module_view::from_address(event.instruction);
        writer_named = writer_named || (event.access == vtguard::access_kind::write && module && module->name() == "attacker.dll");
    }
    expect(writer_named, "trap names attacker.dll as the writer of the vptr");
    expect(local.verify().clean(), "guarded object repaired");
    guarded->~runtime_error();
    VirtualFree(storage, 0, MEM_RELEASE);

    vtguard::vtable_pointer table = vtguard::read_vptr(&object);
    std::size_t count = vtguard::count_entries(table);
    trap.trust(self);
    trap.watch(table - 1, (count + 1) * sizeof(void*));
    attack.attack_patch_entry(as_mutable(table), what_slot, false);
    std::vector<vtguard::address> stripped = trap.stripped_pages();
    vtguard::report table_report = guard.verify();
    vtguard::repair_summary table_repair = guard.repair(vtguard::restore_source::disk);
    trap.disarm_all();
    std::vector<vtguard::trap_event> table_events = trap.drain();
    say("  b) vtable page in .rdata watched");
    for (const vtguard::trap_event& event : table_events) {
        say("    trap: {}", vtguard::describe(event));
    }
    say("    guard bit still present after the attack: {}", stripped.empty() ? "yes (attacker restored the old protection)" : "no");
    print_report(table_report);
    print_repairs(table_repair);
    bool foreign_writer = false;
    for (const vtguard::trap_event& event : table_events) {
        auto module = vtguard::module_view::from_address(event.instruction);
        foreign_writer = foreign_writer || (module && module->name() == "attacker.dll");
    }
    expect(foreign_writer, "trap reports attacker.dll touching the vtable page");
    expect(guard.verify().clean(), "vtable repaired");
}

struct swapchain_setup {
    HWND window = nullptr;
    Microsoft::WRL::ComPtr<ID3D11Device> device;
    Microsoft::WRL::ComPtr<ID3D11DeviceContext> context;
    Microsoft::WRL::ComPtr<IDXGISwapChain> chain;
    std::string driver;

    bool create()
    {
        window = CreateWindowExW(0, L"STATIC", L"vtguard", WS_OVERLAPPEDWINDOW, 0, 0, 320, 240, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
        if (!window) {
            return false;
        }
        DXGI_SWAP_CHAIN_DESC description{};
        description.BufferCount = 2;
        description.BufferDesc.Width = 320;
        description.BufferDesc.Height = 240;
        description.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        description.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        description.OutputWindow = window;
        description.SampleDesc.Count = 1;
        description.Windowed = TRUE;
        description.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
        const std::pair<D3D_DRIVER_TYPE, const char*> drivers[] = {{D3D_DRIVER_TYPE_HARDWARE, "hardware"}, {D3D_DRIVER_TYPE_WARP, "WARP"}};
        for (const auto& [type, name] : drivers) {
            if (SUCCEEDED(D3D11CreateDeviceAndSwapChain(nullptr, type, nullptr, 0, nullptr, 0, D3D11_SDK_VERSION, &description, &chain, &device, nullptr,
                                                        &context))) {
                driver = name;
                return true;
            }
        }
        return false;
    }

    ~swapchain_setup()
    {
        chain.Reset();
        context.Reset();
        device.Reset();
        if (window) {
            DestroyWindow(window);
        }
    }
};

void print_swapchain(const vtguard::dxgi::swapchain_report& found)
{
    say("  vtable {} ({})", vtguard::describe_address(found.vtable), found.vtable_in_dxgi ? "inside dxgi.dll .rdata" : "NOT inside dxgi.dll");
    for (const vtguard::dxgi::slot_report& slot : found.slots) {
        say("    [{:>2}] {:<13} {} -> {}", slot.index, slot.name, vtguard::describe_address(slot.entry), vtguard::dxgi::to_string(slot.result));
        say("         {}", slot.reason);
    }
}

void print_slot(const vtguard::dxgi::slot_report& slot)
{
    say("    [{:>2}] {:<13} {} -> {}", slot.index, slot.name, vtguard::describe_address(slot.entry), vtguard::dxgi::to_string(slot.result));
    say("         {}", slot.reason);
}

void* present_slot_of(IDXGISwapChain* chain)
{
    return slot_address(vtguard::read_vptr(chain), vtguard::dxgi::present_index);
}

std::optional<std::wstring> find_discord_hook()
{
    wchar_t local[MAX_PATH]{};
    if (!GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH)) {
        return std::nullopt;
    }
    std::error_code error;
    std::optional<std::wstring> found;
    for (const auto& app : std::filesystem::directory_iterator(std::filesystem::path(local) / L"Discord", error)) {
        if (!app.path().filename().wstring().starts_with(L"app-")) {
            continue;
        }
        for (const auto& module : std::filesystem::directory_iterator(app.path() / L"modules", error)) {
            if (!module.path().filename().wstring().starts_with(L"discord_hook")) {
                continue;
            }
            for (auto it = std::filesystem::recursive_directory_iterator(module.path(), error); it != std::filesystem::recursive_directory_iterator();
                 it.increment(error)) {
                if (vtguard::iequals(it->path().filename().wstring(), L"DiscordHook64.dll")) {
                    found = it->path().wstring();
                }
            }
        }
    }
    return found;
}

std::optional<std::wstring> find_teamspeak_module()
{
    wchar_t directory[MAX_PATH]{};
    DWORD size = sizeof(directory);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TeamSpeak 3 Client", nullptr, RRF_RT_REG_SZ, nullptr, directory, &size) != ERROR_SUCCESS) {
        size = sizeof(directory);
        if (RegGetValueW(HKEY_CURRENT_USER, L"SOFTWARE\\TeamSpeak 3 Client", nullptr, RRF_RT_REG_SZ, nullptr, directory, &size) != ERROR_SUCCESS) {
            return std::nullopt;
        }
    }
    std::vector<std::pair<std::uintmax_t, std::wstring>> candidates;
    std::error_code error;
    for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
        if (vtguard::iequals(entry.path().extension().wstring(), L".dll")) {
            candidates.emplace_back(entry.file_size(error), entry.path().wstring());
        }
    }
    std::sort(candidates.begin(), candidates.end());
    for (const auto& [bytes, path] : candidates) {
        vtguard::authenticode::signature signature = vtguard::authenticode::verify_file(path);
        if (signature.trusted && signature.signer == L"TeamSpeak Systems GmbH") {
            return path;
        }
    }
    return std::nullopt;
}

std::string display_path(const std::wstring& path)
{
    const std::pair<const wchar_t*, const wchar_t*> roots[] = {{L"LOCALAPPDATA", L"%LOCALAPPDATA%"}, {L"ProgramFiles", L"%ProgramFiles%"}};
    for (const auto& [variable, token] : roots) {
        wchar_t value[MAX_PATH]{};
        DWORD length = GetEnvironmentVariableW(variable, value, MAX_PATH);
        if (length && length < MAX_PATH && path.size() > length && vtguard::iequals(std::wstring_view(path).substr(0, length), value)) {
            return vtguard::narrow(token + path.substr(length));
        }
    }
    return vtguard::narrow(vtguard::file_name_of(path));
}

void simulate_installed_overlay(IDXGISwapChain* chain, const vtguard::dxgi::swapchain_inspector& inspector, const std::optional<std::wstring>& path,
                                std::string_view product)
{
    if (!path) {
        say("  {}: not installed on this machine, skipped", product);
        return;
    }
    say("  {} (real install): {}", product, display_path(*path));
    vtguard::authenticode::signature on_disk = vtguard::authenticode::verify_file(*path);
    say("    file on disk: {}", vtguard::authenticode::describe(on_disk));
    HMODULE module = LoadLibraryExW(path->c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
    auto view = vtguard::module_view::from_handle(module);
    if (!view) {
        say("  {}: could not map {}", product, vtguard::narrow(vtguard::file_name_of(*path)));
        return;
    }
    vtguard::address detour = view->base() + vtguard::nt_headers_of(view->base())->OptionalHeader.AddressOfEntryPoint;
    say("    mapped without running it, Present pointed into its code");
    vtguard::write_result installed = vtguard::exchange_pointer(present_slot_of(chain), vtguard::from_address<const void>(detour));
    vtguard::dxgi::slot_report slot = inspector.inspect(chain).slots.front();
    vtguard::exchange_pointer(present_slot_of(chain), vtguard::from_address<const void>(installed.previous));
    print_slot(slot);
    FreeLibrary(module);
    expect(slot.result == vtguard::dxgi::verdict::allowed_overlay, std::format("{} accepted by the allowlist", product));
}

void scenario_real_overlays(IDXGISwapChain* chain, const vtguard::dxgi::swapchain_inspector& inspector)
{
    heading("12. real overlays: Discord and TeamSpeak 3");
    simulate_installed_overlay(chain, inspector, find_discord_hook(), "Discord");
    simulate_installed_overlay(chain, inspector, find_teamspeak_module(), "TeamSpeak 3");

    std::wstring impostor_path(MAX_PATH, L'\0');
    impostor_path.resize(GetModuleFileNameW(nullptr, impostor_path.data(), static_cast<DWORD>(impostor_path.size())));
    impostor_path = impostor_path.substr(0, impostor_path.find_last_of(L'\\') + 1) + L"DiscordHook64.dll";
    HMODULE impostor = LoadLibraryW(impostor_path.c_str());
    if (!impostor) {
        expect(false, "load the unsigned DiscordHook64.dll impostor");
        return;
    }
    vtguard::address detour = vtguard::to_address(reinterpret_cast<const void*>(GetProcAddress(impostor, "attack_hits")));
    say("  impostor: unsigned attacker build renamed to DiscordHook64.dll, Present pointed into it");
    vtguard::exchange_pointer(present_slot_of(chain), vtguard::from_address<const void>(detour));
    vtguard::dxgi::slot_report spoofed = inspector.inspect(chain).slots.front();
    print_slot(spoofed);
    expect(spoofed.result == vtguard::dxgi::verdict::foreign, "name spoofing rejected by the signer check");
    print_repairs(inspector.restore(chain));
    expect(inspector.inspect(chain).clean(), "Present restored after the impostor");
    FreeLibrary(impostor);
}

void scenario_dxgi(attacker& attack)
{
    heading("10. real DXGI swap chain: IDXGISwapChain::Present / ResizeBuffers");
    swapchain_setup setup;
    if (!setup.create()) {
        expect(false, "create a D3D11 device and swap chain");
        return;
    }
    say("  D3D11 {} device, swap chain {}", setup.driver, vtguard::describe_address(setup.chain.Get()));
    vtguard::dxgi::swapchain_inspector inspector;
    auto dxgi_module = vtguard::module_view::from_name(L"dxgi.dll");
    say("  dxgi.dll: {}", vtguard::authenticode::describe(vtguard::authenticode::verify_file(dxgi_module->path())));
    say("  overlay allowlist:");
    for (const vtguard::dxgi::overlay_rule& rule : inspector.rules()) {
        std::string signers;
        for (const std::wstring& signer : rule.signers) {
            signers += (signers.empty() ? "" : ", ") + vtguard::narrow(signer);
        }
        say("    {:<26} signer: {}", vtguard::narrow(rule.module),
            !rule.require_signature ? "not required (weak rule)" : signers.empty() ? "any trusted signer" : signers);
    }
    vtguard::dxgi::swapchain_report clean = inspector.inspect(setup.chain.Get());
    print_swapchain(clean);
    expect(clean.clean(), "unhooked swap chain is genuine");

    heading("11. attacker hooks the real Present slot");
    attack.attack_reset();
    attack.attack_hook_present(setup.chain.Get());
    setup.chain->Present(0, 0);
    say("  attacker hooked Present, one Present() call -> hook hits = {}", attack.attack_hits());
    vtguard::dxgi::swapchain_report hooked = inspector.inspect(setup.chain.Get());
    print_swapchain(hooked);
    expect(!hooked.clean() && hooked.slots[0].result == vtguard::dxgi::verdict::foreign, "Present hook flagged as foreign");
    print_repairs(inspector.restore(setup.chain.Get()));
    setup.chain->Present(0, 0);
    vtguard::dxgi::swapchain_report restored = inspector.inspect(setup.chain.Get());
    print_swapchain(restored);
    expect(restored.clean() && attack.attack_hits() == 1, "Present restored from dxgi.dll on disk, hook no longer called");

    scenario_real_overlays(setup.chain.Get(), inspector);
}

}

int wmain()
{
    attacker attack;
    if (!attack.load()) {
        say("could not load attacker.dll");
        return 2;
    }

    std::runtime_error object("sensitive config value");
    std::logic_error other("a different type");
    show_layout(object);

    vtguard::guard guard;
    scenario_baseline(guard, object);
    scenario_entry_patch(guard, attack, object);
    scenario_private_memory(guard, attack, object);
    scenario_shadow_vmt(guard, attack, object);
    scenario_type_confusion(guard, attack, object, other);
    scenario_pre_snapshot(attack, object);
    scenario_inline_hook(guard, attack, object);
    scenario_watchdog(guard, attack, object);
    scenario_guard_trap(guard, attack, object);
    scenario_dxgi(attack);

    heading("summary");
    say("  {} passed, {} failed", passed, failed);
    return failed == 0 ? 0 : 1;
}
