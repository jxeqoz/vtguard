# vtguard

A header-only C++20 library for the **anti-cheat side** of the virtual-method-table (VMT / vtable) fight on Windows x64. It detects when an object's vtable has been hooked, and — the main point of this project — **puts the table back the way the compiler and loader left it**, even when the hook was installed before you ever took a snapshot.

Everything here runs against **real vtables**: a live `std::runtime_error` vtable emitted by MSVC into the program's own image, and a live `IDXGISwapChain` COM vtable inside `dxgi.dll`. The attacker is a DLL the demo loads into **its own process** to simulate the hooks an injected cheat would install — it never touches another process. The examples are the test suite; the README is the tutorial.

> Platform: Windows x64, MSVC (Visual Studio 2022), C++20. Core is header-only in [`include/vtguard/`](include/vtguard). Builds warning-free at `/W4 /WX`.

---

## Table of contents

1. [Why vtables are a target](#1-why-vtables-are-a-target)
2. [How MSVC lays out a vtable on x64](#2-how-msvc-lays-out-a-vtable-on-x64)
3. [RTTI: reading `vtable[-1]`](#3-rtti-reading-vtable-1)
4. [How VMT hooks work](#4-how-vmt-hooks-work)
5. [Detection, method by method](#5-detection-method-by-method)
6. [Restoration, method by method](#6-restoration-method-by-method)
7. [The watchdog and the PAGE_GUARD trap](#7-the-watchdog-and-the-page_guard-trap)
8. [Real-world case: DXGI Present and overlays](#8-real-world-case-dxgi-present-and-overlays)
9. [Limitations, evasions, and false positives](#9-limitations-evasions-and-false-positives)
10. [Build and run](#10-build-and-run)
11. [Full sample output](#11-full-sample-output)

---

## 1. Why vtables are a target

When you call a C++ `virtual` function, the compiler does not hard-code the address. It reads a pointer out of the object (the **vptr**), indexes into a table of function pointers (the **vtable**), and calls through that slot. That indirection is exactly what makes `virtual` useful — and exactly what a cheat abuses.

If a cheat can change one of three things, it sees or redirects your call without patching the call site at all:

- the **vptr** inside the object → point it at a fake table;
- one **entry** in the vtable → point one slot at its own code;
- the **first bytes** of the target function → jump out before your code runs.

For a renderer that means hooking `IDXGISwapChain::Present` to draw an ESP overlay. For game logic it means hooking a damage or visibility method. The defender's job is to notice the table no longer matches what the compiler produced, name what changed, and restore it under the feet of other threads that are still calling through it.

---

## 2. How MSVC lays out a vtable on x64

![MSVC x64 object and vtable layout](docs/object-layout.svg)

A polymorphic object begins with a vptr. Under MSVC the vptr points at **slot `[0]`** of the vtable — the first virtual function — **not** at the RTTI. The `CompleteObjectLocator` lives one pointer *before* the table, at `vtable[-1]`.

With multiple inheritance the object carries **one vptr per base subobject that needs one**. A `Derived : public Base1, public Base2` holds a vptr at `+0x00` (shared by `Base1` and `Derived`) and a second vptr at the offset of the `Base2` subobject. Each vptr points at a different vtable, and each vtable has its own `vtable[-1]` whose `offset` field records *which subobject this is* (`0` for the primary, `0x10` for `Base2` here).

Two details trip up naive checkers, both visible in the demo's first block of output:

- **Adjustor thunks.** When `Base2`'s vtable needs to call a `Derived` override, `this` points at the `Base2` subobject, but the override expects a pointer to the whole `Derived`. The slot therefore holds a tiny thunk — `sub rcx, 16 ; jmp realmethod` — that fixes `this` first. vtguard decodes these so a thunk is not mistaken for a hook:

  ```
  [0] victim.exe+0x3a330 [.text]  adjustor thunk: this -16, jmp victim.exe+0x3a370 [.text]
  ```

- **Two destructors.** You will see two destructor-shaped entries: the real one, and a thunk version for the secondary subobject.

The demo prints the real layout of a `std::runtime_error` at startup — a genuine MSVC vtable, not a toy:

```
+0x00 vptr -> victim.exe+0x40bf0 [.rdata]
      vtable[-1] COL victim.exe+0x63428 [.rdata] signature=1 offset=0x0 pSelf rva=0x63428
      [0] victim.exe+0x1dab0 [.text]  (scalar deleting destructor)
      [1] victim.exe+0x38f60 [.text]  (what)
```

The vtable lives in **`.rdata`** — read-only, non-writable, non-executable. Each entry points into an **executable** section (`.text`) of the **same module**. Those two facts are the backbone of detection.

### COM interfaces

A COM interface such as `IDXGISwapChain` is an array of function pointers with the same shape; `Present` is slot 8 and `ResizeBuffers` is slot 13 of the swap-chain vtable in `dxgi.dll`. COM vtables may or may not carry an MSVC `CompleteObjectLocator`, so for COM vtguard relies on *"points into the owning module and matches the file on disk"* rather than RTTI.

---

## 3. RTTI: reading `vtable[-1]`

![MSVC x64 RTTI chain from vtable minus one](docs/rtti-chain.svg)

On x64 the RTTI structures reference each other by **image-relative RVAs**, not absolute pointers, because the image can load anywhere. To walk the chain you must add each RVA to the module base. [`rtti.hpp`](include/vtguard/rtti.hpp) does exactly that, and validates as it goes:

```cpp
auto locator = try_read<address>(to_address(vtable) - sizeof(void*)); // vtable[-1]
auto header  = try_read<complete_object_locator>(*locator);
if (header->signature != locator_signature_x64) return bad_signature;  // x64 == 1
result.image_base = *locator - header->self;                           // pSelf is this COL's own RVA
if (result.image_base != locator_module->base()) return self_mismatch; // &COL - pSelf must equal base
result.type_descriptor = result.image_base + header->type_descriptor;  // RVA -> absolute
```

The `pSelf` trick is the strongest single check: the locator stores the RVA of *itself*, so `&COL - pSelf` must equal the module base. A fabricated locator sitting in attacker memory cannot satisfy that and also live in the module's read-only data.

From the `TypeDescriptor` you get the decorated name (`.?AVruntime_error@std@@`); from the `ClassHierarchyDescriptor` you get every base and its `mdisp/pdisp/vdisp`, which tells vtguard where each subobject's vptr lives so it can protect *all* of them, not just the first.

> **Why RTTI alone is not enough.** A *shadow VMT* copies `vtable[-1]` along with the table, so RTTI read through the fake table still "reads right". The demo shows this explicitly (`RTTI through the copied vtable[-1] still reads class std::runtime_error (ok)`). That is why the vptr-**location** check — "does the vptr point into a module's `.rdata` at all?" — is the one that actually catches the swap.

---

## 4. How VMT hooks work

![Entry patch, vptr swap and inline hook](docs/hook-kinds.svg)

| Kind | What changes | Caught by | Repaired by |
|---|---|---|---|
| **Entry patch** | one slot in the real table | entry outside module / snapshot / disk | write the slot back |
| **vptr swap / shadow VMT** | the vptr in the object | vptr not in any image | genuine vtable via RTTI on disk |
| **Type confusion** | vptr → another *genuine* vtable | RTTI name / offset mismatch | restore the vptr |
| **Pre-snapshot hook** | a slot, before you looked | disk image comparison | relocated disk image |
| **Inline hook** | first bytes of the function | code bytes vs disk | copy the relocated bytes back |

The attacker DLL in [`examples/attacker/attacker.cpp`](examples/attacker/attacker.cpp) implements each of these against the demo's own objects — it is the stand-in for an injected cheat, kept local to the one process.

---

## 5. Detection, method by method

All detectors live in [`detect.hpp`](include/vtguard/detect.hpp) and report structured [`finding`](include/vtguard/report.hpp)s. Protect an object once; every subobject vtable and every vptr slot is snapshotted:

```cpp
vtguard::guard guard;
guard.protect_object(&object, "runtime_error");
vtguard::report found = guard.verify();      // run every check
```

**5.1 The vptr points into read-only data of the owning module.** Catches vptr swaps and shadow VMTs. [`module_view::from_address`](include/vtguard/pe.hpp) wraps `GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, …)` and the PE section headers:

```cpp
auto module = module_view::from_address(vptr);
if (!module)                        -> vptr_outside_image;  // not in any image at all
else if (!module->is_readonly_data(vptr)) -> vptr_not_readonly;
```

**5.2 Every entry points into an executable section of the expected module.** Catches a slot redirected to injected code:

```
[entry_outside_module] slot 1: attacker.dll+0x10f0 [.text], expected victim.exe+0x38f60 [.text]
```

**5.3 Snapshot comparison.** The cheapest check: compare each live slot and `vtable[-1]` against the values captured at startup. Catches in-place patching of anything that existed when you snapshotted.

**5.4 Page protection.** `VirtualQuery` across the table's pages; `.rdata` must not be writable or executable. A cheat that leaves the page RW to re-hook cheaply is caught even between patches:

```
[table_writable] runtime_error+0x0 vftable (page victim.exe+0x40000 [.rdata] is PAGE_READWRITE)
```

**5.5 RTTI validation.** `vtable[-1]` → COL → TypeDescriptor, with the x64 checks from §3. Catches type confusion — a vptr pointed at a *different* genuine vtable, which passes the location check but fails the name/offset check:

```
[rtti_type_mismatch] vtable says class std::logic_error at +0x0, expected .?AVruntime_error@std@@ at +0x0
```

**5.6 Disk image comparison.** The ground-truth check. Read the module's file, resolve the vtable's slots from raw `.rdata` + relocations (see §6.2), and compare. This is the only memory check that catches a hook installed **before** your snapshot:

```
with ground truth from disk:
  [entry_differs_from_disk] slot 1: victim.exe+0x1dab0 [.text], expected victim.exe+0x38f60 [.text]
```

**5.7 Code comparison.** The vtable can be pristine while the *function* is inline-hooked. [`code.hpp`](include/vtguard/code.hpp) compares the function prologue against the relocated bytes on disk and decodes the jump so it can name where control now flows:

```
[code_differs_from_disk] slot 1: victim.exe+0x38f60 (byte +1 differs from disk, code now flows to attacker.dll+0x10e0)
```

---

## 6. Restoration, method by method

This is the part most write-ups skip. Detection is easy; putting the table back **correctly, atomically, and from a trustworthy source** is the hard part. [`restore.hpp`](include/vtguard/restore.hpp) offers two sources, selected per call:

```cpp
guard.repair(vtguard::restore_source::snapshot); // what we saw at startup
guard.repair(vtguard::restore_source::disk);     // what the file + loader imply
```

### 6.1 From the snapshot

Restore each slot, `vtable[-1]`, and the vptr from the values captured at `protect_object`. Simple and exact — but only as trustworthy as the moment you snapshotted. If the cheat hooked before you started, the snapshot is already poisoned.

### 6.2 From ground truth on disk (+ relocations)

![Restoring vtable entries from the PE file and relocations](docs/restore-from-disk.svg)

The file on disk never saw the hook, so it is the one source a pre-snapshot hook cannot corrupt. But the file stores vtable entries as they would be **at the preferred image base**; the loader rewrote them using the **base relocation table**. [`disk_image.hpp`](include/vtguard/disk_image.hpp) replays that:

```cpp
std::uint64_t delta = loaded_base - preferred_base_;
// only slots that have a DIR64 relocation entry get the delta added
return is_relocated(rva) ? raw + delta : raw;
```

So the expected absolute pointer for a slot is `raw_file_value + (loaded_base - preferred_base)` **iff** that slot has a `IMAGE_REL_BASED_DIR64` relocation. Before trusting the file, vtguard checks it really is the image in memory by matching `TimeDateStamp` and `SizeOfImage`. The same machinery, driven by RTTI, reconstructs the address of an entire genuine vtable (`find_vtable_rva`) so a swapped vptr can be restored even though the object only pointed at attacker memory:

```
genuine vtable located from RTTI in the file on disk: victim.exe+0x40bf0 [.rdata]
```

### 6.3 Writing safely while other threads call through the table

Another thread may be executing `call [rax+8]` on the very slot you are fixing. [`writer.hpp`](include/vtguard/writer.hpp) makes the write a single aligned 8-byte atomic store, bracketed by protection changes:

```cpp
// 1. flip the page to writable (saving the old protection, incl. PAGE_GUARD)
VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old);
// 2. one aligned, atomic pointer-sized store: a caller sees either the old or new value, never a torn pointer
InterlockedExchangePointer(slot, desired);
// 3. restore the intended protection (PAGE_READONLY for .rdata), re-arming PAGE_GUARD if it was set
VirtualProtect(slot, sizeof(void*), intended, &old);
```

**The races, explicitly.** A pointer-sized store to an aligned address is atomic on x64, so no caller ever reads half of an old and half of a new pointer. A caller that already loaded the hooked pointer *before* the exchange still calls the hook once — you cannot unwind a call already dispatched; the watchdog simply closes that window to a few microseconds. Entry restores use `InterlockedExchangePointer`; a function **prologue** restore (§5.7) is a multi-byte copy under `VirtualProtect` + `FlushInstructionCache` — safe for a prologue the hook left executable, and the honest reason inline-hook recovery is best paired with pausing threads in production.

---

## 7. The watchdog and the PAGE_GUARD trap

**Watchdog.** [`watchdog.hpp`](include/vtguard/watchdog.hpp) is a `std::jthread` that re-verifies on an interval and repairs. Against a cheat thread that re-hooks in a loop, it wins the war of attrition — the table ends clean and every re-hook was reverted:

```
attacker re-hooks: 30
watchdog passes: 33, detections: 30, slot writes: 30
PASS watchdog repaired concurrent re-hooks
```

**PAGE_GUARD trap.** Repair tells you *what* changed; the trap tells you *who* did it. [`guard_trap.hpp`](include/vtguard/guard_trap.hpp) sets `PAGE_GUARD` on the watched pages and installs a vectored exception handler. The first access faults; the handler records the faulting instruction's **module**, single-steps past the access, and re-arms the guard. The demo names the writer:

```
trap: write of 0x... by attacker.dll!attack_shadow_vmt+0x72 [.text] on thread 8828
PASS trap names attacker.dll as the writer of the vptr
```

This is a diagnostic, not a wall: a cheat can strip the guard bit (vtguard reports when the bit went missing), and the handler itself can be targeted. It is there to attribute, with a module name and a thread id, the code that touched your table.

---

## 8. Real-world case: DXGI Present and overlays

![Overlay allowlist decision for Present](docs/overlay-allowlist.svg)

The demo creates a **real** Direct3D 11 device and swap chain and inspects the genuine `IDXGISwapChain` vtable in `dxgi.dll`. A clean machine verifies clean:

```
vtable dxgi.dll+0xcd688 [.rdata] (inside dxgi.dll .rdata)
  [ 8] Present       dxgi.dll+0x19530 [.text] -> genuine
  [13] ResizeBuffers dxgi.dll+0x37180 [.text] -> genuine
```

The attacker hooks `Present`; vtguard flags it as **FOREIGN** and restores the slot from `dxgi.dll` on disk, after which the hook is no longer called.

The hard part is **false positives**: Discord, Steam, RivaTuner (RTSS), and OBS all hook `Present` legitimately. [`dxgi.hpp`](include/vtguard/dxgi.hpp) applies an allowlist that follows jumps to the owning module and verifies it, not by name but by **Authenticode signer** via [`authenticode.hpp`](include/vtguard/authenticode.hpp) (`WinVerifyTrust`, embedded signature first, then the catalog). The demo runs this against the **real Discord and TeamSpeak 3 DLLs installed on the machine**:

```
Discord: DiscordHook64.dll ... -> allowed overlay   (signer "Discord Inc.")
TeamSpeak 3: libEGL.dll ...    -> allowed overlay   (signer "TeamSpeak Systems GmbH")
impostor: unsigned attacker build renamed to DiscordHook64.dll -> FOREIGN
```

That last line is the point: the allowlist is keyed on the **signer**, so renaming your cheat to `DiscordHook64.dll` fails the signature check. TeamSpeak ships no `Present` hook of its own, so its rule is signer-only — any module signed by *TeamSpeak Systems GmbH* — which is why the demo can demonstrate it with a signed TS3 module standing in for the overlay.

---

## 9. Limitations, evasions, and false positives

vtguard is an honest user-mode defender. Know what it does **not** stop:

- **Inline hooks on the target function** pass every vtable check — the table still points at the real function. Only §5.7 (code vs disk) sees them, and only for bytes the file predicts. A hook placed deeper than the compared prologue, or in a function that legitimately self-modifies, is missed.
- **Hooking the checker itself.** Everything here is user-mode code in the same address space as the cheat. A cheat that hooks `VirtualProtect`, `GetModuleHandleExW`, `WinVerifyTrust`, or the verify routine can feed vtguard lies. Treat vtguard as one layer; pair it with integrity checks on its own critical functions.
- **Kernel-level cheats** read and write your memory from ring 0. No user-mode scan can be trusted against them; that is a job for a kernel driver or an attested boot path.
- **Snapshot trust.** `restore_source::snapshot` is only as good as the moment you captured it. Prefer `disk` when the file is available and verified; the demo shows a pre-snapshot hook that *only* the disk path catches.
- **PAGE_GUARD is strippable** and single-use per arm; the trap re-arms, but a cheat can clear the bit. vtguard reports when a watched page lost its guard.
- **False positives are real.** Legitimate overlays hook `Present`. A name-based allowlist is trivially defeated and a signer-based one depends on `WinVerifyTrust` being intact and on revocation state. An over-eager "restore everything that isn't dxgi.dll" would fight Discord and Steam on every frame — hence the allowlist.

The right mental model: vtguard raises the cost and the noise of a user-mode VMT hook, names what changed and who changed it, and restores the honest state. It is a strong layer, not a silver bullet.

---

## 10. Build and run

```bat
cmake -S . -B build
cmake --build build --config Release
build\bin\Release\victim.exe
```

Requirements: Windows x64, Visual Studio 2022 (MSVC v143), CMake ≥ 3.24. The core is header-only — to use it in your own project, add [`include/`](include) to your include path and `#include <vtguard/vtguard.hpp>`; link `wintrust` and `crypt32` for the Authenticode checks. The examples build an `attacker.dll` that the `victim.exe` loads into itself; nothing reaches another process.

---

## 11. Full sample output

The complete, unedited run on a real machine is in [`docs/sample-output.txt`](docs/sample-output.txt). It ends with:

```
== summary ==
  32 passed, 0 failed
```

Every scenario detects the hook, names it, restores the table from the stated source, and re-verifies clean — on real `std::runtime_error` and real `IDXGISwapChain` vtables, with real Discord and TeamSpeak 3 modules on the allowlist.

---

## License

MIT — see [LICENSE](LICENSE). For education and authorized, defensive anti-cheat work.
