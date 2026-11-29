#pragma once

#include <cstddef>

#define ATTACKER_EXPORTS(X)                                                                                      \
    X(attack_hits, unsigned, (void))                                                                             \
    X(attack_reset, void, (void))                                                                                \
    X(attack_patch_entry, bool, (void* vtable, std::size_t slot, bool leave_writable))                           \
    X(attack_patch_entry_private, bool, (void* vtable, std::size_t slot))                                        \
    X(attack_redirect_entry, bool, (void* vtable, std::size_t slot, const void* target))                         \
    X(attack_shadow_vmt, void*, (void* object, std::size_t entries, std::size_t slot))                           \
    X(attack_type_confusion, bool, (void* object, const void* foreign_vtable))                                   \
    X(attack_inline_hook, bool, (void* function))                                                                \
    X(attack_hook_present, bool, (void* swapchain))                                                              \
    X(attack_rehook_start, bool, (void* vtable, std::size_t slot))                                               \
    X(attack_rehook_stop, unsigned, (void))

#define ATTACKER_DECLARE_POINTER(name, result, parameters) using name##_fn = result(*) parameters;
ATTACKER_EXPORTS(ATTACKER_DECLARE_POINTER)
#undef ATTACKER_DECLARE_POINTER
