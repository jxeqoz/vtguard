set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

set(VTGUARD_WARNINGS /W4 /WX /permissive- /utf-8)

add_library(attacker SHARED attacker/attacker.cpp)
target_compile_features(attacker PRIVATE cxx_std_20)
target_compile_definitions(attacker PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(attacker PRIVATE ${VTGUARD_WARNINGS})

add_executable(victim victim/main.cpp)
target_link_libraries(victim PRIVATE vtguard::vtguard d3d11 dxgi)
target_compile_options(victim PRIVATE ${VTGUARD_WARNINGS})
add_dependencies(victim attacker)

add_library(impostor SHARED attacker/attacker.cpp)
set_target_properties(impostor PROPERTIES OUTPUT_NAME DiscordHook64)
target_compile_features(impostor PRIVATE cxx_std_20)
target_compile_definitions(impostor PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(impostor PRIVATE ${VTGUARD_WARNINGS})
add_dependencies(victim impostor)
