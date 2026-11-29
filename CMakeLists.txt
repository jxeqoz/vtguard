cmake_minimum_required(VERSION 3.24)

project(vtguard VERSION 0.1.0 LANGUAGES CXX)

if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "vtguard targets MSVC on Windows x64")
endif()

add_library(vtguard INTERFACE)
add_library(vtguard::vtguard ALIAS vtguard)
target_include_directories(vtguard INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_features(vtguard INTERFACE cxx_std_20)
target_compile_definitions(vtguard INTERFACE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(vtguard INTERFACE wintrust crypt32)

option(VTGUARD_BUILD_EXAMPLES "Build the victim and attacker examples" ON)

if(VTGUARD_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()
