cmake_minimum_required(VERSION 3.20)
project(TaskbarNoThumbnails LANGUAGES C CXX)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "This project targets Windows x64 only.")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Static CRT (/MT) + zero STL bloat = portable & tiny
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

include(FetchContent)

FetchContent_Declare(
    minhook
    GIT_REPOSITORY https://github.com/TsudaKageyu/minhook.git
    GIT_TAG        v1.3.4
    GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(minhook)

add_compile_definitions(
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    UNICODE
    _UNICODE
)

add_library(TaskbarHook SHARED
    src/HookDll.cpp
)
target_link_libraries(TaskbarHook PRIVATE
    minhook
    user32
)

# GUI subsystem (WIN32) so the background watcher runs with zero console window
add_executable(TaskbarHookInjector WIN32
    src/Injector.cpp
)
target_link_libraries(TaskbarHookInjector PRIVATE
    user32
)

if(MSVC)
    target_link_options(TaskbarHook PRIVATE /OPT:REF /OPT:ICF)
    target_link_options(TaskbarHookInjector PRIVATE /OPT:REF /OPT:ICF)
endif()
