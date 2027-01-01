#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dwmapi.h>
#include <intrin.h>

#include <atomic>
#include <cstdint>

#include "MinHook.h"

#pragma intrinsic(_ReturnAddress)

namespace {

HMODULE g_hSelf = nullptr;
HANDLE g_unloadEvent = nullptr;

std::atomic<bool> g_dwmapiHooked{false};
std::atomic<bool> g_user32Hooked{false};

constexpr size_t kMaxTrackedHwnds = 64;
constexpr size_t kMaxTrackedAtoms = 32;
std::atomic<HWND> g_thumbHwnds[kMaxTrackedHwnds]{};
std::atomic<ATOM> g_thumbAtoms[kMaxTrackedAtoms]{};

LPCWSTR BaseFileName(LPCWSTR path) {
    if (!path) return L"";
    LPCWSTR last = path;
    for (LPCWSTR p = path; *p; ++p) {
        if (*p == L'\\' || *p == L'/') last = p + 1;
    }
    return last;
}

bool IsModuleNamed(LPCWSTR path, LPCWSTR targetName) {
    return path && (_wcsicmp(BaseFileName(path), targetName) == 0);
}

HMODULE CallerModuleFromAddress(void* addr) {
    HMODULE mod = nullptr;
    GetModuleHandleExW(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        static_cast<LPCWSTR>(addr), &mod);
    return mod;
}

bool IsShellProtectedClass(LPCWSTR cls) {
    if (!cls || !cls[0]) return true;
    return _wcsicmp(cls, L"Shell_TrayWnd") == 0 ||
           _wcsicmp(cls, L"Shell_SecondaryTrayWnd") == 0 ||
           _wcsicmp(cls, L"Progman") == 0 ||
           _wcsicmp(cls, L"WorkerW") == 0 ||
           _wcsicmp(cls, L"DV2ControlHost") == 0 ||
           _wcsicmp(cls, L"MSTaskListWClass") == 0 ||
           _wcsicmp(cls, L"MSTaskSwWClass") == 0 ||
           _wcsicmp(cls, L"TrayNotifyWnd") == 0 ||
           _wcsicmp(cls, L"Button") == 0;
}

void TrackThumbnailHwnd(HWND hWnd) {
    if (!hWnd || !IsWindow(hWnd)) return;
    for (size_t i = 0; i < kMaxTrackedHwnds; ++i) {
        HWND cur = g_thumbHwnds[i].load(std::memory_order_relaxed);
        if (cur == hWnd) return;
        if (cur == nullptr || !IsWindow(cur)) {
            if (g_thumbHwnds[i].compare_exchange_strong(cur, hWnd, std::memory_order_release)) {
                return;
            }
        }
    }
}

void TrackThumbnailAtom(ATOM atom) {
    if (!atom) return;
    for (size_t i = 0; i < kMaxTrackedAtoms; ++i) {
        ATOM cur = g_thumbAtoms[i].load(std::memory_order_relaxed);
        if (cur == atom) return;
        if (cur == 0) {
            if (g_thumbAtoms[i].compare_exchange_strong(cur, atom, std::memory_order_release)) {
                return;
            }
        }
    }
}

bool IsTrackedAtom(ATOM atom) {
    if (!atom) return false;
    for (size_t i = 0; i < kMaxTrackedAtoms; ++i) {
        ATOM cur = g_thumbAtoms[i].load(std::memory_order_acquire);
        if (cur == 0) break;
        if (cur == atom) return true;
    }
    return false;
}

bool IsTrackedThumbnailWindow(HWND hWnd) {
    if (!hWnd) return false;

    for (size_t i = 0; i < kMaxTrackedHwnds; ++i) {
        if (g_thumbHwnds[i].load(std::memory_order_acquire) == hWnd) {
            return true;
        }
    }

    ATOM atom = static_cast<ATOM>(GetClassWord(hWnd, GCW_ATOM));
    if (IsTrackedAtom(atom)) return true;

    WCHAR cls[64]{};
    if (GetClassNameW(hWnd, cls, ARRAYSIZE(cls)) > 0) {
        if (_wcsicmp(cls, L"TaskListThumbnailWnd") == 0) {
            TrackThumbnailAtom(atom);
            TrackThumbnailHwnd(hWnd);
            return true;
        }
    }
    return false;
}

// ============================================================================
// Hooks: user32 + dwmapi + kernelbase
// ============================================================================
using ShowWindow_t = decltype(&ShowWindow);
using ShowWindowAsync_t = decltype(&ShowWindowAsync);
using SetWindowPos_t = decltype(&SetWindowPos);
using AnimateWindow_t = decltype(&AnimateWindow);
using CreateWindowExW_t = decltype(&CreateWindowExW);
using DwmRegisterThumbnail_t = decltype(&DwmRegisterThumbnail);
using LoadLibraryExW_t = decltype(&LoadLibraryExW);

ShowWindow_t ShowWindow_Original = nullptr;
ShowWindowAsync_t ShowWindowAsync_Original = nullptr;
SetWindowPos_t SetWindowPos_Original = nullptr;
AnimateWindow_t AnimateWindow_Original = nullptr;
CreateWindowExW_t CreateWindowExW_Original = nullptr;
DwmRegisterThumbnail_t DwmRegisterThumbnail_Original = nullptr;
LoadLibraryExW_t LoadLibraryExW_Original = nullptr;

BOOL WINAPI ShowWindow_Hook(HWND hWnd, int nCmdShow) {
    if (nCmdShow != SW_HIDE && IsTrackedThumbnailWindow(hWnd)) {
        return ShowWindow_Original(hWnd, SW_HIDE);
    }
    return ShowWindow_Original(hWnd, nCmdShow);
}

BOOL WINAPI ShowWindowAsync_Hook(HWND hWnd, int nCmdShow) {
    if (nCmdShow != SW_HIDE && IsTrackedThumbnailWindow(hWnd)) {
        return ShowWindowAsync_Original(hWnd, SW_HIDE);
    }
    return ShowWindowAsync_Original(hWnd, nCmdShow);
}

BOOL WINAPI SetWindowPos_Hook(HWND hWnd, HWND hWndInsertAfter, int X, int Y, int cx, int cy, UINT uFlags) {
    if ((uFlags & SWP_SHOWWINDOW) && IsTrackedThumbnailWindow(hWnd)) {
        uFlags = (uFlags & ~SWP_SHOWWINDOW) | SWP_HIDEWINDOW;
    }
    return SetWindowPos_Original(hWnd, hWndInsertAfter, X, Y, cx, cy, uFlags);
}

BOOL WINAPI AnimateWindow_Hook(HWND hWnd, DWORD dwTime, DWORD dwFlags) {
    if (!(dwFlags & AW_HIDE) && IsTrackedThumbnailWindow(hWnd)) {
        if (ShowWindow_Original) ShowWindow_Original(hWnd, SW_HIDE);
        return TRUE;
    }
    return AnimateWindow_Original(hWnd, dwTime, dwFlags);
}

HWND WINAPI CreateWindowExW_Hook(
    DWORD dwExStyle, LPCWSTR lpClassName, LPCWSTR lpWindowName, DWORD dwStyle,
    int X, int Y, int nWidth, int nHeight, HWND hWndParent, HMENU hMenu, HINSTANCE hInstance, LPVOID lpParam) {
    bool isThumbClass = false;
    if (IS_INTRESOURCE(lpClassName)) {
        isThumbClass = IsTrackedAtom(static_cast<ATOM>(reinterpret_cast<ULONG_PTR>(lpClassName)));
    } else if (lpClassName) {
        isThumbClass = (_wcsicmp(lpClassName, L"TaskListThumbnailWnd") == 0);
    }

    if (isThumbClass && (dwStyle & WS_VISIBLE)) {
        dwStyle &= ~WS_VISIBLE;
    }

    HWND hWnd = CreateWindowExW_Original(
        dwExStyle, lpClassName, lpWindowName, dwStyle,
        X, Y, nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam);

    if (hWnd && isThumbClass) {
        TrackThumbnailHwnd(hWnd);
        TrackThumbnailAtom(static_cast<ATOM>(GetClassWord(hWnd, GCW_ATOM)));
    }
    return hWnd;
}

HRESULT WINAPI DwmRegisterThumbnail_Hook(HWND hwndDestination, HWND hwndSource, PHTHUMBNAIL phThumbnailId) {
    HMODULE callerMod = CallerModuleFromAddress(_ReturnAddress());
    WCHAR callerPath[MAX_PATH]{};
    LPCWSTR callerName = L"";
    if (callerMod && GetModuleFileNameW(callerMod, callerPath, MAX_PATH)) {
        callerName = BaseFileName(callerPath);
    }

    bool fromTaskbar =
        (_wcsnicmp(callerName, L"StartAllBack", 12) == 0) ||
        (_wcsnicmp(callerName, L"StartIsBack", 11) == 0) ||
        (_wcsicmp(callerName, L"taskbar.dll") == 0) ||
        (_wcsnicmp(callerName, L"ep_taskbar", 10) == 0);

    if (fromTaskbar) {
        WCHAR destCls[64]{};
        GetClassNameW(hwndDestination, destCls, ARRAYSIZE(destCls));
        if (!IsShellProtectedClass(destCls)) {
            TrackThumbnailHwnd(hwndDestination);
            TrackThumbnailAtom(static_cast<ATOM>(GetClassWord(hwndDestination, GCW_ATOM)));
            if (ShowWindow_Original) ShowWindow_Original(hwndDestination, SW_HIDE);
        }

        HWND root = GetAncestor(hwndDestination, GA_ROOT);
        if (root && root != hwndDestination) {
            WCHAR rootCls[64]{};
            GetClassNameW(root, rootCls, ARRAYSIZE(rootCls));
            if (!IsShellProtectedClass(rootCls)) {
                TrackThumbnailHwnd(root);
                TrackThumbnailAtom(static_cast<ATOM>(GetClassWord(root, GCW_ATOM)));
                if (ShowWindow_Original) ShowWindow_Original(root, SW_HIDE);
            }
        }
    }

    return DwmRegisterThumbnail_Original(hwndDestination, hwndSource, phThumbnailId);
}

void HookUser32() {
    if (g_user32Hooked.exchange(true)) return;
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (!u32) return;

    struct { const char* name; void* hook; void** orig; } hooks[] = {
        { "ShowWindow",      &ShowWindow_Hook,      reinterpret_cast<void**>(&ShowWindow_Original) },
        { "ShowWindowAsync", &ShowWindowAsync_Hook, reinterpret_cast<void**>(&ShowWindowAsync_Original) },
        { "SetWindowPos",    &SetWindowPos_Hook,    reinterpret_cast<void**>(&SetWindowPos_Original) },
        { "AnimateWindow",   &AnimateWindow_Hook,   reinterpret_cast<void**>(&AnimateWindow_Original) },
        { "CreateWindowExW", &CreateWindowExW_Hook, reinterpret_cast<void**>(&CreateWindowExW_Original) },
    };

    for (auto& h : hooks) {
        void* fn = GetProcAddress(u32, h.name);
        if (fn && MH_CreateHook(fn, h.hook, h.orig) == MH_OK) {
            MH_EnableHook(fn);
        }
    }
}

void HookDwmapi(HMODULE mod) {
    if (!mod || g_dwmapiHooked.exchange(true)) return;
    void* fn = GetProcAddress(mod, "DwmRegisterThumbnail");
    if (fn && MH_CreateHook(fn, &DwmRegisterThumbnail_Hook,
                            reinterpret_cast<void**>(&DwmRegisterThumbnail_Original)) == MH_OK) {
        MH_EnableHook(fn);
    }
}

HMODULE WINAPI LoadLibraryExW_Hook(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    HMODULE mod = LoadLibraryExW_Original(lpLibFileName, hFile, dwFlags);
    if (mod && IsModuleNamed(lpLibFileName, L"dwmapi.dll")) {
        HookDwmapi(mod);
    }
    return mod;
}

DWORD WINAPI WorkerThread(LPVOID) {
    WCHAR evName[64];
    wsprintfW(evName, L"Local\\TaskbarHook_Unload_%lu", GetCurrentProcessId());
    g_unloadEvent = CreateEventW(nullptr, TRUE, FALSE, evName);

    if (MH_Initialize() == MH_OK) {
        HookUser32();

        if (HMODULE dwm = GetModuleHandleW(L"dwmapi.dll")) {
            HookDwmapi(dwm);
        }

        HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
        if (kb) {
            void* pLoadLib = GetProcAddress(kb, "LoadLibraryExW");
            if (pLoadLib && MH_CreateHook(pLoadLib, &LoadLibraryExW_Hook,
                                          reinterpret_cast<void**>(&LoadLibraryExW_Original)) == MH_OK) {
                MH_EnableHook(pLoadLib);
            }
        }

        if (g_unloadEvent) {
            WaitForSingleObject(g_unloadEvent, INFINITE);
        }

        MH_DisableHook(MH_ALL_HOOKS);
        Sleep(50);
        MH_Uninitialize();
    }

    if (g_unloadEvent) {
        CloseHandle(g_unloadEvent);
        g_unloadEvent = nullptr;
    }

    FreeLibraryAndExitThread(g_hSelf, 0);
}

} // namespace

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_hSelf = hModule;
        DisableThreadLibraryCalls(hModule);
        HANDLE hThread = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    }
    return TRUE;
}
