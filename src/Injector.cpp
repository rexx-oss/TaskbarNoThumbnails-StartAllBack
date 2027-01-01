#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <cwchar>

static constexpr LPCWSTR kWatcherMutexName = L"Local\\TaskbarHookWatcher_Running";
static constexpr LPCWSTR kWatcherStopEvent = L"Local\\TaskbarHookWatcher_Stop";

static DWORD FindExplorerPid() {
    DWORD pid = 0;
    HWND shellWnd = GetShellWindow();
    if (shellWnd) {
        GetWindowThreadProcessId(shellWnd, &pid);
        if (pid) return pid;
    }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe{sizeof(pe)};
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"explorer.exe") == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool IsModuleLoaded(DWORD pid, LPCWSTR dllName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;

    bool found = false;
    MODULEENTRY32W me{sizeof(me)};
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, dllName) == 0) {
                found = true;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

static bool InjectIntoProcess(DWORD pid, LPCWSTR dllPath) {
    if (IsModuleLoaded(pid, L"TaskbarHook.dll")) {
        return true;
    }

    HANDLE hProc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | SYNCHRONIZE,
        FALSE, pid);
    if (!hProc) return false;

    WaitForInputIdle(hProc, 3000);

    SIZE_T bytes = (wcslen(dllPath) + 1) * sizeof(WCHAR);
    void* remoteMem = VirtualAllocEx(hProc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteMem) {
        CloseHandle(hProc);
        return false;
    }

    bool ok = false;
    if (WriteProcessMemory(hProc, remoteMem, dllPath, bytes, nullptr)) {
        auto pLoadLibraryW = reinterpret_cast<LPTHREAD_START_ROUTINE>(
            GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));

        HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0, pLoadLibraryW, remoteMem, 0, nullptr);
        if (hThread) {
            WaitForSingleObject(hThread, INFINITE);
            DWORD exitCode = 0;
            GetExitCodeThread(hThread, &exitCode);
            CloseHandle(hThread);
            ok = (exitCode != 0);
        }
    }

    VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
    CloseHandle(hProc);
    return ok;
}

static bool UnloadFromProcess(DWORD pid) {
    WCHAR evName[64];
    wsprintfW(evName, L"Local\\TaskbarHook_Unload_%lu", pid);
    HANDLE hEv = OpenEventW(EVENT_MODIFY_STATE, FALSE, evName);
    if (!hEv) return false;
    SetEvent(hEv);
    CloseHandle(hEv);
    return true;
}

static void StopWatcherAndUnload() {
    if (HANDLE hStop = OpenEventW(EVENT_MODIFY_STATE, FALSE, kWatcherStopEvent)) {
        SetEvent(hStop);
        CloseHandle(hStop);
    }

    // Wait up to 2s for watcher to release its single-instance mutex
    for (int i = 0; i < 20; ++i) {
        HANDLE hMtx = OpenMutexW(SYNCHRONIZE, FALSE, kWatcherMutexName);
        if (!hMtx) break;
        CloseHandle(hMtx);
        Sleep(100);
    }

    if (DWORD pid = FindExplorerPid()) {
        UnloadFromProcess(pid);
    }
}

static int RunWatcher(LPCWSTR dllPath) {
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, kWatcherMutexName);
    if (!hMutex) return 1;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        // Already watching; still ensure current explorer.exe is injected
        if (DWORD pid = FindExplorerPid()) {
            InjectIntoProcess(pid, dllPath);
        }
        CloseHandle(hMutex);
        return 0;
    }

    HANDLE hStop = CreateEventW(nullptr, TRUE, FALSE, kWatcherStopEvent);
    if (!hStop) {
        ReleaseMutex(hMutex);
        CloseHandle(hMutex);
        return 1;
    }

    for (;;) {
        if (WaitForSingleObject(hStop, 0) == WAIT_OBJECT_0) break;

        DWORD pid = FindExplorerPid();
        if (!pid) {
            if (WaitForSingleObject(hStop, 300) == WAIT_OBJECT_0) break;
            continue;
        }

        InjectIntoProcess(pid, dllPath);

        HANDLE hProc = OpenProcess(SYNCHRONIZE, FALSE, pid);
        if (!hProc) {
            if (WaitForSingleObject(hStop, 500) == WAIT_OBJECT_0) break;
            continue;
        }

        HANDLE waitHandles[2] = { hStop, hProc };
        DWORD res = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);
        CloseHandle(hProc);

        if (res == WAIT_OBJECT_0) break;

        // explorer.exe exited/restarted; give new instance a brief moment
        if (WaitForSingleObject(hStop, 500) == WAIT_OBJECT_0) break;
    }

    CloseHandle(hStop);
    ReleaseMutex(hMutex);
    CloseHandle(hMutex);
    return 0;
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR lpCmdLine, int) {
    WCHAR dllPath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, dllPath, MAX_PATH);
    WCHAR* slash = wcsrchr(dllPath, L'\\');
    if (slash) {
        wcscpy_s(slash + 1, MAX_PATH - (slash + 1 - dllPath), L"TaskbarHook.dll");
    }

    if (lpCmdLine && (wcsstr(lpCmdLine, L"--stop") || wcsstr(lpCmdLine, L"--unload"))) {
        StopWatcherAndUnload();
        return 0;
    }

    if (lpCmdLine && wcsstr(lpCmdLine, L"--status")) {
        DWORD pid = FindExplorerPid();
        return (pid && IsModuleLoaded(pid, L"TaskbarHook.dll")) ? 0 : 1;
    }

    if (GetFileAttributesW(dllPath) == INVALID_FILE_ATTRIBUTES) {
        return 1;
    }

    if (lpCmdLine && wcsstr(lpCmdLine, L"--watch")) {
        return RunWatcher(dllPath);
    }

    DWORD pid = FindExplorerPid();
    return (pid && InjectIntoProcess(pid, dllPath)) ? 0 : 1;
}
