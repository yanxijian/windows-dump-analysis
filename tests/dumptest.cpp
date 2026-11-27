// Regression fixture for windows-dump-analysis.
// Builds three scenarios so the skill's chains can be exercised on real dumps:
//   crash : null write -> 0xC0000005, full dump written from the unhandled filter
//   hang  : two threads taking the same two critical sections in opposite order
//   leak  : 200k vtable objects, 300 unclosed file handles, 40 parked threads
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <cstdio>
#include <string>

#pragma comment(lib, "dbghelp.lib")

struct Node
{
    virtual ~Node() {}
    virtual int kind() const { return 1; }
    long long payload[11];
    Node()
    {
        for (int i = 0; i < 11; ++i)
        {
            payload[i] = i;
        }
    }
};

struct Node2 : Node
{
    int kind() const override { return 2; }
};

static CRITICAL_SECTION g_csA;
static CRITICAL_SECTION g_csB;

// Full dump with handle data, taken while the exception is still unwinding.
static LONG WINAPI CrashFilter(EXCEPTION_POINTERS *ep)
{
    HANDLE h = CreateFileW(L"crash.dmp", GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE)
    {
        MINIDUMP_EXCEPTION_INFORMATION mei{};
        mei.ThreadId = GetCurrentThreadId();
        mei.ExceptionPointers = ep;
        mei.ClientPointers = FALSE;
        MINIDUMP_TYPE type = static_cast<MINIDUMP_TYPE>(
            MiniDumpWithFullMemory | MiniDumpWithHandleData | MiniDumpWithThreadInfo |
            MiniDumpWithUnloadedModules | MiniDumpWithFullMemoryInfo |
            MiniDumpWithProcessThreadData);
        MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), h, type, &mei, nullptr, nullptr);
        CloseHandle(h);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

static DWORD WINAPI DeadlockThread(void *param)
{
    CRITICAL_SECTION *first = static_cast<CRITICAL_SECTION *>(param);
    CRITICAL_SECTION *second = (first == &g_csA) ? &g_csB : &g_csA;
    EnterCriticalSection(first);
    Sleep(150);
    EnterCriticalSection(second); // opposite order -> deadlock
    return 0;
}

static DWORD WINAPI IdleThread(void *)
{
    Sleep(INFINITE);
    return 0;
}

int wmain(int argc, wchar_t **argv)
{
    if (argc < 2)
    {
        wprintf(L"usage: dumptest crash|hang|leak\n");
        return 2;
    }
    std::wstring mode = argv[1];

    if (mode == L"crash")
    {
        SetUnhandledExceptionFilter(CrashFilter);
        volatile int *p = nullptr;
        *p = 42; // write to null -> 0xC0000005
        return 0;
    }

    if (mode == L"hang")
    {
        InitializeCriticalSection(&g_csA);
        InitializeCriticalSection(&g_csB);
        HANDLE t1 = CreateThread(nullptr, 0, DeadlockThread, &g_csA, 0, nullptr);
        HANDLE t2 = CreateThread(nullptr, 0, DeadlockThread, &g_csB, 0, nullptr);
        wprintf(L"hang pid=%lu, waiting for deadlock\n", GetCurrentProcessId());
        WaitForSingleObject(t1, INFINITE);
        WaitForSingleObject(t2, INFINITE);
        return 0;
    }

    if (mode == L"leak")
    {
        for (int i = 0; i < 200000; ++i)
        {
            Node *n = new Node2();
            if (!n)
            {
                break;
            }
        }
        for (int i = 0; i < 300; ++i)
        {
            CreateFileW(L"C:\\Windows\\win.ini", GENERIC_READ, FILE_SHARE_READ, nullptr,
                        OPEN_EXISTING, 0, nullptr); // intentionally leaked
        }
        for (int i = 0; i < 40; ++i)
        {
            CreateThread(nullptr, 0, IdleThread, nullptr, 0, nullptr);
        }
        wprintf(L"leak pid=%lu, sleeping\n", GetCurrentProcessId());
        Sleep(INFINITE);
    }

    return 2;
}
