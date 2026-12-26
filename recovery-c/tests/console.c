/* Drive only the requested test process in a new hidden, private console.
 * Never attach to a user's terminal. No passphrase on argv, env or pipes. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>
#include "fixture.h"

static int send_text(HANDLE in,const WCHAR *text) {
    INPUT_RECORD records[128]={0};
    DWORD i,n=(DWORD)wcslen(text),written=0;
    int ok;
    if (n>128) return 0;
    for (i=0;i<n;i++) {
        KEY_EVENT_RECORD *k=&records[i].Event.KeyEvent;
        records[i].EventType=KEY_EVENT;
        k->bKeyDown=TRUE; k->wRepeatCount=1; k->uChar.UnicodeChar=text[i];
        k->wVirtualKeyCode=text[i]==13?VK_RETURN:0;
    }
    ok=WriteConsoleInputW(in,records,n,&written) && written==n;
    SecureZeroMemory(records,sizeof(records));
    return ok;
}
static DWORD drive(WCHAR **args) {
    STARTUPINFOW si={0};
    PROCESS_INFORMATION pi={0};
    WCHAR cmd[4096];
    HANDLE in=GetStdHandle(STD_INPUT_HANDLE);
    DWORD rc=90,mode;
    int wrong=!wcscmp(args[2],L"wrong"),view=!wcscmp(args[2],L"view");
    int step=0;
    ULONGLONG start=GetTickCount64();
    si.cb=sizeof(si);
    if (!GetConsoleMode(in,&mode) || !SetConsoleMode(in,ENABLE_LINE_INPUT|ENABLE_ECHO_INPUT|ENABLE_PROCESSED_INPUT)) return 91;
    if (_snwprintf_s(cmd,4096,_TRUNCATE,L"\"%s\" %s \"%s\" %s %s %s",args[1],wrong?L"verify":args[2],
        args[3],args[4],*args[5]?L"--keyfile":L"",args[5])<0) return 92;
    if (!CreateProcessW(args[1],cmd,NULL,NULL,FALSE,0,NULL,NULL,&si,&pi)) return 93;
    CloseHandle(pi.hThread);
    while (GetTickCount64()-start<45000) {
        if (WaitForSingleObject(pi.hProcess,15)==WAIT_OBJECT_0) {
            if (!GetExitCodeProcess(pi.hProcess,&rc) || rc>1) rc=94;
            else if (!rc && !step) rc=95;
            else if (rc && !step) rc=2;
            else if (rc && view) rc=110+(DWORD)step;
            CloseHandle(pi.hProcess);
            return rc;
        }
        if (!GetConsoleMode(in,&mode) || (mode&ENABLE_ECHO_INPUT)) continue;
        if (!step) {
            Sleep(60); /* the child flushes its own input queue during setup */
            if (!send_text(in,wrong?L"incorrect-test\r":SAMPLE_WIDE L"\r")) break;
            step=1;
            if (view && !send_text(in,L"123456789j18j18k3q")) break;
        }
    }
    TerminateProcess(pi.hProcess,97); WaitForSingleObject(pi.hProcess,5000);
    CloseHandle(pi.hProcess); return 100+(DWORD)step;
}
int wmain(int argc,WCHAR **args) {
    STARTUPINFOW si={0};
    PROCESS_INFORMATION pi={0};
    WCHAR cmd[8192],exe[2048];
    DWORD rc=99;
    if (argc==7 && !wcscmp(args[1],L"--inside")) return (int)drive(args+1);
    if (argc!=6 || !GetModuleFileNameW(NULL,exe,2048)) return 96;
    if (_snwprintf_s(cmd,8192,_TRUNCATE,L"\"%s\" --inside \"%s\" \"%s\" \"%s\" \"%s\" \"%s\"",
        exe,args[1],args[2],args[3],args[4],args[5])<0) return 96;
    si.cb=sizeof(si); si.dwFlags=STARTF_USESHOWWINDOW; si.wShowWindow=SW_HIDE;
    if (!CreateProcessW(exe,cmd,NULL,NULL,FALSE,CREATE_NEW_CONSOLE,NULL,NULL,&si,&pi)) return 98;
    CloseHandle(pi.hThread);
    WaitForSingleObject(pi.hProcess,INFINITE); GetExitCodeProcess(pi.hProcess,&rc);
    CloseHandle(pi.hProcess); return (int)rc;
}
