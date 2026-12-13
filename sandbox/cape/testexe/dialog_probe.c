/* dialog_probe.c (#4182): a benign test executable for the CAPE click-check proof.
 *
 * Its only behaviour: watch the mouse for a while, show one dialog, and write what it saw to one
 * marker file, then exit 0. No network, no registry, no persistence, no child processes. It asks
 * the questions samples ask to tell a sandbox from a person:
 *   - was the left button pressed in the first 15 s (and pressed twice within the double-click
 *     time), and did the cursor move;
 *   - was the dialog answered, how long it took, and was the cursor inside the dialog when it
 *     closed (a person clicks the button; BM_CLICK leaves the cursor where it was).
 * A GUI-subsystem program with no C runtime I/O (a first console build crashed under capemon at
 * start with STATUS_HEAP_CORRUPTION). Built from this file only (build.sh) and run only in the CAPE sandbox VM; the binary is never
 * committed or copied anywhere else.
 *
 *   %TEMP%\apiary-dialog-probe.txt:
 *     clicks=<n> double_clicks=<n> moved=<0|1> dialog=<ok|cancel|timeout> answer_ms=<n>
 *     cursor_in_dialog=<0|1>
 */
#include <windows.h>

#define TITLE L"APIARY click check"
#define WATCH_MS 15000
#define DIALOG_LIMIT_MS 20000

static volatile LONG answered;
static volatile LONG timed_out;
static RECT dialog_rect;
static volatile DWORD shown_at;

static DWORD WINAPI watch_dialog(LPVOID unused)
{
    HWND dialog = NULL;
    DWORD start = GetTickCount();
    (void)unused;
    while (!answered && GetTickCount() - start < DIALOG_LIMIT_MS) {
        if (dialog == NULL) {
            dialog = FindWindowW(L"#32770", TITLE);
            if (dialog != NULL) {
                shown_at = GetTickCount();
                GetWindowRect(dialog, &dialog_rect);
            }
        } else {
            GetWindowRect(dialog, &dialog_rect);
        }
        Sleep(10);
    }
    if (!answered && dialog != NULL) {
        InterlockedExchange(&timed_out, 1);
        PostMessageW(dialog, WM_CLOSE, 0, 0);
    }
    return 0;
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPSTR command_line, int show)
{
    char temp[MAX_PATH] = "";
    char marker[MAX_PATH + 40];
    char line[200];
    DWORD written;
    HANDLE file;
    int len;
    POINT first, now;
    DWORD start, answered_at, last_down = 0, dbl = GetDoubleClickTime();
    int clicks = 0, doubles = 0, moved = 0, down = 0, answer, inside;
    HANDLE watcher;

    (void)instance;
    (void)previous;
    (void)command_line;
    (void)show;
    Sleep(1000);
    GetCursorPos(&first);
    start = GetTickCount();
    while (GetTickCount() - start < WATCH_MS) {
        int pressed = (GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0;
        if (pressed && !down) {
            DWORD t = GetTickCount();
            clicks++;
            if (last_down != 0 && t - last_down <= dbl)
                doubles++;
            last_down = t;
        }
        down = pressed;
        GetCursorPos(&now);
        if (now.x != first.x || now.y != first.y)
            moved = 1;
        Sleep(5);
    }

    watcher = CreateThread(NULL, 0, watch_dialog, NULL, 0, NULL);
    answer = MessageBoxW(NULL, L"Press OK to continue.", TITLE, MB_OKCANCEL | MB_TOPMOST | MB_SETFOREGROUND);
    answered_at = GetTickCount();
    GetCursorPos(&now);
    InterlockedExchange(&answered, 1);
    if (watcher != NULL) {
        WaitForSingleObject(watcher, 2000);
        CloseHandle(watcher);
    }
    inside = now.x >= dialog_rect.left && now.x < dialog_rect.right && now.y >= dialog_rect.top &&
             now.y < dialog_rect.bottom;

    if (GetTempPathA(sizeof temp, temp) == 0)
        return 1;
    wsprintfA(marker, "%sapiary-dialog-probe.txt", temp);
    len = wsprintfA(line, "clicks=%d double_clicks=%d moved=%d dialog=%s answer_ms=%lu cursor_in_dialog=%d\r\n", clicks,
                    doubles, moved, timed_out ? "timeout" : (answer == IDOK ? "ok" : "cancel"),
                    shown_at ? (unsigned long)(answered_at - shown_at) : 0UL, inside);
    file = CreateFileA(marker, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return 1;
    WriteFile(file, line, (DWORD)len, &written, NULL);
    CloseHandle(file);
    return 0;
}
