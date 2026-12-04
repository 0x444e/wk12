// service.cpp - CSTBackupAgent
// Simple harmless teaching service for Week 11 credential forensics.
// Runs as BackupUser. Periodically writes a timestamp to a log file.
// Associated with the BackupUser account for LSA secret generation.
//
// Build: g++ -m32 -Os -s -static -o CSTBackupAgent.exe service.cpp

#include <windows.h>
#include <stdio.h>
#include <time.h>

#define SERVICE_NAME        "CSTBackupAgent"
#define SERVICE_DISPLAY     "CST Teaching Backup Agent"
#define LOG_FILE            "C:\\ProgramData\\CST3510\\backup.log"
#define SLEEP_INTERVAL_MS   30000   // 30 seconds

SERVICE_STATUS          g_Status;
SERVICE_STATUS_HANDLE   g_hStatus = NULL;
HANDLE                  g_hStopEvent = NULL;

static void WriteLog(const char* msg) {
    FILE* f = fopen(LOG_FILE, "a");
    if (f) {
        time_t now = time(NULL);
        struct tm* t = localtime(&now);
        fprintf(f, "[%04d-%02d-%02d %02d:%02d:%02d] %s\n",
            t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
            t->tm_hour, t->tm_min, t->tm_sec, msg);
        fclose(f);
    }
}

static DWORD WINAPI ServiceWorker(LPVOID) {
    WriteLog("Service worker thread started.");
    while (WaitForSingleObject(g_hStopEvent, SLEEP_INTERVAL_MS) == WAIT_TIMEOUT) {
        WriteLog("Periodic heartbeat — teaching demonstration only.");
    }
    WriteLog("Service worker thread stopping.");
    return 0;
}

static void WINAPI ServiceCtrlHandler(DWORD code) {
    switch (code) {
    case SERVICE_CONTROL_STOP:
        g_Status.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_hStatus, &g_Status);
        SetEvent(g_hStopEvent);
        break;
    }
}

static void WINAPI ServiceMain(DWORD argc, LPSTR* argv) {
    g_hStatus = RegisterServiceCtrlHandlerA(SERVICE_NAME, ServiceCtrlHandler);
    if (!g_hStatus) return;

    g_Status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_Status.dwCurrentState = SERVICE_START_PENDING;
    g_Status.dwControlsAccepted = SERVICE_ACCEPT_STOP;
    g_Status.dwWin32ExitCode = 0;
    SetServiceStatus(g_hStatus, &g_Status);

    // Ensure log directory exists
    CreateDirectoryA("C:\\ProgramData\\CST3510", NULL);
    WriteLog("Service starting.");

    g_hStopEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_Status.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(g_hStatus, &g_Status);

    ServiceWorker(NULL);

    g_Status.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_hStatus, &g_Status);
}

int main() {
    SERVICE_TABLE_ENTRYA table[] = {
        { (LPSTR)SERVICE_NAME, ServiceMain },
        { NULL, NULL }
    };
    if (!StartServiceCtrlDispatcherA(table)) {
        // If not running as service, just show version info
        printf("CSTBackupAgent v1.0 - Teaching demonstration service.\n");
        printf("This binary must be installed via 'sc create' to run as a service.\n");
    }
    return 0;
}
