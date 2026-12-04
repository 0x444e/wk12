// teach_config.h - Teaching image build common configuration
// CST 3510 - Week 11/12 teaching images
// Distinct from assessment2 (Cwk2) — no shared names, paths, or passwords

#ifndef TEACH_CONFIG_H
#define TEACH_CONFIG_H

// Service configuration
#define TEACH_SERVICE_NAME      "CSTBackupAgent"
#define TEACH_SERVICE_DISPLAY   "CST Teaching Backup Agent"
#define TEACH_SERVICE_DESC      "Periodic teaching backup demonstration service."

// Account names (distinct from Cwk2)
#define TEACH_PRIMARY_USER      "Alex"
#define TEACH_BACKUP_USER       "BackupUser"
#define TEACH_BACKUP_PASSWORD   "BlueLamp42"
#define TEACH_PRIMARY_PASSWORD  "Cedar$4816"

// Paths (distinct from Cwk2 SystemCache)
#define TEACH_INSTALL_DIR       "%PROGRAMDATA%\\CST3510"
#define TEACH_LOG_FILE          TEACH_INSTALL_DIR "\\backup.log"

// Driver names
#define TEACH_DRIVER_ACTIVE     "CSTLabActive"
#define TEACH_DRIVER_CYCLE      "CSTLabCycle"
#define TEACH_DRIVER_FILTER     "CSTLabFilter"

// Network
#define TEACH_HOST_IP           "10.10.20.60"
#define TEACH_GATEWAY           "10.10.20.1"

// LSA secret for teaching
#define TEACH_LSA_PASSWORD      "BlueLamp42"

#endif
