#include "../include/common.h"
#include "../include/platform.h"
#include "../include/advanced.h"
#include <bluetooth/bluetooth.h>
#include <bluetooth/hci.h>
#include <bluetooth/hci_lib.h>
#include <bluetooth/l2cap.h>
#include <sqlite3.h>

// Bluetooth and IoT device scanner
typedef struct {
    bdaddr_t bdaddr;
    char name[248];
    uint8_t class[3];
    int8_t rssi;
    uint8_t device_type; // 0=Classic, 1=LE, 2=Dual
    time_t first_seen;
    time_t last_seen;
    char manufacturer[64];
    char services[256];
    int vulnerable;
} bluetooth_device_t;

static bluetooth_device_t bt_devices[1000];
static int bt_device_count = 0;
static sqlite3 *bt_db = NULL;
static int scan_duration = 30;
static int continuous_scan = 0;

void print_bluetooth_usage(const char *program) {
    print_airlevi_banner("AirLevi-Bluetooth - Bluetooth & IoT Scanner");
    printf("Usage: %s [options]\n\n", program);
    printf("Options:\n");
    printf("  --scan-time <sec>    Scan duration in seconds (default: 30)\n");
    printf("  --continuous         Continuous scanning mode\n");
    printf("  --le-scan            Bluetooth LE scan only\n");
    printf("  --classic-scan       Classic Bluetooth scan only\n");
    printf("  --vuln-check         Check for known vulnerabilities\n");
    printf("  --output-db <file>   SQLite database output\n");
    printf("  --output-csv <file>  CSV format output\n");
    printf("\nExamples:\n");
    printf("  %s --scan-time 60 --vuln-check\n", program);
    printf("  %s --continuous --output-db bt_devices.db\n", program);
}

int init_bluetooth_database(const char *db_path) {
    if (sqlite3_open(db_path, &bt_db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open Bluetooth database: %s\n", sqlite3_errmsg(bt_db));
        return -1;
    }
    
    const char *create_devices_sql = 
        "CREATE TABLE IF NOT EXISTS bluetooth_devices ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "bdaddr TEXT NOT NULL UNIQUE,"
        "name TEXT,"
        "device_class TEXT,"
        "rssi INTEGER,"
        "device_type INTEGER,"
        "manufacturer TEXT,"
        "services TEXT,"
        "first_seen INTEGER,"
        "last_seen INTEGER,"
        "vulnerable INTEGER,"
        "vulnerability_details TEXT"
        ");";
    
    sqlite3_exec(bt_db, create_devices_sql, NULL, NULL, NULL);
    printf("[+] Bluetooth database initialized\n");
    return 0;
}

const char* get_device_type_string(uint8_t type) {
    switch (type) {
        case 0: return "Classic";
        case 1: return "LE";
        case 2: return "Dual";
        default: return "Unknown";
    }
}

const char* get_manufacturer_name(uint16_t company_id) {
    switch (company_id) {
        case 0x004C: return "Apple";
        case 0x0006: return "Microsoft";
        case 0x00E0: return "Google";
        case 0x0075: return "Samsung";
        case 0x000F: return "Broadcom";
        case 0x0001: return "Nokia";
        case 0x0059: return "Nordic Semiconductor";
        case 0x0087: return "Garmin";
        case 0x006D: return "Fitbit";
        default: return "Unknown";
    }
}

int check_bluetooth_vulnerabilities(bluetooth_device_t *device) {
    int vuln_count = 0;
    
    // Check for common Bluetooth vulnerabilities
    if (strstr(device->name, "Arduino") || strstr(device->name, "ESP32")) {
        device->vulnerable = 1;
        vuln_count++;
        printf("[!] IoT device detected: %s - Potential security risk\n", device->name);
    }
    
    // Check for weak pairing
    if (device->class[1] & 0x04) { // Audio/Video device
        printf("[!] A/V device: %s - Check for default PINs\n", device->name);
        vuln_count++;
    }
    
    // Check for HID devices
    if (device->class[1] & 0x05) { // HID device
        printf("[!] HID device: %s - Potential keystroke injection risk\n", device->name);
        vuln_count++;
    }
    
    return vuln_count;
}

int scan_bluetooth_classic(void) {
    int dev_id, sock, len, max_rsp, num_rsp;
    int flags;
    inquiry_info *ii = NULL;
    char addr[19] = { 0 };
    char name[248] = { 0 };
    
    dev_id = hci_get_route(NULL);
    sock = hci_open_dev(dev_id);
    if (dev_id < 0 || sock < 0) {
        fprintf(stderr, "[-] Error opening Bluetooth socket\n");
        return -1;
    }
    
    len = 8;
    max_rsp = 255;
    flags = IREQ_CACHE_FLUSH;
    ii = (inquiry_info*)malloc(max_rsp * sizeof(inquiry_info));
    
    printf("[*] Scanning for Classic Bluetooth devices...\n");
    num_rsp = hci_inquiry(dev_id, len, max_rsp, NULL, &ii, flags);
    if (num_rsp < 0) {
        fprintf(stderr, "[-] Bluetooth inquiry failed\n");
        free(ii);
        close(sock);
        return -1;
    }
    
    for (int i = 0; i < num_rsp; i++) {
        ba2str(&(ii+i)->bdaddr, addr);
        memset(name, 0, sizeof(name));
        
        if (hci_read_remote_name(sock, &(ii+i)->bdaddr, sizeof(name), name, 0) < 0)
            strcpy(name, "[unknown]");
        
        // Store device info
        if (bt_device_count < 1000) {
            bluetooth_device_t *device = &bt_devices[bt_device_count];
            device->bdaddr = (ii+i)->bdaddr;
            strncpy(device->name, name, sizeof(device->name) - 1);
            memcpy(device->class, (ii+i)->dev_class, 3);
            device->rssi = 0; // Classic doesn't provide RSSI during inquiry
            device->device_type = 0; // Classic
            device->first_seen = time(NULL);
            device->last_seen = time(NULL);
            
            // Get manufacturer info
            uint16_t company_id = (device->class[0] << 8) | device->class[1];
            strncpy(device->manufacturer, get_manufacturer_name(company_id), 
                   sizeof(device->manufacturer) - 1);
            
            // Check vulnerabilities
            check_bluetooth_vulnerabilities(device);
            
            bt_device_count++;
        }
        
        printf("[+] %s  %s  Class: %02x:%02x:%02x\n", 
               addr, name, (ii+i)->dev_class[0], (ii+i)->dev_class[1], (ii+i)->dev_class[2]);
    }
    
    free(ii);
    close(sock);
    return num_rsp;
}

int scan_bluetooth_le(void) {
    int dev_id, sock;
    struct hci_filter flt;
    
    dev_id = hci_get_route(NULL);
    sock = hci_open_dev(dev_id);
    if (dev_id < 0 || sock < 0) {
        fprintf(stderr, "[-] Error opening LE socket\n");
        return -1;
    }
    
    printf("[*] Scanning for Bluetooth LE devices...\n");
    
    // Enable LE scan
    if (hci_le_set_scan_parameters(sock, 0x01, htobs(0x0010), htobs(0x0010), 0x00, 0x00, 1000) < 0) {
        fprintf(stderr, "[-] Failed to set LE scan parameters\n");
        close(sock);
        return -1;
    }
    
    if (hci_le_set_scan_enable(sock, 0x01, 0x00, 1000) < 0) {
        fprintf(stderr, "[-] Failed to enable LE scan\n");
        close(sock);
        return -1;
    }
    
    // Set up filter for LE advertising reports
    hci_filter_clear(&flt);
    hci_filter_set_ptype(HCI_EVENT_PKT, &flt);
    hci_filter_set_event(EVT_LE_META_EVENT, &flt);
    
    if (setsockopt(sock, SOL_HCI, HCI_FILTER, &flt, sizeof(flt)) < 0) {
        fprintf(stderr, "[-] Could not set socket filter\n");
        close(sock);
        return -1;
    }
    
    printf("[*] LE scan enabled for %d seconds...\n", scan_duration);
    
    time_t start_time = time(NULL);
    int device_found = 0;
    
    while (time(NULL) - start_time < scan_duration) {
        unsigned char buf[HCI_MAX_EVENT_SIZE];
        int len = read(sock, buf, sizeof(buf));
        
        if (len >= HCI_EVENT_HDR_SIZE) {
            evt_le_meta_event *meta = (evt_le_meta_event *)(buf + HCI_EVENT_HDR_SIZE + 1);
            
            if (meta->subevent == EVT_LE_ADVERTISING_REPORT) {
                le_advertising_info *info = (le_advertising_info *)(meta->data + 1);
                char addr[18];
                
                ba2str(&info->bdaddr, addr);
                
                // Store LE device
                if (bt_device_count < 1000) {
                    bluetooth_device_t *device = &bt_devices[bt_device_count];
                    device->bdaddr = info->bdaddr;
                    snprintf(device->name, sizeof(device->name), "LE Device %d", device_found + 1);
                    device->rssi = (int8_t)info->data[info->length];
                    device->device_type = 1; // LE
                    device->first_seen = time(NULL);
                    device->last_seen = time(NULL);
                    
                    bt_device_count++;
                    device_found++;
                }
                
                printf("[+] LE: %s  RSSI: %d dBm\n", addr, (int8_t)info->data[info->length]);
            }
        }
    }
    
    // Disable LE scan
    hci_le_set_scan_enable(sock, 0x00, 0x00, 1000);
    close(sock);
    
    return device_found;
}

int detect_iot_devices(void) {
    printf("[*] Analyzing devices for IoT characteristics...\n");
    
    int iot_count = 0;
    for (int i = 0; i < bt_device_count; i++) {
        bluetooth_device_t *device = &bt_devices[i];
        
        // IoT device patterns
        if (strstr(device->name, "ESP") || 
            strstr(device->name, "Arduino") ||
            strstr(device->name, "Raspberry") ||
            strstr(device->name, "Smart") ||
            strstr(device->name, "IoT") ||
            strstr(device->name, "Sensor")) {
            
            printf("[!] IoT Device: %s (%s)\n", device->name, 
                   get_device_type_string(device->device_type));
            iot_count++;
        }
        
        // Check for common IoT device classes
        if (device->class[1] == 0x00 && device->class[2] == 0x00) {
            printf("[!] Unclassified device (potential IoT): %s\n", device->name);
            iot_count++;
        }
    }
    
    return iot_count;
}

void save_devices_to_database(void) {
    if (!bt_db) return;
    
    const char *insert_sql = 
        "INSERT OR REPLACE INTO bluetooth_devices "
        "(bdaddr, name, device_class, rssi, device_type, manufacturer, "
        "first_seen, last_seen, vulnerable) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
    
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(bt_db, insert_sql, -1, &stmt, NULL) != SQLITE_OK) {
        return;
    }
    
    for (int i = 0; i < bt_device_count; i++) {
        bluetooth_device_t *device = &bt_devices[i];
        char addr_str[18];
        char class_str[16];
        
        ba2str(&device->bdaddr, addr_str);
        snprintf(class_str, sizeof(class_str), "%02x:%02x:%02x", 
                device->class[0], device->class[1], device->class[2]);
        
        sqlite3_bind_text(stmt, 1, addr_str, -1, SQLITE_STATIC);
        sqlite3_bind_text(stmt, 2, device->name, -1, SQLITE_STATIC);
        sqlite3_bind_text(stmt, 3, class_str, -1, SQLITE_STATIC);
        sqlite3_bind_int(stmt, 4, device->rssi);
        sqlite3_bind_int(stmt, 5, device->device_type);
        sqlite3_bind_text(stmt, 6, device->manufacturer, -1, SQLITE_STATIC);
        sqlite3_bind_int64(stmt, 7, device->first_seen);
        sqlite3_bind_int64(stmt, 8, device->last_seen);
        sqlite3_bind_int(stmt, 9, device->vulnerable);
        
        sqlite3_step(stmt);
        sqlite3_reset(stmt);
    }
    
    sqlite3_finalize(stmt);
    printf("[+] Saved %d devices to database\n", bt_device_count);
}

void print_scan_summary(void) {
    printf("\n");
    printf("╔══════════════════════════════════════════════════════════════════════════════╗\n");
    printf("║                         BLUETOOTH SCAN SUMMARY                              ║\n");
    printf("╠══════════════════════════════════════════════════════════════════════════════╣\n");
    printf("║ Total Devices Found: %3d                                                   ║\n", bt_device_count);
    
    int classic_count = 0, le_count = 0, iot_count = 0, vuln_count = 0;
    
    for (int i = 0; i < bt_device_count; i++) {
        if (bt_devices[i].device_type == 0) classic_count++;
        else if (bt_devices[i].device_type == 1) le_count++;
        
        if (bt_devices[i].vulnerable) vuln_count++;
    }
    
    printf("║ Classic Bluetooth: %3d                                                     ║\n", classic_count);
    printf("║ Bluetooth LE: %3d                                                          ║\n", le_count);
    printf("║ Vulnerable Devices: %3d                                                    ║\n", vuln_count);
    printf("╚══════════════════════════════════════════════════════════════════════════════╝\n");
}

int main(int argc, char *argv[]) {
    int le_only = 0, classic_only = 0, vuln_check = 0;
    char db_path[256] = "/tmp/airlevi_bluetooth.db";
    char csv_path[256] = "";
    
    print_airlevi_banner("AirLevi-Bluetooth - Bluetooth & IoT Scanner");
    
    if (!check_root_privileges()) {
        return 1;
    }
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--scan-time") == 0 && i + 1 < argc) {
            scan_duration = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--continuous") == 0) {
            continuous_scan = 1;
        } else if (strcmp(argv[i], "--le-scan") == 0) {
            le_only = 1;
        } else if (strcmp(argv[i], "--classic-scan") == 0) {
            classic_only = 1;
        } else if (strcmp(argv[i], "--vuln-check") == 0) {
            vuln_check = 1;
        } else if (strcmp(argv[i], "--output-db") == 0 && i + 1 < argc) {
            strcpy(db_path, argv[++i]);
        } else if (strcmp(argv[i], "--output-csv") == 0 && i + 1 < argc) {
            strcpy(csv_path, argv[++i]);
        }
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Initialize database
    if (init_bluetooth_database(db_path) != 0) {
        return 1;
    }
    
    printf("[*] Scan duration: %d seconds\n", scan_duration);
    printf("[*] Vulnerability check: %s\n", vuln_check ? "enabled" : "disabled");
    printf("[*] Database: %s\n", db_path);
    
    do {
        bt_device_count = 0;
        
        if (!le_only) {
            scan_bluetooth_classic();
        }
        
        if (!classic_only) {
            scan_bluetooth_le();
        }
        
        detect_iot_devices();
        save_devices_to_database();
        print_scan_summary();
        
        if (continuous_scan && running) {
            printf("[*] Waiting 10 seconds before next scan...\n");
            sleep(10);
        }
        
    } while (continuous_scan && running);
    
    if (bt_db) {
        sqlite3_close(bt_db);
    }
    
    printf("[+] Bluetooth scan completed\n");
    return 0;
}
