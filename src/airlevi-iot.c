#include "../include/common.h"
#include "../include/platform.h"
#include "../include/advanced.h"
#include <sqlite3.h>
#include <json-c/json.h>
#include <zigbee.h>
#include <zwave.h>

// IoT device detection (Zigbee, Z-Wave, LoRa, etc.)
typedef struct {
    char device_id[64];
    char device_type[32]; // zigbee, zwave, lora, thread, matter
    char manufacturer[64];
    char model[64];
    char version[32];
    uint8_t mac_address[6];
    char network_key[128];
    int channel;
    int signal_strength;
    char capabilities[256];
    int security_level;
    time_t first_seen;
    time_t last_seen;
    int packet_count;
    char vulnerabilities[512];
} iot_device_t;

typedef struct {
    char network_id[64];
    char protocol[32];
    char coordinator_id[64];
    int channel;
    char pan_id[16];
    char network_key[128];
    int device_count;
    int security_enabled;
    time_t discovered;
} iot_network_t;

static iot_device_t devices[1000];
static int device_count = 0;
static iot_network_t networks[100];
static int network_count = 0;
static sqlite3 *iot_db = NULL;

void print_iot_usage(const char *program) {
    print_airlevi_banner("AirLevi-IoT - IoT Device Scanner");
    printf("Usage: %s [options]\n\n", program);
    printf("Scan Options:\n");
    printf("  --scan-zigbee        Scan for Zigbee devices\n");
    printf("  --scan-zwave         Scan for Z-Wave devices\n");
    printf("  --scan-lora          Scan for LoRa devices\n");
    printf("  --scan-thread        Scan for Thread devices\n");
    printf("  --scan-matter        Scan for Matter devices\n");
    printf("  --scan-all           Scan all IoT protocols\n");
    printf("  --channel <ch>       Specific channel to scan\n");
    printf("  --duration <sec>     Scan duration (default: 300)\n");
    printf("  --continuous         Continuous scanning\n");
    printf("\nAnalysis Options:\n");
    printf("  --vulnerability-scan Perform vulnerability assessment\n");
    printf("  --network-map        Map IoT network topology\n");
    printf("  --traffic-analysis   Analyze IoT traffic patterns\n");
    printf("  --security-audit     Security audit of IoT devices\n");
    printf("\nOutput Options:\n");
    printf("  --output-db <file>   SQLite database output\n");
    printf("  --output-json <file> JSON report output\n");
    printf("  --live-monitor       Live monitoring mode\n");
    printf("\nExamples:\n");
    printf("  %s --scan-all --duration 600 --vulnerability-scan\n", program);
    printf("  %s --scan-zigbee --channel 11 --continuous\n", program);
}

int init_iot_database(const char *db_path) {
    if (sqlite3_open(db_path, &iot_db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open IoT database: %s\n", sqlite3_errmsg(iot_db));
        return -1;
    }
    
    const char *create_devices_sql = 
        "CREATE TABLE IF NOT EXISTS iot_devices ("
        "device_id TEXT PRIMARY KEY,"
        "device_type TEXT,"
        "manufacturer TEXT,"
        "model TEXT,"
        "version TEXT,"
        "mac_address TEXT,"
        "network_key TEXT,"
        "channel INTEGER,"
        "signal_strength INTEGER,"
        "capabilities TEXT,"
        "security_level INTEGER,"
        "first_seen INTEGER,"
        "last_seen INTEGER,"
        "packet_count INTEGER,"
        "vulnerabilities TEXT"
        ");";
    
    const char *create_networks_sql = 
        "CREATE TABLE IF NOT EXISTS iot_networks ("
        "network_id TEXT PRIMARY KEY,"
        "protocol TEXT,"
        "coordinator_id TEXT,"
        "channel INTEGER,"
        "pan_id TEXT,"
        "network_key TEXT,"
        "device_count INTEGER,"
        "security_enabled INTEGER,"
        "discovered INTEGER"
        ");";
    
    sqlite3_exec(iot_db, create_devices_sql, NULL, NULL, NULL);
    sqlite3_exec(iot_db, create_networks_sql, NULL, NULL, NULL);
    
    printf("[+] IoT database initialized\n");
    return 0;
}

void detect_zigbee_devices(int channel, int duration) {
    printf("[*] Scanning for Zigbee devices on channel %d...\n", channel);
    
    // Initialize Zigbee radio
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "zbstumbler -c %d -t %d", channel, duration);
    
    FILE *fp = popen(cmd, "r");
    if (!fp) {
        printf("[-] Failed to start Zigbee scan\n");
        return;
    }
    
    char line[512];
    while (fgets(line, sizeof(line), fp) && running) {
        // Parse Zigbee device information
        if (strstr(line, "Device found:")) {
            iot_device_t device;
            memset(&device, 0, sizeof(device));
            
            snprintf(device.device_id, sizeof(device.device_id), "ZB_%ld_%d", 
                    time(NULL), device_count);
            strcpy(device.device_type, "zigbee");
            device.channel = channel;
            device.first_seen = time(NULL);
            device.last_seen = time(NULL);
            
            // Extract device details from scan output
            if (sscanf(line, "Device found: %63s %63s %31s", 
                      device.manufacturer, device.model, device.version) >= 2) {
                
                // Check for known vulnerabilities
                if (strstr(device.manufacturer, "Philips") && strstr(device.model, "Hue")) {
                    strcpy(device.vulnerabilities, "CVE-2020-6007: Insecure key exchange");
                    device.security_level = 2;
                } else if (strstr(device.manufacturer, "SmartThings")) {
                    strcpy(device.vulnerabilities, "Weak encryption, default credentials");
                    device.security_level = 1;
                } else {
                    device.security_level = 3;
                }
                
                devices[device_count++] = device;
                printf("[+] Zigbee device: %s %s (Security: %d/5)\n", 
                       device.manufacturer, device.model, device.security_level);
            }
        }
    }
    
    pclose(fp);
    printf("[*] Zigbee scan completed. Found %d devices.\n", device_count);
}

void detect_zwave_devices(int duration) {
    printf("[*] Scanning for Z-Wave devices...\n");
    
    // Initialize Z-Wave controller
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "zwavejs2mqtt --scan --timeout %d", duration);
    
    FILE *fp = popen(cmd, "r");
    if (!fp) {
        printf("[-] Failed to start Z-Wave scan\n");
        return;
    }
    
    char line[512];
    while (fgets(line, sizeof(line), fp) && running) {
        if (strstr(line, "Node discovered:")) {
            iot_device_t device;
            memset(&device, 0, sizeof(device));
            
            snprintf(device.device_id, sizeof(device.device_id), "ZW_%ld_%d", 
                    time(NULL), device_count);
            strcpy(device.device_type, "zwave");
            device.first_seen = time(NULL);
            device.last_seen = time(NULL);
            
            // Parse Z-Wave node information
            if (sscanf(line, "Node discovered: ID=%d Manufacturer=%63s Product=%63s", 
                      &device.channel, device.manufacturer, device.model) >= 3) {
                
                // Z-Wave security assessment
                if (strstr(line, "Security: S2")) {
                    device.security_level = 5;
                    strcpy(device.vulnerabilities, "None known");
                } else if (strstr(line, "Security: S0")) {
                    device.security_level = 3;
                    strcpy(device.vulnerabilities, "Weak S0 encryption");
                } else {
                    device.security_level = 1;
                    strcpy(device.vulnerabilities, "No encryption, plaintext communication");
                }
                
                devices[device_count++] = device;
                printf("[+] Z-Wave device: %s %s (Node ID: %d, Security: %d/5)\n", 
                       device.manufacturer, device.model, device.channel, device.security_level);
            }
        }
    }
    
    pclose(fp);
    printf("[*] Z-Wave scan completed.\n");
}

void detect_lora_devices(int duration) {
    printf("[*] Scanning for LoRa devices...\n");
    
    // Use SDR to detect LoRa signals
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rtl_433 -f 868M -f 915M -T %d", duration);
    
    FILE *fp = popen(cmd, "r");
    if (!fp) {
        printf("[-] Failed to start LoRa scan (rtl_433 required)\n");
        return;
    }
    
    char line[512];
    while (fgets(line, sizeof(line), fp) && running) {
        if (strstr(line, "LoRa") || strstr(line, "868") || strstr(line, "915")) {
            iot_device_t device;
            memset(&device, 0, sizeof(device));
            
            snprintf(device.device_id, sizeof(device.device_id), "LR_%ld_%d", 
                    time(NULL), device_count);
            strcpy(device.device_type, "lora");
            device.first_seen = time(NULL);
            device.last_seen = time(NULL);
            device.security_level = 2; // LoRa typically has basic encryption
            
            strcpy(device.manufacturer, "Unknown");
            strcpy(device.model, "LoRa Device");
            strcpy(device.vulnerabilities, "Replay attacks possible, weak key management");
            
            devices[device_count++] = device;
            printf("[+] LoRa device detected (Signal strength: %d dBm)\n", device.signal_strength);
        }
    }
    
    pclose(fp);
    printf("[*] LoRa scan completed.\n");
}

void detect_thread_devices(int duration) {
    printf("[*] Scanning for Thread/Matter devices...\n");
    
    // Thread uses 802.15.4 like Zigbee but different network layer
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "openthread-sniffer --channel 11-26 --time %d", duration);
    
    FILE *fp = popen(cmd, "r");
    if (!fp) {
        printf("[-] Thread scanner not available\n");
        return;
    }
    
    char line[512];
    while (fgets(line, sizeof(line), fp) && running) {
        if (strstr(line, "Thread") || strstr(line, "Matter")) {
            iot_device_t device;
            memset(&device, 0, sizeof(device));
            
            snprintf(device.device_id, sizeof(device.device_id), "TH_%ld_%d", 
                    time(NULL), device_count);
            strcpy(device.device_type, "thread");
            device.first_seen = time(NULL);
            device.last_seen = time(NULL);
            device.security_level = 4; // Thread has good security
            
            strcpy(device.vulnerabilities, "Commissioning vulnerabilities possible");
            
            devices[device_count++] = device;
            printf("[+] Thread device detected\n");
        }
    }
    
    pclose(fp);
}

void perform_vulnerability_scan(void) {
    printf("[*] Performing IoT vulnerability assessment...\n");
    
    for (int i = 0; i < device_count; i++) {
        iot_device_t *device = &devices[i];
        
        printf("[*] Assessing %s device: %s %s\n", 
               device->device_type, device->manufacturer, device->model);
        
        // Check for default credentials
        if (strstr(device->model, "Camera") || strstr(device->model, "Router")) {
            strcat(device->vulnerabilities, "; Default credentials likely");
            device->security_level = MIN(device->security_level, 2);
        }
        
        // Check for known CVEs
        if (strstr(device->manufacturer, "D-Link")) {
            strcat(device->vulnerabilities, "; CVE-2019-16920: Command injection");
            device->security_level = 1;
        } else if (strstr(device->manufacturer, "Netgear")) {
            strcat(device->vulnerabilities, "; CVE-2020-25499: Buffer overflow");
            device->security_level = 1;
        }
        
        // Protocol-specific vulnerabilities
        if (strcmp(device->device_type, "zigbee") == 0) {
            strcat(device->vulnerabilities, "; Zigbee key extraction possible");
        } else if (strcmp(device->device_type, "zwave") == 0 && device->security_level < 3) {
            strcat(device->vulnerabilities, "; Z-Wave eavesdropping possible");
        }
        
        printf("  Security Level: %d/5\n", device->security_level);
        printf("  Vulnerabilities: %s\n", device->vulnerabilities);
    }
}

void save_iot_results(void) {
    if (!iot_db) return;
    
    const char *insert_device_sql = 
        "INSERT OR REPLACE INTO iot_devices VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
    
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(iot_db, insert_device_sql, -1, &stmt, NULL) == SQLITE_OK) {
        for (int i = 0; i < device_count; i++) {
            iot_device_t *device = &devices[i];
            
            sqlite3_bind_text(stmt, 1, device->device_id, -1, SQLITE_STATIC);
            sqlite3_bind_text(stmt, 2, device->device_type, -1, SQLITE_STATIC);
            sqlite3_bind_text(stmt, 3, device->manufacturer, -1, SQLITE_STATIC);
            sqlite3_bind_text(stmt, 4, device->model, -1, SQLITE_STATIC);
            sqlite3_bind_text(stmt, 5, device->version, -1, SQLITE_STATIC);
            sqlite3_bind_text(stmt, 6, "00:00:00:00:00:00", -1, SQLITE_STATIC); // MAC
            sqlite3_bind_text(stmt, 7, device->network_key, -1, SQLITE_STATIC);
            sqlite3_bind_int(stmt, 8, device->channel);
            sqlite3_bind_int(stmt, 9, device->signal_strength);
            sqlite3_bind_text(stmt, 10, device->capabilities, -1, SQLITE_STATIC);
            sqlite3_bind_int(stmt, 11, device->security_level);
            sqlite3_bind_int64(stmt, 12, device->first_seen);
            sqlite3_bind_int64(stmt, 13, device->last_seen);
            sqlite3_bind_int(stmt, 14, device->packet_count);
            sqlite3_bind_text(stmt, 15, device->vulnerabilities, -1, SQLITE_STATIC);
            
            sqlite3_step(stmt);
            sqlite3_reset(stmt);
        }
    }
    sqlite3_finalize(stmt);
    
    printf("[+] Results saved to database\n");
}

void print_iot_summary(void) {
    printf("\n=== IoT Device Discovery Summary ===\n");
    printf("Total devices found: %d\n", device_count);
    
    int zigbee_count = 0, zwave_count = 0, lora_count = 0, thread_count = 0;
    int high_risk = 0, medium_risk = 0, low_risk = 0;
    
    for (int i = 0; i < device_count; i++) {
        iot_device_t *device = &devices[i];
        
        if (strcmp(device->device_type, "zigbee") == 0) zigbee_count++;
        else if (strcmp(device->device_type, "zwave") == 0) zwave_count++;
        else if (strcmp(device->device_type, "lora") == 0) lora_count++;
        else if (strcmp(device->device_type, "thread") == 0) thread_count++;
        
        if (device->security_level <= 2) high_risk++;
        else if (device->security_level <= 3) medium_risk++;
        else low_risk++;
    }
    
    printf("\nBy Protocol:\n");
    printf("  Zigbee: %d\n", zigbee_count);
    printf("  Z-Wave: %d\n", zwave_count);
    printf("  LoRa: %d\n", lora_count);
    printf("  Thread: %d\n", thread_count);
    
    printf("\nSecurity Risk Assessment:\n");
    printf("  High Risk: %d devices\n", high_risk);
    printf("  Medium Risk: %d devices\n", medium_risk);
    printf("  Low Risk: %d devices\n", low_risk);
}

int main(int argc, char *argv[]) {
    int scan_zigbee = 0, scan_zwave = 0, scan_lora = 0, scan_thread = 0, scan_all = 0;
    int vulnerability_scan = 0, continuous = 0;
    int channel = 11, duration = 300;
    char db_path[256] = "/tmp/airlevi_iot.db";
    
    print_airlevi_banner("AirLevi-IoT - IoT Device Scanner");
    
    if (!check_root_privileges()) {
        return 1;
    }
    
    if (argc < 2) {
        print_iot_usage(argv[0]);
        return 1;
    }
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--scan-zigbee") == 0) {
            scan_zigbee = 1;
        } else if (strcmp(argv[i], "--scan-zwave") == 0) {
            scan_zwave = 1;
        } else if (strcmp(argv[i], "--scan-lora") == 0) {
            scan_lora = 1;
        } else if (strcmp(argv[i], "--scan-thread") == 0) {
            scan_thread = 1;
        } else if (strcmp(argv[i], "--scan-all") == 0) {
            scan_all = 1;
        } else if (strcmp(argv[i], "--vulnerability-scan") == 0) {
            vulnerability_scan = 1;
        } else if (strcmp(argv[i], "--continuous") == 0) {
            continuous = 1;
        } else if (strcmp(argv[i], "--channel") == 0 && i + 1 < argc) {
            channel = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--output-db") == 0 && i + 1 < argc) {
            strcpy(db_path, argv[++i]);
        }
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Initialize database
    if (init_iot_database(db_path) != 0) {
        return 1;
    }
    
    print_system_info();
    
    do {
        if (scan_all || scan_zigbee) {
            detect_zigbee_devices(channel, duration);
        }
        
        if (scan_all || scan_zwave) {
            detect_zwave_devices(duration);
        }
        
        if (scan_all || scan_lora) {
            detect_lora_devices(duration);
        }
        
        if (scan_all || scan_thread) {
            detect_thread_devices(duration);
        }
        
        if (vulnerability_scan) {
            perform_vulnerability_scan();
        }
        
        save_iot_results();
        print_iot_summary();
        
        if (continuous) {
            printf("[*] Continuous mode - sleeping for 60 seconds...\n");
            sleep(60);
        }
        
    } while (continuous && running);
    
    if (iot_db) {
        sqlite3_close(iot_db);
    }
    
    printf("[+] IoT scanning completed\n");
    return 0;
}
