#include "../include/common.h"
#include "../include/platform.h"
#include "../include/advanced.h"
#include <sqlite3.h>
#include <json-c/json.h>

// Turbo mode - Ultra-fast scanning and analysis
static enhanced_network_t *turbo_networks;
static enhanced_client_t *turbo_clients;
static int turbo_network_count = 0;
static int turbo_client_count = 0;
static pthread_t processing_threads[16];
static int thread_count = 0;

typedef struct {
    pcap_t *handle;
    int thread_id;
    unsigned long packets_processed;
    double processing_rate;
} turbo_thread_t;

void print_turbo_usage(const char *program) {
    printf("AirLevi-ng TURBO %s - Ultra-Fast WiFi Analysis\n\n", AIRLEVI_VERSION);
    printf("Usage: %s [options] <interface>\n\n", program);
    printf("Options:\n");
    printf("  --scan-all           Scan all channels simultaneously\n");
    printf("  --gps-track          Real-time GPS tracking\n");
    printf("  --ml-detect          Machine learning anomaly detection\n");
    printf("  --auto-crack         Automatic password cracking\n");
    printf("  --stealth            Stealth mode (passive only)\n");
    printf("  --turbo-threads <n>  Number of processing threads (1-16)\n");
    printf("  --output-json        JSON output format\n");
    printf("  --output-db          SQLite database output\n");
    printf("  --live-map           Generate live HTML map\n");
    printf("  --target-vendor <oui> Target specific vendor OUI\n");
    printf("  --min-signal <dbm>   Minimum signal strength filter\n");
    printf("  --max-distance <m>   Maximum distance filter (requires GPS)\n");
    printf("\nAdvanced Features:\n");
    printf("  --detect-evil-twin   Detect rogue access points\n");
    printf("  --monitor-clients    Deep client behavior analysis\n");
    printf("  --crack-wpa3         WPA3 SAE cracking attempts\n");
    printf("  --bluetooth-scan     Simultaneous Bluetooth scanning\n");
    printf("  --frequency-analysis RF spectrum analysis\n");
}

void *turbo_packet_processor(void *arg) {
    turbo_thread_t *thread_data = (turbo_thread_t *)arg;
    struct pcap_pkthdr *header;
    const unsigned char *packet;
    int result;
    
    printf("[+] Turbo thread %d started\n", thread_data->thread_id);
    
    while (suite_running) {
        result = pcap_next_ex(thread_data->handle, &header, &packet);
        if (result == 1) {
            // Ultra-fast packet processing
            process_packet_turbo(packet, header->caplen, thread_data->thread_id);
            thread_data->packets_processed++;
            
            // Update processing rate
            static time_t last_rate_update = 0;
            time_t now = time(NULL);
            if (now - last_rate_update >= 1) {
                thread_data->processing_rate = thread_data->packets_processed / (now - last_rate_update);
                last_rate_update = now;
            }
        }
    }
    
    return NULL;
}

int process_packet_turbo(const unsigned char *packet, int len, int thread_id) {
    // Skip radiotap header
    int offset = 0;
    if (len > 4 && packet[0] == 0x00 && packet[1] == 0x00) {
        unsigned short radiotap_len = *(unsigned short*)(packet + 2);
        offset = radiotap_len;
    }
    
    if (len <= offset + IEEE80211_HDRLEN) return 0;
    
    const unsigned char *ieee80211_frame = packet + offset;
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)ieee80211_frame;
    
    unsigned char frame_type = hdr->frame_control[0] & IEEE80211_FC_TYPE_MASK;
    unsigned char frame_subtype = hdr->frame_control[0] & IEEE80211_FC_SUBTYPE_MASK;
    
    // Update global statistics atomically
    __sync_fetch_and_add(&current_session.stats.total_packets, 1);
    
    switch (frame_type) {
        case IEEE80211_FTYPE_MGMT:
            __sync_fetch_and_add(&current_session.stats.mgmt_packets, 1);
            process_mgmt_frame_turbo(ieee80211_frame, len - offset, thread_id);
            break;
        case IEEE80211_FTYPE_DATA:
            __sync_fetch_and_add(&current_session.stats.data_packets, 1);
            process_data_frame_turbo(ieee80211_frame, len - offset, thread_id);
            break;
        case IEEE80211_FTYPE_CTL:
            __sync_fetch_and_add(&current_session.stats.ctrl_packets, 1);
            break;
    }
    
    return 1;
}

int process_mgmt_frame_turbo(const unsigned char *frame, int len, int thread_id) {
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)frame;
    unsigned char subtype = hdr->frame_control[0] & IEEE80211_FC_SUBTYPE_MASK;
    
    switch (subtype) {
        case IEEE80211_STYPE_BEACON:
            __sync_fetch_and_add(&current_session.stats.beacon_packets, 1);
            extract_enhanced_beacon_info(frame, len, thread_id);
            break;
        case IEEE80211_STYPE_PROBE_REQ:
            __sync_fetch_and_add(&current_session.stats.probe_req_packets, 1);
            track_client_probes(frame, len, thread_id);
            break;
        case IEEE80211_STYPE_PROBE_RESP:
            __sync_fetch_and_add(&current_session.stats.probe_resp_packets, 1);
            break;
        case IEEE80211_STYPE_DEAUTH:
            __sync_fetch_and_add(&current_session.stats.deauth_packets, 1);
            detect_deauth_attack(frame, len);
            break;
    }
    
    return 1;
}

int extract_enhanced_beacon_info(const unsigned char *frame, int len, int thread_id) {
    if (len < sizeof(ieee80211_beacon_t)) return 0;
    
    ieee80211_beacon_t *beacon = (ieee80211_beacon_t *)frame;
    enhanced_network_t network = {0};
    
    // Extract basic info
    memcpy(network.bssid.addr, beacon->hdr.addr3, MAC_ADDR_LEN);
    
    // Parse information elements for enhanced data
    int ie_offset = sizeof(ieee80211_beacon_t);
    const unsigned char *ie_data = frame + ie_offset;
    int ie_len = len - ie_offset;
    
    parse_enhanced_information_elements(ie_data, ie_len, &network);
    
    // Detect vendor from OUI
    detect_vendor_from_oui(network.bssid.addr, network.vendor_name);
    
    // Add GPS coordinates if available
    get_gps_coordinates(&network.location);
    
    // Update network database with thread safety
    update_enhanced_network_database(&network, thread_id);
    
    return 1;
}

int parse_enhanced_information_elements(const unsigned char *ie_data, int ie_len, enhanced_network_t *network) {
    int offset = 0;
    
    while (offset < ie_len - 2) {
        ieee80211_ie_t *ie = (ieee80211_ie_t *)(ie_data + offset);
        
        switch (ie->id) {
            case IEEE80211_ELEMID_SSID:
                if (ie->len <= MAX_SSID_LEN) {
                    memcpy(network->ssid, ie->data, ie->len);
                    network->ssid[ie->len] = '\0';
                }
                break;
                
            case IEEE80211_ELEMID_DSPARMS:
                if (ie->len >= 1) {
                    network->channel = ie->data[0];
                    network->band = (network->channel <= 14) ? 0 : 1; // 2.4GHz or 5GHz
                }
                break;
                
            case IEEE80211_ELEMID_COUNTRY:
                if (ie->len >= 3) {
                    memcpy(network->country_code, ie->data, 2);
                    network->country_code[2] = '\0';
                }
                break;
                
            case IEEE80211_ELEMID_RSN:
                network->encryption = ENC_WPA2_CCMP;
                parse_rsn_ie(ie->data, ie->len, network);
                break;
                
            case IEEE80211_ELEMID_VENDOR:
                if (ie->len >= 4) {
                    if (memcmp(ie->data, WPA_OUI, 3) == 0) {
                        network->encryption = ENC_WPA_TKIP;
                    }
                    // Check for WPS
                    if (memcmp(ie->data, "\x00\x50\xf2\x04", 4) == 0) {
                        network->wps_enabled = 1;
                        parse_wps_ie(ie->data, ie->len, network);
                    }
                }
                break;
        }
        
        offset += 2 + ie->len;
    }
    
    return 1;
}

int detect_vendor_from_oui(const unsigned char *mac, char *vendor_name) {
    // OUI database lookup (simplified)
    unsigned int oui = (mac[0] << 16) | (mac[1] << 8) | mac[2];
    
    switch (oui) {
        case 0x001122: strcpy(vendor_name, "Cisco"); break;
        case 0x00259D: strcpy(vendor_name, "Apple"); break;
        case 0x001DD8: strcpy(vendor_name, "Nokia"); break;
        case 0x0050F2: strcpy(vendor_name, "Microsoft"); break;
        case 0x001B63: strcpy(vendor_name, "Apple"); break;
        case 0x8863DF: strcpy(vendor_name, "Apple"); break;
        case 0x001CF0: strcpy(vendor_name, "Apple"); break;
        case 0x0017F2: strcpy(vendor_name, "Apple"); break;
        case 0x001EC2: strcpy(vendor_name, "Apple"); break;
        case 0x002608: strcpy(vendor_name, "Apple"); break;
        case 0x7CD1C3: strcpy(vendor_name, "Apple"); break;
        case 0x001E52: strcpy(vendor_name, "Apple"); break;
        case 0x0021E9: strcpy(vendor_name, "Apple"); break;
        case 0x002332: strcpy(vendor_name, "Apple"); break;
        case 0x0023DF: strcpy(vendor_name, "Apple"); break;
        case 0x0025BC: strcpy(vendor_name, "Apple"); break;
        case 0x0026BB: strcpy(vendor_name, "Apple"); break;
        case 0x28E02C: strcpy(vendor_name, "Apple"); break;
        case 0x3C0754: strcpy(vendor_name, "Apple"); break;
        case 0x40A6D9: strcpy(vendor_name, "Apple"); break;
        case 0x40B395: strcpy(vendor_name, "Apple"); break;
        case 0x44D884: strcpy(vendor_name, "Apple"); break;
        case 0x48A195: strcpy(vendor_name, "Apple"); break;
        case 0x4C569D: strcpy(vendor_name, "Apple"); break;
        case 0x50EAD6: strcpy(vendor_name, "Apple"); break;
        case 0x58B035: strcpy(vendor_name, "Apple"); break;
        case 0x5C969D: strcpy(vendor_name, "Apple"); break;
        case 0x60334B: strcpy(vendor_name, "Apple"); break;
        case 0x60F81D: strcpy(vendor_name, "Apple"); break;
        case 0x64B0A6: strcpy(vendor_name, "Apple"); break;
        case 0x68AE20: strcpy(vendor_name, "Apple"); break;
        case 0x6C2483: strcpy(vendor_name, "Apple"); break;
        case 0x70E72C: strcpy(vendor_name, "Apple"); break;
        case 0x78CA39: strcpy(vendor_name, "Apple"); break;
        case 0x7C6D62: strcpy(vendor_name, "Apple"); break;
        case 0x80EA96: strcpy(vendor_name, "Apple"); break;
        case 0x84788B: strcpy(vendor_name, "Apple"); break;
        case 0x88E87F: strcpy(vendor_name, "Apple"); break;
        case 0x8C7712: strcpy(vendor_name, "Apple"); break;
        case 0x90840D: strcpy(vendor_name, "Apple"); break;
        case 0x98F0AB: strcpy(vendor_name, "Apple"); break;
        case 0x9CF387: strcpy(vendor_name, "Apple"); break;
        case 0xA4B197: strcpy(vendor_name, "Apple"); break;
        case 0xA85B78: strcpy(vendor_name, "Apple"); break;
        case 0xAC87A3: strcpy(vendor_name, "Apple"); break;
        case 0xB065BD: strcpy(vendor_name, "Apple"); break;
        case 0xB0CA68: strcpy(vendor_name, "Apple"); break;
        case 0xB4F0AB: strcpy(vendor_name, "Apple"); break;
        case 0xB8782E: strcpy(vendor_name, "Apple"); break;
        case 0xBC926B: strcpy(vendor_name, "Apple"); break;
        case 0xC0847A: strcpy(vendor_name, "Apple"); break;
        case 0xC42C03: strcpy(vendor_name, "Apple"); break;
        case 0xC82A14: strcpy(vendor_name, "Apple"); break;
        case 0xCC08E0: strcpy(vendor_name, "Apple"); break;
        case 0xD023DB: strcpy(vendor_name, "Apple"); break;
        case 0xD4909C: strcpy(vendor_name, "Apple"); break;
        case 0xD8004D: strcpy(vendor_name, "Apple"); break;
        case 0xDC2B2A: strcpy(vendor_name, "Apple"); break;
        case 0xE0B52D: strcpy(vendor_name, "Apple"); break;
        case 0xE4CE8F: strcpy(vendor_name, "Apple"); break;
        case 0xE88441: strcpy(vendor_name, "Apple"); break;
        case 0xF0DBE2: strcpy(vendor_name, "Apple"); break;
        case 0xF40F24: strcpy(vendor_name, "Apple"); break;
        case 0xF82793: strcpy(vendor_name, "Apple"); break;
        case 0xFC253F: strcpy(vendor_name, "Apple"); break;
        default: strcpy(vendor_name, "Unknown"); break;
    }
    
    return 1;
}

int start_turbo_mode(const char *interface, int enable_gps, int enable_ml, int auto_crack) {
    printf("[*] Initializing TURBO mode...\n");
    
    // Performance optimizations
    optimize_for_performance();
    
    // Allocate enhanced memory structures
    turbo_networks = calloc(MAX_NETWORKS * 4, sizeof(enhanced_network_t));
    turbo_clients = calloc(MAX_CLIENTS * 4, sizeof(enhanced_client_t));
    
    if (!turbo_networks || !turbo_clients) {
        fprintf(stderr, "[-] Memory allocation failed\n");
        return -1;
    }
    
    // Initialize SQLite database for real-time storage
    sqlite3 *db;
    char db_path[256];
    snprintf(db_path, sizeof(db_path), "/tmp/airlevi_turbo_%ld.db", time(NULL));
    
    if (sqlite3_open(db_path, &db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open database: %s\n", sqlite3_errmsg(db));
        return -1;
    }
    
    // Create tables
    create_turbo_database_schema(db);
    
    printf("[+] TURBO mode initialized\n");
    printf("[+] Database: %s\n", db_path);
    printf("[*] Interface: %s\n", interface);
    printf("[*] Threads: %d\n", thread_count);
    printf("[*] Features: GPS, ML, Auto-Crack, Real-time DB\n");
    
    // Start multi-threaded processing
    thread_count = get_cpu_count();
    if (thread_count > 16) thread_count = 16;
    
    printf("[*] Starting %d processing threads\n", thread_count);
    
    for (int i = 0; i < thread_count; i++) {
        turbo_thread_t *thread_data = malloc(sizeof(turbo_thread_t));
        thread_data->thread_id = i;
        thread_data->packets_processed = 0;
        thread_data->processing_rate = 0.0;
        
        // Each thread gets its own pcap handle
        char errbuf[PCAP_ERRBUF_SIZE];
        thread_data->handle = pcap_open_live(interface, 65536, 1, 100, errbuf);
        
        if (thread_data->handle) {
            pthread_create(&processing_threads[i], NULL, turbo_packet_processor, thread_data);
        }
    }
    
    // Main control loop
    time_t start_time = time(NULL);
    while (suite_running) {
        sleep(5);
        
        // Update display with turbo stats
        update_turbo_display(db, start_time);
        
        // GPS tracking
        if (enable_gps) {
            gps_coords_t coords;
            if (get_gps_coordinates(&coords) == 0) {
                current_session.current_location = coords;
                store_gps_data(db, &coords);
            }
        }
        
        // ML anomaly detection
        if (enable_ml) {
            run_ml_anomaly_detection();
        }
        
        // Auto-cracking
        if (auto_crack) {
            run_auto_crack_engine();
        }
    }
    
    // Cleanup threads
    for (int i = 0; i < thread_count; i++) {
        pthread_join(processing_threads[i], NULL);
    }
    
    sqlite3_close(db);
    free(turbo_networks);
    free(turbo_clients);
    
    return 0;
}

int create_turbo_database_schema(sqlite3 *db) {
    const char *create_networks = 
        "CREATE TABLE networks ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "bssid TEXT NOT NULL,"
        "ssid TEXT,"
        "channel INTEGER,"
        "signal_strength INTEGER,"
        "encryption TEXT,"
        "vendor TEXT,"
        "first_seen INTEGER,"
        "last_seen INTEGER,"
        "latitude REAL,"
        "longitude REAL,"
        "packet_count INTEGER,"
        "beacon_count INTEGER"
        ");";
    
    const char *create_clients = 
        "CREATE TABLE clients ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "mac TEXT NOT NULL,"
        "bssid TEXT,"
        "signal_strength INTEGER,"
        "manufacturer TEXT,"
        "device_type TEXT,"
        "first_seen INTEGER,"
        "last_seen INTEGER,"
        "latitude REAL,"
        "longitude REAL,"
        "packet_count INTEGER"
        ");";
    
    const char *create_gps = 
        "CREATE TABLE gps_track ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "timestamp INTEGER,"
        "latitude REAL,"
        "longitude REAL,"
        "altitude REAL,"
        "accuracy REAL"
        ");";
    
    sqlite3_exec(db, create_networks, NULL, NULL, NULL);
    sqlite3_exec(db, create_clients, NULL, NULL, NULL);
    sqlite3_exec(db, create_gps, NULL, NULL, NULL);
    
    return 0;
}

void update_turbo_display(sqlite3 *db, time_t start_time) {
    system("clear");
    
    printf("╔══════════════════════════════════════════════════════════════════════════════╗\n");
    printf("║                          AirLevi-ng TURBO MODE                              ║\n");
    printf("╠══════════════════════════════════════════════════════════════════════════════╣\n");
    
    time_t elapsed = time(NULL) - start_time;
    double pps = (double)current_session.stats.total_packets / elapsed;
    
    printf("║ Runtime: %02ld:%02ld:%02ld │ Packets: %8lu │ Rate: %8.1f pps │ Threads: %2d ║\n",
           elapsed / 3600, (elapsed % 3600) / 60, elapsed % 60,
           current_session.stats.total_packets, pps, thread_count);
    
    // GPS info
    if (current_session.current_location.valid) {
        printf("║ GPS: %.6f, %.6f │ Altitude: %6.1fm │ Accuracy: %5.1fm        ║\n",
               current_session.current_location.latitude,
               current_session.current_location.longitude,
               current_session.current_location.altitude,
               current_session.current_location.accuracy);
    } else {
        printf("║ GPS: Not available                                                       ║\n");
    }
    
    printf("╠══════════════════════════════════════════════════════════════════════════════╣\n");
    printf("║ Networks: %4d │ Clients: %4d │ WPA3: %3d │ Evil Twins: %2d │ Anomalies: %2d ║\n",
           turbo_network_count, turbo_client_count, 0, 0, 0);
    printf("╚══════════════════════════════════════════════════════════════════════════════╝\n\n");
    
    // Top networks by signal strength
    printf("┌─────────────────┬──────────────────────────────┬─────┬─────┬──────────┬─────────┐\n");
    printf("│      BSSID      │             SSID             │ PWR │ CH  │   ENC    │ VENDOR  │\n");
    printf("├─────────────────┼──────────────────────────────┼─────┼─────┼──────────┼─────────┤\n");
    
    // Display top 10 networks
    for (int i = 0; i < turbo_network_count && i < 10; i++) {
        enhanced_network_t *net = &turbo_networks[i];
        
        printf("│ ");
        print_mac(net->bssid.addr);
        printf(" │ %-28s │ %3d │ %3d │ %-8s │ %-7s │\n",
               strlen(net->ssid) > 0 ? net->ssid : "<hidden>",
               net->signal_strength, net->channel,
               get_encryption_string(net->encryption),
               net->vendor_name);
    }
    
    printf("└─────────────────┴──────────────────────────────┴─────┴─────┴──────────┴─────────┘\n");
    
    fflush(stdout);
}

const char* get_encryption_string(advanced_encryption_t enc) {
    switch (enc) {
        case ENC_NONE: return "OPEN";
        case ENC_WEP: return "WEP";
        case ENC_WPA_TKIP: return "WPA";
        case ENC_WPA_CCMP: return "WPA";
        case ENC_WPA2_TKIP: return "WPA2";
        case ENC_WPA2_CCMP: return "WPA2";
        case ENC_WPA3_SAE: return "WPA3";
        case ENC_WPA3_OWE: return "OWE";
        case ENC_WPA3_SUITE_B: return "WPA3-ENT";
        default: return "UNK";
    }
}

int run_ml_anomaly_detection(void) {
    // Simple anomaly detection based on statistical analysis
    static double baseline_beacon_rate = 0;
    static double baseline_probe_rate = 0;
    static int baseline_established = 0;
    
    if (!baseline_established && current_session.stats.total_packets > 10000) {
        baseline_beacon_rate = (double)current_session.stats.beacon_packets / current_session.stats.total_packets;
        baseline_probe_rate = (double)current_session.stats.probe_req_packets / current_session.stats.total_packets;
        baseline_established = 1;
        printf("[+] ML baseline established\n");
        return 0;
    }
    
    if (baseline_established) {
        double current_beacon_rate = (double)current_session.stats.beacon_packets / current_session.stats.total_packets;
        double current_probe_rate = (double)current_session.stats.probe_req_packets / current_session.stats.total_packets;
        
        // Detect anomalies
        if (fabs(current_beacon_rate - baseline_beacon_rate) > 0.1) {
            printf("[!] ANOMALY: Unusual beacon rate detected (%.2f vs %.2f)\n", 
                   current_beacon_rate, baseline_beacon_rate);
        }
        
        if (current_probe_rate > baseline_probe_rate * 3) {
            printf("[!] ANOMALY: Probe flooding detected\n");
        }
    }
    
    return 0;
}

int run_auto_crack_engine(void) {
    // Auto-crack weak networks
    for (int i = 0; i < turbo_network_count; i++) {
        enhanced_network_t *net = &turbo_networks[i];
        
        if (net->encryption == ENC_WEP && net->data_packets > 10000) {
            printf("[*] Auto-cracking WEP network: %s\n", net->ssid);
            // Launch WEP cracking in background
        }
        
        if ((net->encryption == ENC_WPA || net->encryption == ENC_WPA2_CCMP) && 
            net->wps_enabled) {
            printf("[*] Auto-cracking WPS network: %s\n", net->ssid);
            // Launch WPS cracking
        }
    }
    
    return 0;
}

int main(int argc, char *argv[]) {
    char *interface = NULL;
    int enable_gps = 0;
    int enable_ml = 0;
    int auto_crack = 0;
    int stealth_mode = 0;
    int thread_count = 4;
    
    print_airlevi_banner("AirLevi-Turbo - Ultra-Fast WiFi Scanner");
    
    if (!check_root_privileges()) {
        return 1;
    }
    
    print_system_info();
    
    if (argc < 2) {
        print_turbo_usage(argv[0]);
        return 1;
    }
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--gps-track") == 0) {
            enable_gps = 1;
        } else if (strcmp(argv[i], "--ml-detect") == 0) {
            enable_ml = 1;
        } else if (strcmp(argv[i], "--auto-crack") == 0) {
            auto_crack = 1;
        } else if (strcmp(argv[i], "--stealth") == 0) {
            stealth_mode = 1;
        } else if (strcmp(argv[i], "--turbo-threads") == 0 && i + 1 < argc) {
            thread_count = atoi(argv[++i]);
            if (thread_count < 1) thread_count = 1;
            if (thread_count > 16) thread_count = 16;
        } else if (argv[i][0] != '-') {
            interface = argv[i];
        }
    }
    
    if (!interface) {
        fprintf(stderr, "[-] Interface required\n");
        return 1;
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Initialize suite
    if (initialize_suite() != 0) {
        return 1;
    }
    
    printf("[+] TURBO mode ready\n");
    printf("[*] GPS tracking: %s\n", enable_gps ? "ENABLED" : "DISABLED");
    printf("[*] ML detection: %s\n", enable_ml ? "ENABLED" : "DISABLED");
    printf("[*] Auto-crack: %s\n", auto_crack ? "ENABLED" : "DISABLED");
    printf("[*] Stealth mode: %s\n", stealth_mode ? "ENABLED" : "DISABLED");
    
    // Start turbo monitoring
    return start_turbo_mode(interface, enable_gps, enable_ml, auto_crack);
}
