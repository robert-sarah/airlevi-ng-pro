#include "../include/common.h"
#include "../include/platform.h"
#include "../include/advanced.h"
#include <sqlite3.h>
#include <gpsd.h>

// Advanced wardriving with real-time mapping
static sqlite3 *wardrive_db = NULL;
static gps_coords_t current_gps = {0};
static double total_distance = 0.0;
static gps_coords_t last_gps = {0};
static FILE *kml_file = NULL;
static FILE *csv_file = NULL;

void print_wardrive_usage(const char *program) {
    printf("AirLevi-ng Wardrive %s - Advanced WiFi Mapping\n\n", AIRLEVI_VERSION);
    printf("Usage: %s [options] <interface>\n\n", program);
    printf("Options:\n");
    printf("  --gps-device <dev>   GPS device (/dev/ttyUSB0)\n");
    printf("  --output-db <file>   SQLite database output\n");
    printf("  --output-kml <file>  Google Earth KML output\n");
    printf("  --output-csv <file>  Wigle CSV format\n");
    printf("  --min-signal <dbm>   Minimum signal strength\n");
    printf("  --speed-limit <kmh>  Maximum driving speed\n");
    printf("  --auto-channel       Automatic channel optimization\n");
    printf("  --live-upload        Upload to Wigle.net\n");
    printf("  --stealth-ssid       Hide SSID in outputs\n");
}

int init_wardrive_database(const char *db_path) {
    if (sqlite3_open(db_path, &wardrive_db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open database: %s\n", sqlite3_errmsg(wardrive_db));
        return -1;
    }
    
    // Create enhanced tables
    const char *create_networks_sql = 
        "CREATE TABLE IF NOT EXISTS networks ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "bssid TEXT NOT NULL UNIQUE,"
        "ssid TEXT,"
        "channel INTEGER,"
        "frequency INTEGER,"
        "signal_strength INTEGER,"
        "encryption TEXT,"
        "cipher TEXT,"
        "authentication TEXT,"
        "vendor TEXT,"
        "country_code TEXT,"
        "first_seen INTEGER,"
        "last_seen INTEGER,"
        "latitude REAL,"
        "longitude REAL,"
        "altitude REAL,"
        "accuracy REAL,"
        "speed_kmh REAL,"
        "packet_count INTEGER,"
        "beacon_count INTEGER,"
        "data_count INTEGER,"
        "client_count INTEGER,"
        "wps_enabled INTEGER,"
        "wps_version TEXT,"
        "pmf_required INTEGER,"
        "channel_width INTEGER,"
        "max_rate INTEGER,"
        "load_percentage INTEGER"
        ");";
    
    const char *create_gps_sql = 
        "CREATE TABLE IF NOT EXISTS gps_track ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "timestamp INTEGER,"
        "latitude REAL,"
        "longitude REAL,"
        "altitude REAL,"
        "accuracy REAL,"
        "speed_kmh REAL,"
        "heading REAL,"
        "satellites INTEGER"
        ");";
    
    const char *create_stats_sql = 
        "CREATE TABLE IF NOT EXISTS session_stats ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "session_start INTEGER,"
        "session_end INTEGER,"
        "total_distance REAL,"
        "total_networks INTEGER,"
        "unique_networks INTEGER,"
        "total_packets INTEGER,"
        "avg_speed REAL,"
        "max_signal INTEGER,"
        "min_signal INTEGER"
        ");";
    
    sqlite3_exec(wardrive_db, create_networks_sql, NULL, NULL, NULL);
    sqlite3_exec(wardrive_db, create_gps_sql, NULL, NULL, NULL);
    sqlite3_exec(wardrive_db, create_stats_sql, NULL, NULL, NULL);
    
    printf("[+] Wardrive database initialized: %s\n", db_path);
    return 0;
}

double calculate_distance(const gps_coords_t *pos1, const gps_coords_t *pos2) {
    if (!pos1->valid || !pos2->valid) return 0.0;
    
    double lat1_rad = pos1->latitude * M_PI / 180.0;
    double lat2_rad = pos2->latitude * M_PI / 180.0;
    double delta_lat = (pos2->latitude - pos1->latitude) * M_PI / 180.0;
    double delta_lon = (pos2->longitude - pos1->longitude) * M_PI / 180.0;
    
    double a = sin(delta_lat/2) * sin(delta_lat/2) +
               cos(lat1_rad) * cos(lat2_rad) *
               sin(delta_lon/2) * sin(delta_lon/2);
    double c = 2 * atan2(sqrt(a), sqrt(1-a));
    
    return 6371000 * c; // Earth radius in meters
}

int store_network_wardrive(const enhanced_network_t *network) {
    if (!wardrive_db) return -1;
    
    const char *insert_sql = 
        "INSERT OR REPLACE INTO networks "
        "(bssid, ssid, channel, signal_strength, encryption, vendor, "
        "first_seen, last_seen, latitude, longitude, altitude, accuracy, "
        "packet_count, beacon_count, wps_enabled, channel_width) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
    
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(wardrive_db, insert_sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    
    char bssid_str[18];
    mac_to_string(network->bssid.addr, bssid_str);
    
    sqlite3_bind_text(stmt, 1, bssid_str, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, network->ssid, -1, SQLITE_STATIC);
    sqlite3_bind_int(stmt, 3, network->channel);
    sqlite3_bind_int(stmt, 4, network->signal_strength);
    sqlite3_bind_text(stmt, 5, get_encryption_string(network->encryption), -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 6, network->vendor_name, -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 7, network->first_seen);
    sqlite3_bind_int64(stmt, 8, network->last_seen);
    sqlite3_bind_double(stmt, 9, network->location.latitude);
    sqlite3_bind_double(stmt, 10, network->location.longitude);
    sqlite3_bind_double(stmt, 11, network->location.altitude);
    sqlite3_bind_double(stmt, 12, network->location.accuracy);
    sqlite3_bind_int64(stmt, 13, network->packets);
    sqlite3_bind_int(stmt, 14, network->beacon_count);
    sqlite3_bind_int(stmt, 15, network->wps_enabled);
    sqlite3_bind_int(stmt, 16, network->channel_width);
    
    int result = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    
    return (result == SQLITE_DONE) ? 0 : -1;
}

int export_to_kml_realtime(const char *filename) {
    if (!kml_file) {
        kml_file = fopen(filename, "w");
        if (!kml_file) return -1;
        
        // Write KML header
        fprintf(kml_file, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        fprintf(kml_file, "<kml xmlns=\"http://www.opengis.net/kml/2.2\">\n");
        fprintf(kml_file, "<Document>\n");
        fprintf(kml_file, "<name>AirLevi-ng Wardrive</name>\n");
        fprintf(kml_file, "<description>WiFi networks discovered during wardriving</description>\n");
        
        // Define styles for different encryption types
        fprintf(kml_file, "<Style id=\"open\"><IconStyle><Icon><href>http://maps.google.com/mapfiles/kml/paddle/grn-circle.png</href></Icon></IconStyle></Style>\n");
        fprintf(kml_file, "<Style id=\"wep\"><IconStyle><Icon><href>http://maps.google.com/mapfiles/kml/paddle/ylw-circle.png</href></Icon></IconStyle></Style>\n");
        fprintf(kml_file, "<Style id=\"wpa\"><IconStyle><Icon><href>http://maps.google.com/mapfiles/kml/paddle/red-circle.png</href></Icon></IconStyle></Style>\n");
        fprintf(kml_file, "<Style id=\"wpa3\"><IconStyle><Icon><href>http://maps.google.com/mapfiles/kml/paddle/blu-circle.png</href></Icon></IconStyle></Style>\n");
    }
    
    return 0;
}

void add_network_to_kml(const enhanced_network_t *network) {
    if (!kml_file || !network->location.valid) return;
    
    fprintf(kml_file, "<Placemark>\n");
    fprintf(kml_file, "<name>%s</name>\n", strlen(network->ssid) > 0 ? network->ssid : "Hidden");
    fprintf(kml_file, "<description><![CDATA[\n");
    fprintf(kml_file, "BSSID: %02x:%02x:%02x:%02x:%02x:%02x<br/>\n",
            network->bssid.addr[0], network->bssid.addr[1], network->bssid.addr[2],
            network->bssid.addr[3], network->bssid.addr[4], network->bssid.addr[5]);
    fprintf(kml_file, "Channel: %d<br/>\n", network->channel);
    fprintf(kml_file, "Signal: %d dBm<br/>\n", network->signal_strength);
    fprintf(kml_file, "Encryption: %s<br/>\n", get_encryption_string(network->encryption));
    fprintf(kml_file, "Vendor: %s<br/>\n", network->vendor_name);
    fprintf(kml_file, "]]></description>\n");
    
    // Style based on encryption
    if (network->encryption == ENC_NONE) {
        fprintf(kml_file, "<styleUrl>#open</styleUrl>\n");
    } else if (network->encryption == ENC_WEP) {
        fprintf(kml_file, "<styleUrl>#wep</styleUrl>\n");
    } else if (network->encryption >= ENC_WPA3_SAE) {
        fprintf(kml_file, "<styleUrl>#wpa3</styleUrl>\n");
    } else {
        fprintf(kml_file, "<styleUrl>#wpa</styleUrl>\n");
    }
    
    fprintf(kml_file, "<Point>\n");
    fprintf(kml_file, "<coordinates>%.8f,%.8f,%.1f</coordinates>\n",
            network->location.longitude, network->location.latitude, network->location.altitude);
    fprintf(kml_file, "</Point>\n");
    fprintf(kml_file, "</Placemark>\n");
    
    fflush(kml_file);
}

int generate_live_html_map(const char *output_file) {
    FILE *fp = fopen(output_file, "w");
    if (!fp) return -1;
    
    fprintf(fp, "<!DOCTYPE html>\n<html>\n<head>\n");
    fprintf(fp, "<title>AirLevi-ng Live Map</title>\n");
    fprintf(fp, "<meta charset=\"utf-8\" />\n");
    fprintf(fp, "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
    fprintf(fp, "<link rel=\"stylesheet\" href=\"https://unpkg.com/leaflet@1.7.1/dist/leaflet.css\" />\n");
    fprintf(fp, "<script src=\"https://unpkg.com/leaflet@1.7.1/dist/leaflet.js\"></script>\n");
    fprintf(fp, "<style>\n");
    fprintf(fp, "body { margin: 0; padding: 0; }\n");
    fprintf(fp, "#map { height: 100vh; width: 100vw; }\n");
    fprintf(fp, ".info-panel { position: absolute; top: 10px; right: 10px; z-index: 1000; }\n");
    fprintf(fp, ".info-panel { background: rgba(255,255,255,0.9); padding: 10px; border-radius: 5px; }\n");
    fprintf(fp, "</style>\n</head>\n<body>\n");
    
    fprintf(fp, "<div id=\"map\"></div>\n");
    fprintf(fp, "<div class=\"info-panel\">\n");
    fprintf(fp, "<h3>AirLevi-ng Live</h3>\n");
    fprintf(fp, "<div id=\"stats\">Loading...</div>\n");
    fprintf(fp, "</div>\n");
    
    fprintf(fp, "<script>\n");
    fprintf(fp, "var map = L.map('map').setView([0, 0], 13);\n");
    fprintf(fp, "L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png').addTo(map);\n");
    fprintf(fp, "var networks = L.layerGroup().addTo(map);\n");
    
    fprintf(fp, "function updateMap() {\n");
    fprintf(fp, "  fetch('/api/networks').then(r => r.json()).then(data => {\n");
    fprintf(fp, "    networks.clearLayers();\n");
    fprintf(fp, "    data.forEach(net => {\n");
    fprintf(fp, "      var color = net.encryption === 'OPEN' ? 'green' : net.encryption === 'WEP' ? 'yellow' : 'red';\n");
    fprintf(fp, "      L.circleMarker([net.lat, net.lon], {color: color, radius: 5})\n");
    fprintf(fp, "        .bindPopup(`<b>${net.ssid}</b><br/>BSSID: ${net.bssid}<br/>Signal: ${net.signal} dBm`)\n");
    fprintf(fp, "        .addTo(networks);\n");
    fprintf(fp, "    });\n");
    fprintf(fp, "  });\n");
    fprintf(fp, "}\n");
    
    fprintf(fp, "setInterval(updateMap, 5000);\n");
    fprintf(fp, "updateMap();\n");
    fprintf(fp, "</script>\n</body>\n</html>\n");
    
    fclose(fp);
    return 0;
}

int start_gps_tracking(void) {
    // Initialize GPSD connection
    int gps_fd = gps_open("localhost", "2947");
    if (gps_fd < 0) {
        printf("[!] GPS daemon not available, trying direct device access\n");
        return init_gps_direct();
    }
    
    gps_stream(WATCH_ENABLE | WATCH_JSON, NULL);
    printf("[+] GPS tracking enabled\n");
    
    return 0;
}

int init_gps_direct(void) {
    // Try common GPS device paths
    const char *gps_devices[] = {
        "/dev/ttyUSB0", "/dev/ttyUSB1", "/dev/ttyACM0", "/dev/ttyACM1"
    };
    
    for (int i = 0; i < 4; i++) {
        FILE *fp = fopen(gps_devices[i], "r");
        if (fp) {
            printf("[+] GPS device found: %s\n", gps_devices[i]);
            fclose(fp);
            return 0;
        }
    }
    
    printf("[!] No GPS device found\n");
    return -1;
}

void update_wardrive_display(void) {
    system("clear");
    
    printf("╔══════════════════════════════════════════════════════════════════════════════╗\n");
    printf("║                         AirLevi-ng WARDRIVE MODE                            ║\n");
    printf("╠══════════════════════════════════════════════════════════════════════════════╣\n");
    
    if (current_gps.valid) {
        printf("║ GPS: %.6f, %.6f │ Alt: %6.1fm │ Acc: %5.1fm │ Dist: %6.2fkm ║\n",
               current_gps.latitude, current_gps.longitude,
               current_gps.altitude, current_gps.accuracy, total_distance / 1000.0);
    } else {
        printf("║ GPS: Searching for signal...                                            ║\n");
    }
    
    printf("╠══════════════════════════════════════════════════════════════════════════════╣\n");
    
    // Query database for current stats
    sqlite3_stmt *stmt;
    const char *count_sql = "SELECT COUNT(*) FROM networks";
    
    int network_count = 0;
    if (sqlite3_prepare_v2(wardrive_db, count_sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            network_count = sqlite3_column_int(stmt, 0);
        }
        sqlite3_finalize(stmt);
    }
    
    printf("║ Networks Found: %4d │ Open: %3d │ WEP: %3d │ WPA: %3d │ WPA3: %3d     ║\n",
           network_count, 0, 0, 0, 0);
    
    printf("╚══════════════════════════════════════════════════════════════════════════════╝\n\n");
    
    // Recent networks
    printf("Recent Networks:\n");
    printf("┌─────────────────┬──────────────────────────────┬─────┬─────┬──────────┬─────────┐\n");
    printf("│      BSSID      │             SSID             │ PWR │ CH  │   ENC    │ VENDOR  │\n");
    printf("├─────────────────┼──────────────────────────────┼─────┼─────┼──────────┼─────────┤\n");
    
    const char *recent_sql = 
        "SELECT bssid, ssid, signal_strength, channel, encryption, vendor "
        "FROM networks ORDER BY last_seen DESC LIMIT 10";
    
    if (sqlite3_prepare_v2(wardrive_db, recent_sql, -1, &stmt, NULL) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            const char *bssid = (const char*)sqlite3_column_text(stmt, 0);
            const char *ssid = (const char*)sqlite3_column_text(stmt, 1);
            int signal = sqlite3_column_int(stmt, 2);
            int channel = sqlite3_column_int(stmt, 3);
            const char *enc = (const char*)sqlite3_column_text(stmt, 4);
            const char *vendor = (const char*)sqlite3_column_text(stmt, 5);
            
            printf("│ %-15s │ %-28s │ %3d │ %3d │ %-8s │ %-7s │\n",
                   bssid ? bssid : "unknown",
                   ssid ? ssid : "<hidden>",
                   signal, channel,
                   enc ? enc : "UNK",
                   vendor ? vendor : "Unknown");
        }
        sqlite3_finalize(stmt);
    }
    
    printf("└─────────────────┴──────────────────────────────┴─────┴─────┴──────────┴─────────┘\n");
}

int main(int argc, char *argv[]) {
    char *interface = NULL;
    char db_path[256] = "/tmp/airlevi_wardrive.db";
    char kml_path[256] = "";
    char csv_path[256] = "";
    int min_signal = -100;
    int speed_limit = 120; // km/h
    
    print_airlevi_banner("AirLevi-Wardrive - Advanced WiFi Mapping");
    
    if (!check_root_privileges()) {
        return 1;
    }
    
    print_system_info();
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--output-db") == 0 && i + 1 < argc) {
            strcpy(db_path, argv[++i]);
        } else if (strcmp(argv[i], "--output-kml") == 0 && i + 1 < argc) {
            strcpy(kml_path, argv[++i]);
        } else if (strcmp(argv[i], "--output-csv") == 0 && i + 1 < argc) {
            strcpy(csv_path, argv[++i]);
        } else if (strcmp(argv[i], "--min-signal") == 0 && i + 1 < argc) {
            min_signal = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--speed-limit") == 0 && i + 1 < argc) {
            speed_limit = atoi(argv[++i]);
        } else if (argv[i][0] != '-') {
            interface = argv[i];
        }
    }
    
    if (!interface) {
        print_wardrive_usage(argv[0]);
        return 1;
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    printf("AirLevi-ng Wardrive %s\n", AIRLEVI_VERSION);
    printf("[*] Interface: %s\n", interface);
    printf("[*] Database: %s\n", db_path);
    
    // Initialize database
    if (init_wardrive_database(db_path) != 0) {
        return 1;
    }
    
    // Initialize GPS
    start_gps_tracking();
    
    // Initialize KML export
    if (strlen(kml_path) > 0) {
        export_to_kml_realtime(kml_path);
        printf("[*] KML export: %s\n", kml_path);
    }
    
    // Start wardrive monitoring
    printf("[+] Wardrive mode started\n");
    printf("[*] Press Ctrl+C to stop and generate final report\n\n");
    
    // Main wardrive loop would go here
    while (running) {
        // Update GPS
        if (get_gps_coordinates(&current_gps) == 0) {
            if (last_gps.valid) {
                double distance = calculate_distance(&last_gps, &current_gps);
                total_distance += distance;
            }
            last_gps = current_gps;
        }
        
        // Update display
        update_wardrive_display();
        
        sleep(2);
    }
    
    // Cleanup
    if (kml_file) {
        fprintf(kml_file, "</Document>\n</kml>\n");
        fclose(kml_file);
        printf("[+] KML file saved: %s\n", kml_path);
    }
    
    if (wardrive_db) {
        sqlite3_close(wardrive_db);
        printf("[+] Database saved: %s\n", db_path);
    }
    
    printf("[+] Wardrive completed: %.2f km covered\n", total_distance / 1000.0);
    return 0;
}
