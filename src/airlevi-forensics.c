#include "../include/common.h"
#include "../include/platform.h"
#include "../include/advanced.h"
#include <sqlite3.h>
#include <zlib.h>
#include <pcre.h>

// Advanced forensics and deep packet analysis
typedef struct {
    uint64_t packet_id;
    time_t timestamp;
    char source_mac[18];
    char dest_mac[18];
    char bssid[18];
    uint16_t frame_type;
    uint16_t frame_subtype;
    int signal_strength;
    uint16_t frequency;
    uint32_t packet_size;
    char protocol[32];
    char payload_hash[65];
    int suspicious;
    char analysis_notes[512];
} forensic_packet_t;

typedef struct {
    char timeline_id[64];
    time_t start_time;
    time_t end_time;
    char event_type[64];
    char description[256];
    char evidence_hash[65];
    int severity; // 1=Low, 2=Medium, 3=High, 4=Critical
} timeline_event_t;

static sqlite3 *forensics_db = NULL;
static forensic_packet_t *packet_buffer = NULL;
static int packet_buffer_size = 100000;
static int packet_count = 0;
static timeline_event_t timeline[10000];
static int timeline_count = 0;

void print_forensics_usage(const char *program) {
    print_airlevi_banner("AirLevi-Forensics - Advanced Packet Analysis");
    printf("Usage: %s [options] <capture_files>\n\n", program);
    printf("Options:\n");
    printf("  --deep-analysis      Deep packet inspection\n");
    printf("  --timeline           Generate attack timeline\n");
    printf("  --extract-data       Extract data from packets\n");
    printf("  --pattern-match      Pattern matching analysis\n");
    printf("  --metadata-extract   Extract all metadata\n");
    printf("  --hash-verify        Verify packet integrity\n");
    printf("  --output-db <file>   Forensics database output\n");
    printf("  --output-html <file> HTML report output\n");
    printf("  --evidence-chain     Maintain evidence chain\n");
    printf("\nExamples:\n");
    printf("  %s --deep-analysis --timeline capture.cap\n", program);
    printf("  %s --extract-data --output-html report.html *.cap\n", program);
}

int init_forensics_database(const char *db_path) {
    if (sqlite3_open(db_path, &forensics_db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open forensics database: %s\n", sqlite3_errmsg(forensics_db));
        return -1;
    }
    
    const char *create_packets_sql = 
        "CREATE TABLE IF NOT EXISTS forensic_packets ("
        "packet_id INTEGER PRIMARY KEY,"
        "timestamp INTEGER,"
        "source_mac TEXT,"
        "dest_mac TEXT,"
        "bssid TEXT,"
        "frame_type INTEGER,"
        "frame_subtype INTEGER,"
        "signal_strength INTEGER,"
        "frequency INTEGER,"
        "packet_size INTEGER,"
        "protocol TEXT,"
        "payload_hash TEXT,"
        "suspicious INTEGER,"
        "analysis_notes TEXT"
        ");";
    
    const char *create_timeline_sql = 
        "CREATE TABLE IF NOT EXISTS timeline_events ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "timeline_id TEXT,"
        "start_time INTEGER,"
        "end_time INTEGER,"
        "event_type TEXT,"
        "description TEXT,"
        "evidence_hash TEXT,"
        "severity INTEGER"
        ");";
    
    const char *create_evidence_sql = 
        "CREATE TABLE IF NOT EXISTS evidence_chain ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "file_path TEXT,"
        "file_hash TEXT,"
        "file_size INTEGER,"
        "created_time INTEGER,"
        "modified_time INTEGER,"
        "chain_verified INTEGER"
        ");";
    
    sqlite3_exec(forensics_db, create_packets_sql, NULL, NULL, NULL);
    sqlite3_exec(forensics_db, create_timeline_sql, NULL, NULL, NULL);
    sqlite3_exec(forensics_db, create_evidence_sql, NULL, NULL, NULL);
    
    printf("[+] Forensics database initialized\n");
    return 0;
}

void calculate_sha256(const unsigned char *data, size_t len, char *output) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, data, len);
    SHA256_Final(hash, &sha256);
    
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        sprintf(output + (i * 2), "%02x", hash[i]);
    }
    output[64] = '\0';
}

int analyze_packet_deep(const unsigned char *packet, int len, const struct pcap_pkthdr *header) {
    if (packet_count >= packet_buffer_size) {
        printf("[!] Packet buffer full, increasing size\n");
        packet_buffer_size *= 2;
        packet_buffer = realloc(packet_buffer, packet_buffer_size * sizeof(forensic_packet_t));
    }
    
    forensic_packet_t *fp = &packet_buffer[packet_count];
    fp->packet_id = packet_count;
    fp->timestamp = header->ts.tv_sec;
    fp->packet_size = header->len;
    fp->suspicious = 0;
    
    // Extract MAC addresses
    if (len >= 24) { // Minimum 802.11 header
        ieee80211_hdr_t *hdr = (ieee80211_hdr_t*)packet;
        mac_to_string(hdr->addr1, fp->dest_mac);
        mac_to_string(hdr->addr2, fp->source_mac);
        mac_to_string(hdr->addr3, fp->bssid);
        
        fp->frame_type = (hdr->frame_control[0] & 0x0C) >> 2;
        fp->frame_subtype = (hdr->frame_control[0] & 0xF0) >> 4;
    }
    
    // Calculate payload hash
    calculate_sha256(packet, len, fp->payload_hash);
    
    // Deep packet inspection
    strcpy(fp->protocol, "802.11");
    
    // Pattern matching for suspicious content
    if (len > 100) {
        // Check for common attack patterns
        if (memmem(packet, len, "metasploit", 10) ||
            memmem(packet, len, "aircrack", 8) ||
            memmem(packet, len, "kismet", 6)) {
            fp->suspicious = 1;
            strcpy(fp->analysis_notes, "Attack tool signature detected");
        }
        
        // Check for unusual frame patterns
        if (fp->frame_type == IEEE80211_FTYPE_MGMT && fp->frame_subtype == 0x0C) {
            fp->suspicious = 1;
            strcat(fp->analysis_notes, "; Deauth frame detected");
        }
    }
    
    packet_count++;
    return 0;
}

int generate_attack_timeline(void) {
    printf("[*] Generating attack timeline...\n");
    
    timeline_count = 0;
    
    // Analyze packets for attack patterns
    for (int i = 0; i < packet_count; i++) {
        forensic_packet_t *fp = &packet_buffer[i];
        
        if (fp->suspicious) {
            timeline_event_t *event = &timeline[timeline_count];
            snprintf(event->timeline_id, sizeof(event->timeline_id), "EVENT_%d", timeline_count);
            event->start_time = fp->timestamp;
            event->end_time = fp->timestamp;
            strcpy(event->event_type, "SUSPICIOUS_ACTIVITY");
            snprintf(event->description, sizeof(event->description), 
                    "Suspicious packet from %s: %s", fp->source_mac, fp->analysis_notes);
            strcpy(event->evidence_hash, fp->payload_hash);
            event->severity = 2; // Medium
            
            timeline_count++;
        }
    }
    
    // Sort timeline by timestamp
    for (int i = 0; i < timeline_count - 1; i++) {
        for (int j = i + 1; j < timeline_count; j++) {
            if (timeline[i].start_time > timeline[j].start_time) {
                timeline_event_t temp = timeline[i];
                timeline[i] = timeline[j];
                timeline[j] = temp;
            }
        }
    }
    
    printf("[+] Generated timeline with %d events\n", timeline_count);
    return timeline_count;
}

void print_timeline_report(void) {
    printf("\n");
    printf("╔══════════════════════════════════════════════════════════════════════════════╗\n");
    printf("║                            ATTACK TIMELINE                                  ║\n");
    printf("╠══════════════════════════════════════════════════════════════════════════════╣\n");
    
    for (int i = 0; i < timeline_count && i < 20; i++) {
        timeline_event_t *event = &timeline[i];
        char time_str[64];
        struct tm *tm_info = localtime(&event->start_time);
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", tm_info);
        
        const char *severity_str = "";
        switch (event->severity) {
            case 1: severity_str = "LOW "; break;
            case 2: severity_str = "MED "; break;
            case 3: severity_str = "HIGH"; break;
            case 4: severity_str = "CRIT"; break;
        }
        
        printf("║ %s │ %s │ %-40s ║\n", time_str, severity_str, event->description);
    }
    
    printf("╚══════════════════════════════════════════════════════════════════════════════╝\n");
}

int extract_metadata(const char *capture_file) {
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct pcap_pkthdr header;
    const unsigned char *packet;
    
    printf("[*] Extracting metadata from: %s\n", capture_file);
    
    handle = pcap_open_offline(capture_file, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "[-] Error opening capture file: %s\n", errbuf);
        return -1;
    }
    
    packet_buffer = malloc(packet_buffer_size * sizeof(forensic_packet_t));
    if (!packet_buffer) {
        fprintf(stderr, "[-] Memory allocation failed\n");
        pcap_close(handle);
        return -1;
    }
    
    // Process all packets
    while ((packet = pcap_next(handle, &header)) != NULL) {
        analyze_packet_deep(packet, header.len, &header);
    }
    
    pcap_close(handle);
    
    printf("[+] Analyzed %d packets\n", packet_count);
    printf("[*] Suspicious packets: ");
    
    int suspicious_count = 0;
    for (int i = 0; i < packet_count; i++) {
        if (packet_buffer[i].suspicious) suspicious_count++;
    }
    
    printf("%d\n", suspicious_count);
    
    return 0;
}

int main(int argc, char *argv[]) {
    int deep_analysis = 0, timeline_gen = 0, extract_data = 0;
    int pattern_match = 0, metadata_extract = 0, hash_verify = 0;
    char db_path[256] = "/tmp/airlevi_forensics.db";
    char html_path[256] = "";
    char capture_files[16][256];
    int file_count = 0;
    
    print_airlevi_banner("AirLevi-Forensics - Advanced Packet Analysis");
    
    if (argc < 2) {
        print_forensics_usage(argv[0]);
        return 1;
    }
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--deep-analysis") == 0) {
            deep_analysis = 1;
        } else if (strcmp(argv[i], "--timeline") == 0) {
            timeline_gen = 1;
        } else if (strcmp(argv[i], "--extract-data") == 0) {
            extract_data = 1;
        } else if (strcmp(argv[i], "--pattern-match") == 0) {
            pattern_match = 1;
        } else if (strcmp(argv[i], "--metadata-extract") == 0) {
            metadata_extract = 1;
        } else if (strcmp(argv[i], "--hash-verify") == 0) {
            hash_verify = 1;
        } else if (strcmp(argv[i], "--output-db") == 0 && i + 1 < argc) {
            strcpy(db_path, argv[++i]);
        } else if (strcmp(argv[i], "--output-html") == 0 && i + 1 < argc) {
            strcpy(html_path, argv[++i]);
        } else if (argv[i][0] != '-' && file_count < 16) {
            strcpy(capture_files[file_count], argv[i]);
            file_count++;
        }
    }
    
    if (file_count == 0) {
        fprintf(stderr, "[-] No capture files specified\n");
        return 1;
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Initialize database
    if (init_forensics_database(db_path) != 0) {
        return 1;
    }
    
    print_system_info();
    
    printf("[*] Processing %d capture files\n", file_count);
    printf("[*] Analysis modes: ");
    if (deep_analysis) printf("Deep ");
    if (timeline_gen) printf("Timeline ");
    if (extract_data) printf("Extract ");
    if (pattern_match) printf("Pattern ");
    if (metadata_extract) printf("Metadata ");
    if (hash_verify) printf("Hash ");
    printf("\n");
    
    // Process each capture file
    for (int i = 0; i < file_count; i++) {
        printf("\n[*] Processing: %s\n", capture_files[i]);
        
        if (metadata_extract || deep_analysis) {
            extract_metadata(capture_files[i]);
        }
    }
    
    if (timeline_gen) {
        generate_attack_timeline();
        print_timeline_report();
    }
    
    // Save results to database
    if (forensics_db) {
        const char *insert_sql = 
            "INSERT INTO forensic_packets VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)";
        
        sqlite3_stmt *stmt;
        if (sqlite3_prepare_v2(forensics_db, insert_sql, -1, &stmt, NULL) == SQLITE_OK) {
            for (int i = 0; i < packet_count; i++) {
                forensic_packet_t *fp = &packet_buffer[i];
                
                sqlite3_bind_int64(stmt, 1, fp->packet_id);
                sqlite3_bind_int64(stmt, 2, fp->timestamp);
                sqlite3_bind_text(stmt, 3, fp->source_mac, -1, SQLITE_STATIC);
                sqlite3_bind_text(stmt, 4, fp->dest_mac, -1, SQLITE_STATIC);
                sqlite3_bind_text(stmt, 5, fp->bssid, -1, SQLITE_STATIC);
                sqlite3_bind_int(stmt, 6, fp->frame_type);
                sqlite3_bind_int(stmt, 7, fp->frame_subtype);
                sqlite3_bind_int(stmt, 8, fp->signal_strength);
                sqlite3_bind_int(stmt, 9, fp->frequency);
                sqlite3_bind_int(stmt, 10, fp->packet_size);
                sqlite3_bind_text(stmt, 11, fp->protocol, -1, SQLITE_STATIC);
                sqlite3_bind_text(stmt, 12, fp->payload_hash, -1, SQLITE_STATIC);
                sqlite3_bind_int(stmt, 13, fp->suspicious);
                sqlite3_bind_text(stmt, 14, fp->analysis_notes, -1, SQLITE_STATIC);
                
                sqlite3_step(stmt);
                sqlite3_reset(stmt);
            }
            sqlite3_finalize(stmt);
        }
        
        sqlite3_close(forensics_db);
    }
    
    if (packet_buffer) {
        free(packet_buffer);
    }
    
    printf("\n[+] Forensic analysis completed\n");
    printf("[*] Database: %s\n", db_path);
    printf("[*] Packets analyzed: %d\n", packet_count);
    printf("[*] Timeline events: %d\n", timeline_count);
    
    return 0;
}
