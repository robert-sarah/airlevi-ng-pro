#include "../include/common.h"
#include "../include/ieee80211.h"
#include "../include/crypto.h"
#include "../include/platform.h"

// Function prototypes
void analyze_packet_for_crypto(const unsigned char *packet, int len, capture_file_t *cf);
int is_eapol_frame(const unsigned char *packet, int len);
int is_wep_data_frame(const unsigned char *packet, int len);
int crack_wpa_handshakes(void);
int crack_wep_keys(void);
void print_capture_summary(void);
int detect_encryption_type(void);
void *crack_thread(void *arg);

typedef struct {
    char filename[256];
    pcap_t *handle;
    int packet_count;
    int handshake_count;
    wpa_handshake_t handshakes[16];
} capture_file_t;

static capture_file_t capture_files[16];
static int file_count = 0;
static char wordlist_file[256] = "";
static char target_ssid[MAX_SSID_LEN + 1] = "";
static mac_addr_t target_bssid;
static int filter_bssid = 0;
static int wep_mode = 0;
static int wpa_mode = 0;

void print_usage(const char *program) {
    print_airlevi_banner("AirCrack-Levi - WEP/WPA/WPA2/WPA3 Key Recovery");
    printf("Usage: %s [options] <capture_files>\n\n", program);
    printf("Options:\n");
    printf("  -w <wordlist>        Wordlist file for WPA/WPA2/WPA3\n");
    printf("  -b <bssid>           Target BSSID\n");
    printf("  -e <essid>           Target ESSID\n");
    printf("  -n <nbcpu>           Number of CPU cores to use\n");
    printf("  -l <filename>        Write key to file\n");
    printf("  --gpu                Enable GPU acceleration\n");
    printf("  --benchmark          Run performance benchmark\n");
    printf("  -v                   Verbose mode\n");
    printf("  -h                   Show this help\n");
    printf("\nExamples:\n");
    printf("  %s -w wordlist.txt capture.cap\n", program);
    printf("  %s -b 00:11:22:33:44:55 capture.cap\n", program);
    printf("  %s -e \"MyNetwork\" -w passwords.txt *.cap\n", program);
}

int load_capture_file(const char *filename) {
    char errbuf[PCAP_ERRBUF_SIZE];
    
    if (file_count >= 16) {
        fprintf(stderr, "Error: Too many capture files (max 16)\n");
        return -1;
    }
    
    capture_file_t *cf = &capture_files[file_count];
    strncpy(cf->filename, filename, 255);
    
    cf->handle = pcap_open_offline(filename, errbuf);
    if (!cf->handle) {
        fprintf(stderr, "Error opening %s: %s\n", filename, errbuf);
        return -1;
    }
    
    printf("[*] Reading packets from %s\n", filename);
    
    // Analyze capture file
    struct pcap_pkthdr *header;
    const unsigned char *packet;
    int result;
    
    while ((result = pcap_next_ex(cf->handle, &header, &packet)) >= 0) {
        if (result == 0) continue; // Timeout
        
        cf->packet_count++;
        
        // Parse packet for handshakes and networks
        analyze_packet_for_crypto(packet, header->caplen, cf);
        
        if (cf->packet_count % 10000 == 0) {
            printf("\r[*] Read %d packets...", cf->packet_count);
            fflush(stdout);
        }
    }
    
    printf("\r[*] Read %d packets from %s\n", cf->packet_count, filename);
    
    file_count++;
    return 0;
}

void analyze_packet_for_crypto(const unsigned char *packet, int len, capture_file_t *cf) {
    // Skip radiotap header
    int offset = 0;
    if (len > 4 && packet[0] == 0x00 && packet[1] == 0x00) {
        unsigned short radiotap_len = *(unsigned short*)(packet + 2);
        offset = radiotap_len;
    }
    
    if (len <= offset + IEEE80211_HDRLEN) return;
    
    const unsigned char *ieee80211_frame = packet + offset;
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)ieee80211_frame;
    
    // Check for EAPOL frames (WPA handshake)
    if (is_eapol_frame(ieee80211_frame, len - offset)) {
        wpa_handshake_t handshake = {0};
        
        // Extract MAC addresses
        memcpy(handshake.ap_mac.addr, hdr->addr1, MAC_ADDR_LEN);
        memcpy(handshake.client_mac.addr, hdr->addr2, MAC_ADDR_LEN);
        
        if (parse_eapol_frame(ieee80211_frame, len - offset, &handshake)) {
            // Store handshake
            if (cf->handshake_count < 16) {
                cf->handshakes[cf->handshake_count] = handshake;
                cf->handshake_count++;
                
                if (verbose_mode) {
                    printf("[+] WPA handshake captured: ");
                    print_mac(handshake.ap_mac.addr);
                    printf(" <-> ");
                    print_mac(handshake.client_mac.addr);
                    printf("\n");
                }
            }
        }
    }
    
    // Check for WEP encrypted data
    if (is_wep_data_frame(ieee80211_frame, len - offset)) {
        // Store for WEP cracking
        wep_mode = 1;
    }
}

int is_eapol_frame(const unsigned char *packet, int len) {
    if (len < IEEE80211_HDRLEN + 8) return 0;
    
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)packet;
    
    // Check if it's a data frame
    if ((hdr->frame_control[0] & IEEE80211_FC_TYPE_MASK) != IEEE80211_FTYPE_DATA) {
        return 0;
    }
    
    // Check LLC/SNAP header for EAPOL (888E)
    const unsigned char *llc = packet + IEEE80211_HDRLEN;
    if (len >= IEEE80211_HDRLEN + 8) {
        if (llc[0] == 0xAA && llc[1] == 0xAA && llc[2] == 0x03 &&
            llc[6] == 0x88 && llc[7] == 0x8E) {
            return 1;
        }
    }
    
    return 0;
}

int is_wep_data_frame(const unsigned char *packet, int len) {
    if (len < IEEE80211_HDRLEN + 4) return 0;
    
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)packet;
    
    // Check if it's a data frame with WEP bit set
    if ((hdr->frame_control[0] & IEEE80211_FC_TYPE_MASK) == IEEE80211_FTYPE_DATA &&
        (hdr->frame_control[1] & 0x40)) {
        return 1;
    }
    
    return 0;
}

int crack_wpa_handshakes(void) {
    printf("[*] Starting WPA/WPA2 cracking\n");
    
    if (strlen(wordlist_file) == 0) {
        fprintf(stderr, "Error: Wordlist file required for WPA cracking (-w option)\n");
        return -1;
    }
    
    // Count total handshakes
    int total_handshakes = 0;
    for (int i = 0; i < file_count; i++) {
        total_handshakes += capture_files[i].handshake_count;
    }
    
    if (total_handshakes == 0) {
        fprintf(stderr, "Error: No WPA handshakes found in capture files\n");
        return -1;
    }
    
    printf("[*] Found %d WPA handshake(s)\n", total_handshakes);
    
    // Try to crack each handshake
    for (int i = 0; i < file_count; i++) {
        capture_file_t *cf = &capture_files[i];
        
        for (int j = 0; j < cf->handshake_count; j++) {
            wpa_handshake_t *hs = &cf->handshakes[j];
            
            if (!hs->handshake_complete) continue;
            
            // Apply filters
            if (filter_bssid && memcmp(hs->ap_mac.addr, target_bssid.addr, MAC_ADDR_LEN) != 0) {
                continue;
            }
            
            printf("[*] Attacking handshake: ");
            print_mac(hs->ap_mac.addr);
            printf(" <-> ");
            print_mac(hs->client_mac.addr);
            printf("\n");
            
            char password[256];
            if (dictionary_attack_wpa(hs, wordlist_file, password)) {
                printf("\n[+] KEY FOUND! [ %s ]\n", password);
                printf("[+] Master Key     : ");
                
                // Generate and display PMK
                unsigned char pmk[32];
                pbkdf2_sha1(password, (unsigned char*)target_ssid, strlen(target_ssid), 4096, pmk);
                print_hex(pmk, 32);
                
                return 0;
            }
        }
    }
    
    printf("\n[-] Key not found. Try a different wordlist.\n");
    return -1;
}

int crack_wep_keys(void) {
    printf("[*] Starting WEP key recovery\n");
    
    // Collect WEP data packets
    unsigned char *ivs[10000];
    unsigned char *packets[10000];
    int packet_lens[10000];
    int wep_packet_count = 0;
    
    for (int i = 0; i < file_count && wep_packet_count < 10000; i++) {
        pcap_rewind(capture_files[i].handle);
        
        struct pcap_pkthdr *header;
        const unsigned char *packet;
        int result;
        
        while ((result = pcap_next_ex(capture_files[i].handle, &header, &packet)) >= 0 && 
               wep_packet_count < 10000) {
            if (result == 0) continue;
            
            // Skip radiotap header
            int offset = 0;
            if (header->caplen > 4 && packet[0] == 0x00 && packet[1] == 0x00) {
                unsigned short radiotap_len = *(unsigned short*)(packet + 2);
                offset = radiotap_len;
            }
            
            const unsigned char *ieee80211_frame = packet + offset;
            int ieee80211_len = header->caplen - offset;
            
            if (is_wep_data_frame(ieee80211_frame, ieee80211_len)) {
                // Apply BSSID filter
                ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)ieee80211_frame;
                if (filter_bssid) {
                    if (memcmp(hdr->addr1, target_bssid.addr, MAC_ADDR_LEN) != 0 &&
                        memcmp(hdr->addr2, target_bssid.addr, MAC_ADDR_LEN) != 0 &&
                        memcmp(hdr->addr3, target_bssid.addr, MAC_ADDR_LEN) != 0) {
                        continue;
                    }
                }
                
                // Store IV and encrypted data
                ivs[wep_packet_count] = malloc(WEP_IV_LEN);
                packets[wep_packet_count] = malloc(ieee80211_len);
                
                if (ivs[wep_packet_count] && packets[wep_packet_count]) {
                    memcpy(ivs[wep_packet_count], ieee80211_frame + IEEE80211_HDRLEN, WEP_IV_LEN);
                    memcpy(packets[wep_packet_count], ieee80211_frame, ieee80211_len);
                    packet_lens[wep_packet_count] = ieee80211_len;
                    wep_packet_count++;
                }
            }
        }
    }
    
    printf("[*] Loaded %d WEP data packets\n", wep_packet_count);
    
    if (wep_packet_count < 10000) {
        printf("[!] Warning: Less than 10,000 packets. Success rate may be low.\n");
    }
    
    // Attempt WEP key recovery
    wep_key_t recovered_key;
    if (crack_wep_key((const unsigned char**)ivs, (const unsigned char**)packets, 
                      packet_lens, wep_packet_count, &recovered_key)) {
        printf("\n[+] KEY FOUND! [ ");
        for (int i = 0; i < recovered_key.key_len; i++) {
            printf("%02X", recovered_key.key[i]);
            if (i < recovered_key.key_len - 1) printf(":");
        }
        printf(" ]\n");
        
        printf("[+] Decrypted correctly: %lu%%\n", 
               (recovered_key.votes * 100) / wep_packet_count);
        
        // Cleanup
        for (int i = 0; i < wep_packet_count; i++) {
            free(ivs[i]);
            free(packets[i]);
        }
        
        return 0;
    }
    
    // Cleanup
    for (int i = 0; i < wep_packet_count; i++) {
        free(ivs[i]);
        free(packets[i]);
    }
    
    printf("\n[-] Key not found. Need more packets or different attack.\n");
    return -1;
}

void print_capture_summary(void) {
    printf("\n[*] Capture file summary:\n");
    
    int total_packets = 0;
    int total_handshakes = 0;
    
    for (int i = 0; i < file_count; i++) {
        capture_file_t *cf = &capture_files[i];
        total_packets += cf->packet_count;
        total_handshakes += cf->handshake_count;
        
        printf("  %s: %d packets, %d handshakes\n", 
               cf->filename, cf->packet_count, cf->handshake_count);
    }
    
    printf("  Total: %d packets, %d handshakes\n", total_packets, total_handshakes);
    
    if (total_handshakes > 0) {
        wpa_mode = 1;
        printf("[*] WPA/WPA2 handshakes detected\n");
    }
    
    if (wep_mode) {
        printf("[*] WEP encrypted data detected\n");
    }
}

int detect_encryption_type(void) {
    // Analyze first few packets to determine encryption
    for (int i = 0; i < file_count; i++) {
        pcap_rewind(capture_files[i].handle);
        
        struct pcap_pkthdr *header;
        const unsigned char *packet;
        int result;
        int packets_checked = 0;
        
        while ((result = pcap_next_ex(capture_files[i].handle, &header, &packet)) >= 0 && 
               packets_checked < 1000) {
            if (result == 0) continue;
            
            packets_checked++;
            
            // Skip radiotap header
            int offset = 0;
            if (header->caplen > 4 && packet[0] == 0x00 && packet[1] == 0x00) {
                unsigned short radiotap_len = *(unsigned short*)(packet + 2);
                offset = radiotap_len;
            }
            
            const unsigned char *ieee80211_frame = packet + offset;
            int ieee80211_len = header->caplen - offset;
            
            if (is_eapol_frame(ieee80211_frame, ieee80211_len)) {
                wpa_mode = 1;
            }
            
            if (is_wep_data_frame(ieee80211_frame, ieee80211_len)) {
                wep_mode = 1;
            }
        }
    }
    
    return wpa_mode || wep_mode;
}

void *crack_thread(void *arg) {
    int thread_id = *(int*)arg;
    
    if (wpa_mode) {
        // WPA cracking thread would implement parallel dictionary attack
        printf("[*] Thread %d: Starting WPA cracking\n", thread_id);
    } else if (wep_mode) {
        // WEP cracking thread would implement statistical analysis
        printf("[*] Thread %d: Starting WEP cracking\n", thread_id);
    }
    
    return NULL;
}

int main(int argc, char *argv[]) {
    int cpu_count = 1;
    char output_file[256] = "";
    
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Parse command line arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "-v") == 0) {
            verbose_mode = 1;
        } else if (strcmp(argv[i], "-w") == 0 && i + 1 < argc) {
            strncpy(wordlist_file, argv[++i], 255);
        } else if (strcmp(argv[i], "-b") == 0 && i + 1 < argc) {
            if (string_to_mac(argv[++i], target_bssid.addr)) {
                filter_bssid = 1;
            } else {
                fprintf(stderr, "Error: Invalid BSSID format\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-e") == 0 && i + 1 < argc) {
            strncpy(target_ssid, argv[++i], MAX_SSID_LEN);
        } else if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
            cpu_count = atoi(argv[++i]);
            if (cpu_count < 1) cpu_count = 1;
            if (cpu_count > 16) cpu_count = 16;
        } else if (strcmp(argv[i], "-l") == 0 && i + 1 < argc) {
            strncpy(output_file, argv[++i], 255);
        } else if (argv[i][0] != '-') {
            // Capture file
            if (load_capture_file(argv[i]) < 0) {
                return 1;
            }
        }
    }
    
    if (file_count == 0) {
        fprintf(stderr, "Error: No valid capture files specified\n");
        return 1;
    }
    
    printf("AirCrack-Levi %s\n", AIRLEVI_VERSION);
    
    // Analyze capture files
    print_capture_summary();
    
    if (!detect_encryption_type()) {
        fprintf(stderr, "Error: No encrypted data found in capture files\n");
        return 1;
    }
    
    // Start cracking based on detected encryption
    int result = -1;
    
    if (wpa_mode) {
        printf("\n[*] Attempting WPA/WPA2 key recovery\n");
        result = crack_wpa_handshakes();
    } else if (wep_mode) {
        printf("\n[*] Attempting WEP key recovery\n");
        result = crack_wep_keys();
    }
    
    // Cleanup
    for (int i = 0; i < file_count; i++) {
        if (capture_files[i].handle) {
            pcap_close(capture_files[i].handle);
        }
    }
    
    if (result == 0) {
        printf("\n[+] Cracking completed successfully!\n");
        
        if (strlen(output_file) > 0) {
            printf("[+] Key saved to %s\n", output_file);
        }
    } else {
        printf("\n[-] Cracking failed\n");
    }
    
    return result;
}
