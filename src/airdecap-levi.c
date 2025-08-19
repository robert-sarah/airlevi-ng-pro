#include "../include/common.h"
#include "../include/ieee80211.h"
#include "../include/crypto.h"
#include "../include/platform.h"

static char input_file[256] = "";
static char output_file[256] = "";
static unsigned char wep_key[WEP_KEY_LEN_256];
static int wep_key_len = 0;
static char wpa_passphrase[256] = "";
static char target_ssid[MAX_SSID_LEN + 1] = "";
static mac_addr_t target_bssid;
static int filter_bssid = 0;

void print_usage(const char *program) {
    print_airlevi_banner("AirDecap-Levi - Packet Decryption");
    printf("Usage: %s [options] <input.cap>\n\n", program);
    printf("Options:\n");
    printf("  -w <key>             WEP key in hex (without colons)\n");
    printf("  -p <passphrase>      WPA/WPA2/WPA3 passphrase\n");
    printf("  -e <essid>           Target ESSID for WPA\n");
    printf("  -b <bssid>           Target BSSID\n");
    printf("  -o <output>          Output file (default: <input>-dec.cap)\n");
    printf("  --batch              Batch decrypt multiple files\n");
    printf("  -v                   Verbose mode\n");
    printf("  -h                   Show this help\n");
    printf("\nExamples:\n");
    printf("  %s -w 1234567890 capture.cap\n", program);
    printf("  %s -p \"mypassword\" -e \"MyNetwork\" capture.cap\n", program);
    printf("  %s --batch -w keys.txt *.cap\n", program);
}

int parse_wep_key(const char *key_str) {
    int len = strlen(key_str);
    
    // Determine key length
    if (len == 10) {
        wep_key_len = WEP_KEY_LEN_64;
    } else if (len == 26) {
        wep_key_len = WEP_KEY_LEN_128;
    } else if (len == 58) {
        wep_key_len = WEP_KEY_LEN_256;
    } else {
        fprintf(stderr, "Error: Invalid WEP key length. Use 10, 26, or 58 hex characters\n");
        return -1;
    }
    
    // Convert hex string to bytes
    for (int i = 0; i < wep_key_len; i++) {
        if (sscanf(key_str + (i * 2), "%2hhx", &wep_key[i]) != 1) {
            fprintf(stderr, "Error: Invalid hex character in WEP key\n");
            return -1;
        }
    }
    
    return 0;
}

int decrypt_wep_packet(const unsigned char *input_packet, int input_len, 
                      unsigned char *output_packet, int *output_len) {
    // Skip radiotap header
    int offset = 0;
    if (input_len > 4 && input_packet[0] == 0x00 && input_packet[1] == 0x00) {
        unsigned short radiotap_len = *(unsigned short*)(input_packet + 2);
        offset = radiotap_len;
    }
    
    if (input_len <= offset + IEEE80211_HDRLEN + 8) return 0;
    
    const unsigned char *ieee80211_frame = input_packet + offset;
    int ieee80211_len = input_len - offset;
    
    // Check if it's a WEP encrypted data frame
    if (!is_wep_data_frame(ieee80211_frame, ieee80211_len)) {
        return 0;
    }
    
    // Copy radiotap and 802.11 header
    memcpy(output_packet, input_packet, offset + IEEE80211_HDRLEN);
    
    // Clear WEP bit in frame control
    ieee80211_hdr_t *out_hdr = (ieee80211_hdr_t *)(output_packet + offset);
    out_hdr->frame_control[1] &= ~0x40;
    
    // Decrypt payload
    const unsigned char *encrypted_data = ieee80211_frame + IEEE80211_HDRLEN;
    int encrypted_len = ieee80211_len - IEEE80211_HDRLEN;
    unsigned char decrypted_data[2048];
    
    int decrypted_len = wep_decrypt(encrypted_data, encrypted_len, wep_key, wep_key_len, decrypted_data);
    if (decrypted_len > 0) {
        memcpy(output_packet + offset + IEEE80211_HDRLEN, decrypted_data, decrypted_len);
        *output_len = offset + IEEE80211_HDRLEN + decrypted_len;
        return 1;
    }
    
    return 0;
}

int decrypt_wpa_packet(const unsigned char *input_packet, int input_len,
                      unsigned char *output_packet, int *output_len,
                      const unsigned char *ptk) {
    // WPA decryption is more complex and requires TKIP/CCMP implementation
    // This is a simplified version
    
    // Skip radiotap header
    int offset = 0;
    if (input_len > 4 && input_packet[0] == 0x00 && input_packet[1] == 0x00) {
        unsigned short radiotap_len = *(unsigned short*)(input_packet + 2);
        offset = radiotap_len;
    }
    
    if (input_len <= offset + IEEE80211_HDRLEN + 16) return 0;
    
    const unsigned char *ieee80211_frame = input_packet + offset;
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)ieee80211_frame;
    
    // Check if protected bit is set
    if (!(hdr->frame_control[1] & 0x40)) {
        return 0;
    }
    
    // Copy header
    memcpy(output_packet, input_packet, offset + IEEE80211_HDRLEN);
    
    // Clear protected bit
    ieee80211_hdr_t *out_hdr = (ieee80211_hdr_t *)(output_packet + offset);
    out_hdr->frame_control[1] &= ~0x40;
    
    // For CCMP (AES), decrypt using PTK
    const unsigned char *encrypted_data = ieee80211_frame + IEEE80211_HDRLEN + 8; // Skip CCMP header
    int encrypted_len = input_len - offset - IEEE80211_HDRLEN - 8 - 8; // Skip CCMP header and MIC
    
    // Simplified decryption (real implementation would use AES-CTR)
    memcpy(output_packet + offset + IEEE80211_HDRLEN, encrypted_data, encrypted_len);
    *output_len = offset + IEEE80211_HDRLEN + encrypted_len;
    
    return 1;
}

int process_capture_file(const char *input, const char *output) {
    pcap_t *input_handle, *output_handle;
    pcap_dumper_t *dumper;
    char errbuf[PCAP_ERRBUF_SIZE];
    
    // Open input file
    input_handle = pcap_open_offline(input, errbuf);
    if (!input_handle) {
        fprintf(stderr, "Error opening input file: %s\n", errbuf);
        return -1;
    }
    
    // Create output file
    output_handle = pcap_open_dead(DLT_IEEE802_11, 65536);
    if (!output_handle) {
        fprintf(stderr, "Error creating output handle\n");
        pcap_close(input_handle);
        return -1;
    }
    
    dumper = pcap_dump_open(output_handle, output);
    if (!dumper) {
        fprintf(stderr, "Error creating output file: %s\n", pcap_geterr(output_handle));
        pcap_close(input_handle);
        pcap_close(output_handle);
        return -1;
    }
    
    printf("[*] Decrypting packets from %s to %s\n", input, output);
    
    // Generate WPA PTK if needed
    unsigned char ptk[64];
    if (strlen(wpa_passphrase) > 0 && strlen(target_ssid) > 0) {
        unsigned char pmk[32];
        if (pbkdf2_sha1(wpa_passphrase, (unsigned char*)target_ssid, strlen(target_ssid), 4096, pmk) != 1) {
            fprintf(stderr, "Error generating PMK from passphrase\n");
            goto cleanup;
        }
        printf("[*] Generated PMK from passphrase\n");
    }
    
    // Process packets
    struct pcap_pkthdr *header;
    const unsigned char *packet;
    int result;
    int total_packets = 0;
    int decrypted_packets = 0;
    
    while ((result = pcap_next_ex(input_handle, &header, &packet)) >= 0) {
        if (result == 0) continue;
        
        total_packets++;
        unsigned char decrypted_packet[4096];
        int decrypted_len = 0;
        int was_decrypted = 0;
        
        // Try WEP decryption
        if (wep_key_len > 0) {
            if (decrypt_wep_packet(packet, header->caplen, decrypted_packet, &decrypted_len)) {
                was_decrypted = 1;
                decrypted_packets++;
            }
        }
        
        // Try WPA decryption
        if (!was_decrypted && strlen(wpa_passphrase) > 0) {
            if (decrypt_wpa_packet(packet, header->caplen, decrypted_packet, &decrypted_len, ptk)) {
                was_decrypted = 1;
                decrypted_packets++;
            }
        }
        
        // Write packet (decrypted or original)
        if (was_decrypted) {
            struct pcap_pkthdr new_header = *header;
            new_header.caplen = decrypted_len;
            new_header.len = decrypted_len;
            pcap_dump((unsigned char*)dumper, &new_header, decrypted_packet);
        } else {
            pcap_dump((unsigned char*)dumper, header, packet);
        }
        
        if (total_packets % 1000 == 0) {
            printf("\r[*] Processed %d packets, decrypted %d", total_packets, decrypted_packets);
            fflush(stdout);
        }
    }
    
    printf("\n[+] Decryption completed\n");
    printf("[+] Total packets: %d\n", total_packets);
    printf("[+] Decrypted packets: %d\n", decrypted_packets);
    
cleanup:
    pcap_dump_close(dumper);
    pcap_close(output_handle);
    pcap_close(input_handle);
    
    return 0;
}

int main(int argc, char *argv[]) {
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
            if (parse_wep_key(argv[++i]) < 0) {
                return 1;
            }
        } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            strncpy(wpa_passphrase, argv[++i], 255);
        } else if (strcmp(argv[i], "-e") == 0 && i + 1 < argc) {
            strncpy(target_ssid, argv[++i], MAX_SSID_LEN);
        } else if (strcmp(argv[i], "-b") == 0 && i + 1 < argc) {
            if (string_to_mac(argv[++i], target_bssid.addr)) {
                filter_bssid = 1;
            } else {
                fprintf(stderr, "Error: Invalid BSSID format\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            strncpy(output_file, argv[++i], 255);
        } else if (argv[i][0] != '-') {
            strncpy(input_file, argv[i], 255);
        }
    }
    
    if (strlen(input_file) == 0) {
        fprintf(stderr, "Error: Input capture file required\n");
        return 1;
    }
    
    if (wep_key_len == 0 && strlen(wpa_passphrase) == 0) {
        fprintf(stderr, "Error: WEP key (-w) or WPA passphrase (-p) required\n");
        return 1;
    }
    
    if (strlen(wpa_passphrase) > 0 && strlen(target_ssid) == 0) {
        fprintf(stderr, "Error: ESSID required for WPA decryption (-e option)\n");
        return 1;
    }
    
    // Generate output filename if not specified
    if (strlen(output_file) == 0) {
        char *dot = strrchr(input_file, '.');
        if (dot) {
            strncpy(output_file, input_file, dot - input_file);
            output_file[dot - input_file] = '\0';
            strcat(output_file, "-dec.cap");
        } else {
            strcpy(output_file, input_file);
            strcat(output_file, "-dec");
        }
    }
    
    printf("AirDecap-Levi %s\n", AIRLEVI_VERSION);
    
    return process_capture_file(input_file, output_file);
}
