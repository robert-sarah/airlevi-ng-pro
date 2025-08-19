#include "../include/common.h"
#include "../include/ieee80211.h"
#include "../include/platform.h"

static char output_file[256] = "";
static int frame_type = IEEE80211_FTYPE_MGMT;
static int frame_subtype = IEEE80211_STYPE_BEACON;
static mac_addr_t source_mac;
static mac_addr_t dest_mac;
static mac_addr_t bssid_mac;
static char ssid[MAX_SSID_LEN + 1] = "";
static int channel = 6;
static unsigned char custom_payload[2048];
static int payload_len = 0;

void print_usage(const char *program) {
    print_airlevi_banner("PacketForge-Levi - Custom Packet Creation");
    printf("Usage: %s [options]\n\n", program);
    printf("Options:\n");
    printf("  -o <file>            Output file\n");
    printf("  -t <type>            Frame type (0=mgmt, 1=ctrl, 2=data)\n");
    printf("  -s <subtype>         Frame subtype (hex)\n");
    printf("  -a <mac>             Source MAC address\n");
    printf("  -d <mac>             Destination MAC address\n");
    printf("  -b <mac>             BSSID MAC address\n");
    printf("  -e <ssid>            SSID for beacon frames\n");
    printf("  -c <channel>         Channel number\n");
    printf("  -p <hex>             Custom payload (hex string)\n");
    printf("  -v                   Verbose mode\n");
    printf("  -h                   Show this help\n");
    printf("\nFrame Types:\n");
    printf("  Beacon:              -t 0 -s 0x80\n");
    printf("  Probe Request:       -t 0 -s 0x40\n");
    printf("  Probe Response:      -t 0 -s 0x50\n");
    printf("  Authentication:      -t 0 -s 0xB0\n");
    printf("  Deauthentication:    -t 0 -s 0xC0\n");
    printf("  Data:                -t 2 -s 0x00\n");
    printf("\nExamples:\n");
    printf("  %s -o beacon.cap -t 0 -s 0x80 -e \"FakeAP\" -b 00:11:22:33:44:55\n", program);
    printf("  %s -o deauth.cap -t 0 -s 0xC0 -a 00:11:22:33:44:55 -d ff:ff:ff:ff:ff:ff\n", program);
}

int parse_hex_payload(const char *hex_str) {
    int len = strlen(hex_str);
    if (len % 2 != 0) {
        fprintf(stderr, "Error: Hex payload must have even number of characters\n");
        return -1;
    }
    
    payload_len = len / 2;
    if (payload_len > sizeof(custom_payload)) {
        fprintf(stderr, "Error: Payload too large (max %zu bytes)\n", sizeof(custom_payload));
        return -1;
    }
    
    for (int i = 0; i < payload_len; i++) {
        if (sscanf(hex_str + (i * 2), "%2hhx", &custom_payload[i]) != 1) {
            fprintf(stderr, "Error: Invalid hex character in payload\n");
            return -1;
        }
    }
    
    return 0;
}

int create_beacon_packet(unsigned char *packet) {
    int offset = 0;
    
    // Radiotap header (minimal)
    packet[offset++] = 0x00; // Version
    packet[offset++] = 0x00;
    packet[offset++] = 0x08; // Length (8 bytes)
    packet[offset++] = 0x00;
    packet[offset++] = 0x00; // Present flags
    packet[offset++] = 0x00;
    packet[offset++] = 0x00;
    packet[offset++] = 0x00;
    
    // Create beacon frame
    int beacon_len = create_beacon_frame(packet + offset, ssid, bssid_mac.addr, channel);
    
    return offset + beacon_len;
}

int create_deauth_packet(unsigned char *packet) {
    int offset = 0;
    
    // Radiotap header (minimal)
    packet[offset++] = 0x00; // Version
    packet[offset++] = 0x00;
    packet[offset++] = 0x08; // Length (8 bytes)
    packet[offset++] = 0x00;
    packet[offset++] = 0x00; // Present flags
    packet[offset++] = 0x00;
    packet[offset++] = 0x00;
    packet[offset++] = 0x00;
    
    // Create deauth frame
    int deauth_len = create_deauth_frame(packet + offset, dest_mac.addr, source_mac.addr);
    
    return offset + deauth_len;
}

int create_probe_request_packet(unsigned char *packet) {
    int offset = 0;
    
    // Radiotap header
    packet[offset++] = 0x00; // Version
    packet[offset++] = 0x00;
    packet[offset++] = 0x08; // Length
    packet[offset++] = 0x00;
    packet[offset++] = 0x00; // Present flags
    packet[offset++] = 0x00;
    packet[offset++] = 0x00;
    packet[offset++] = 0x00;
    
    // IEEE 802.11 header
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)(packet + offset);
    
    // Frame control: probe request
    hdr->frame_control[0] = IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_PROBE_REQ;
    hdr->frame_control[1] = 0x00;
    
    // Duration
    hdr->duration[0] = 0x00;
    hdr->duration[1] = 0x00;
    
    // Addresses
    memset(hdr->addr1, 0xFF, MAC_ADDR_LEN);        // Broadcast
    memcpy(hdr->addr2, source_mac.addr, MAC_ADDR_LEN); // Source
    memset(hdr->addr3, 0xFF, MAC_ADDR_LEN);        // Broadcast
    
    // Sequence control
    static unsigned short seq_num = 0;
    hdr->seq_ctrl[0] = (seq_num & 0x0F) << 4;
    hdr->seq_ctrl[1] = (seq_num & 0xFF0) >> 4;
    seq_num++;
    
    offset += sizeof(ieee80211_hdr_t);
    
    // Add SSID IE
    packet[offset++] = IEEE80211_ELEMID_SSID;
    packet[offset++] = strlen(ssid);
    memcpy(packet + offset, ssid, strlen(ssid));
    offset += strlen(ssid);
    
    // Add supported rates IE
    packet[offset++] = IEEE80211_ELEMID_RATES;
    packet[offset++] = 4;
    packet[offset++] = 0x82; // 1 Mbps
    packet[offset++] = 0x84; // 2 Mbps
    packet[offset++] = 0x8B; // 5.5 Mbps
    packet[offset++] = 0x96; // 11 Mbps
    
    return offset;
}

int create_data_packet(unsigned char *packet) {
    int offset = 0;
    
    // Radiotap header
    packet[offset++] = 0x00;
    packet[offset++] = 0x00;
    packet[offset++] = 0x08;
    packet[offset++] = 0x00;
    packet[offset++] = 0x00;
    packet[offset++] = 0x00;
    packet[offset++] = 0x00;
    packet[offset++] = 0x00;
    
    // IEEE 802.11 header
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)(packet + offset);
    
    // Frame control: data
    hdr->frame_control[0] = IEEE80211_FTYPE_DATA;
    hdr->frame_control[1] = 0x01; // To DS
    
    // Duration
    hdr->duration[0] = 0x00;
    hdr->duration[1] = 0x00;
    
    // Addresses
    memcpy(hdr->addr1, dest_mac.addr, MAC_ADDR_LEN);   // AP
    memcpy(hdr->addr2, source_mac.addr, MAC_ADDR_LEN); // Source
    memcpy(hdr->addr3, bssid_mac.addr, MAC_ADDR_LEN);  // BSSID
    
    // Sequence control
    static unsigned short seq_num = 0;
    hdr->seq_ctrl[0] = (seq_num & 0x0F) << 4;
    hdr->seq_ctrl[1] = (seq_num & 0xFF0) >> 4;
    seq_num++;
    
    offset += sizeof(ieee80211_hdr_t);
    
    // Add custom payload or default LLC/SNAP + data
    if (payload_len > 0) {
        memcpy(packet + offset, custom_payload, payload_len);
        offset += payload_len;
    } else {
        // Default LLC/SNAP header for IP
        packet[offset++] = 0xAA;
        packet[offset++] = 0xAA;
        packet[offset++] = 0x03;
        packet[offset++] = 0x00;
        packet[offset++] = 0x00;
        packet[offset++] = 0x00;
        packet[offset++] = 0x08;
        packet[offset++] = 0x00;
        
        // Add some dummy data
        const char *dummy_data = "AirLevi-ng forged packet";
        memcpy(packet + offset, dummy_data, strlen(dummy_data));
        offset += strlen(dummy_data);
    }
    
    return offset;
}

int write_packet_to_file(const char *filename, const unsigned char *packet, int len) {
    pcap_t *handle;
    pcap_dumper_t *dumper;
    struct pcap_pkthdr header;
    
    // Create pcap file
    handle = pcap_open_dead(DLT_IEEE802_11_RADIO, 65536);
    if (!handle) {
        fprintf(stderr, "Error creating pcap handle\n");
        return -1;
    }
    
    dumper = pcap_dump_open(handle, filename);
    if (!dumper) {
        fprintf(stderr, "Error creating output file: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        return -1;
    }
    
    // Set packet header
    gettimeofday(&header.ts, NULL);
    header.caplen = len;
    header.len = len;
    
    // Write packet
    pcap_dump((unsigned char*)dumper, &header, packet);
    
    pcap_dump_close(dumper);
    pcap_close(handle);
    
    return 0;
}

int main(int argc, char *argv[]) {
    unsigned char packet[4096];
    int packet_len = 0;
    
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }
    
    // Initialize default values
    memset(source_mac.addr, 0x00, MAC_ADDR_LEN);
    memset(dest_mac.addr, 0xFF, MAC_ADDR_LEN);  // Broadcast
    memset(bssid_mac.addr, 0x00, MAC_ADDR_LEN);
    strcpy(ssid, "AirLevi-ng");
    
    // Parse command line arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "-v") == 0) {
            verbose_mode = 1;
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            strncpy(output_file, argv[++i], 255);
        } else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) {
            frame_type = atoi(argv[++i]) << 2;
        } else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc) {
            frame_subtype = strtol(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "-a") == 0 && i + 1 < argc) {
            if (!string_to_mac(argv[++i], source_mac.addr)) {
                fprintf(stderr, "Error: Invalid source MAC format\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc) {
            if (!string_to_mac(argv[++i], dest_mac.addr)) {
                fprintf(stderr, "Error: Invalid destination MAC format\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-b") == 0 && i + 1 < argc) {
            if (!string_to_mac(argv[++i], bssid_mac.addr)) {
                fprintf(stderr, "Error: Invalid BSSID format\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-e") == 0 && i + 1 < argc) {
            strncpy(ssid, argv[++i], MAX_SSID_LEN);
        } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            channel = atoi(argv[++i]);
        } else if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            if (parse_hex_payload(argv[++i]) < 0) {
                return 1;
            }
        }
    }
    
    if (strlen(output_file) == 0) {
        fprintf(stderr, "Error: Output file required (-o option)\n");
        return 1;
    }
    
    // Generate random MACs if not specified
    if (!is_valid_mac(source_mac.addr)) {
        for (int i = 0; i < MAC_ADDR_LEN; i++) {
            source_mac.addr[i] = rand() % 256;
        }
        source_mac.addr[0] &= 0xFE; // Ensure unicast
        source_mac.addr[0] |= 0x02; // Set locally administered
    }
    
    if (!is_valid_mac(bssid_mac.addr)) {
        memcpy(bssid_mac.addr, source_mac.addr, MAC_ADDR_LEN);
    }
    
    printf("PacketForge-Levi %s\n", AIRLEVI_VERSION);
    printf("[*] Creating packet...\n");
    
    // Create packet based on type and subtype
    if (frame_type == IEEE80211_FTYPE_MGMT) {
        switch (frame_subtype) {
            case IEEE80211_STYPE_BEACON:
                packet_len = create_beacon_packet(packet);
                printf("[*] Created beacon frame for SSID: %s\n", ssid);
                break;
            case IEEE80211_STYPE_PROBE_REQ:
                packet_len = create_probe_request_packet(packet);
                printf("[*] Created probe request frame\n");
                break;
            case IEEE80211_STYPE_DEAUTH:
                packet_len = create_deauth_packet(packet);
                printf("[*] Created deauthentication frame\n");
                break;
            default:
                fprintf(stderr, "Error: Unsupported management frame subtype\n");
                return 1;
        }
    } else if (frame_type == IEEE80211_FTYPE_DATA) {
        packet_len = create_data_packet(packet);
        printf("[*] Created data frame\n");
    } else {
        fprintf(stderr, "Error: Unsupported frame type\n");
        return 1;
    }
    
    if (packet_len == 0) {
        fprintf(stderr, "Error: Failed to create packet\n");
        return 1;
    }
    
    // Display packet info
    printf("[*] Packet details:\n");
    printf("    Source MAC:      ");
    print_mac(source_mac.addr);
    printf("\n");
    printf("    Destination MAC: ");
    print_mac(dest_mac.addr);
    printf("\n");
    printf("    BSSID:           ");
    print_mac(bssid_mac.addr);
    printf("\n");
    printf("    Frame Type:      0x%02X\n", frame_type);
    printf("    Frame Subtype:   0x%02X\n", frame_subtype);
    printf("    Packet Length:   %d bytes\n", packet_len);
    
    if (verbose_mode) {
        printf("[*] Packet hex dump:\n");
        print_hex(packet, packet_len);
    }
    
    // Write to file
    if (write_packet_to_file(output_file, packet, packet_len) == 0) {
        printf("[+] Packet written to %s\n", output_file);
        return 0;
    } else {
        fprintf(stderr, "Error: Failed to write packet to file\n");
        return 1;
    }
}
