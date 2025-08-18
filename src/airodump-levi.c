#include "../include/common.h"
#include "../include/ieee80211.h"
#include "../include/crypto.h"
#include "../include/platform.h"

// Function prototypes
void update_network_database(const network_info_t *new_network);
void update_client_database(const client_info_t *new_client);
void update_display(void);
void *channel_hopper(void *arg);

static network_info_t networks[MAX_NETWORKS];
static client_info_t clients[MAX_CLIENTS];
static int network_count = 0;
static int client_count = 0;
static pcap_t *pcap_handle = NULL;
static FILE *capture_file = NULL;
static char output_prefix[256] = "airodump";
static int channel_hop = 1;
static int target_channel = 0;
static mac_addr_t target_bssid;
static int filter_bssid = 0;

void print_usage(const char *program) {
    print_airlevi_banner("AiroDump-Levi - Packet Capture and Analysis");
    printf("Usage: %s [options] <interface>\n\n", program);
    printf("Options:\n");
    printf("  -c <channel>         Set channel (default: hop all channels)\n");
    printf("  -w <prefix>          Write capture to file with prefix\n");
    printf("  --bssid <MAC>        Filter by BSSID\n");
    printf("  --gps                Enable GPS tracking\n");
    printf("  --output-format      Output format (csv, xml, json)\n");
    printf("  -v                   Verbose mode\n");
    printf("  -h                   Show this help\n");
    printf("\nExamples:\n");
    printf("  %s wlan0mon\n", program);
    printf("  %s -c 6 -w capture wlan0mon\n", program);
    printf("  %s --bssid 00:11:22:33:44:55 --gps wlan0mon\n", program);
}

void packet_handler(unsigned char *user_data, const struct pcap_pkthdr *pkthdr, const unsigned char *packet) {
    static unsigned long packet_count = 0;
    packet_count++;
    
    // Skip radiotap header if present
    int offset = 0;
    if (packet[0] == 0x00 && packet[1] == 0x00) {
        unsigned short radiotap_len = *(unsigned short*)(packet + 2);
        offset = radiotap_len;
    }
    
    if (pkthdr->caplen <= offset) return;
    
    const unsigned char *ieee80211_packet = packet + offset;
    int ieee80211_len = pkthdr->caplen - offset;
    
    if (!validate_ieee80211_frame(ieee80211_packet, ieee80211_len)) return;
    
    network_info_t network = {0};
    client_info_t client = {0};
    
    if (parse_ieee80211_frame(ieee80211_packet, ieee80211_len, &network, &client)) {
        // Update network database
        if (is_valid_mac(network.bssid.addr)) {
            update_network_database(&network);
        }
        
        // Update client database
        if (is_valid_mac(client.mac.addr)) {
            update_client_database(&client);
        }
        
        // Write to capture file if enabled
        if (capture_file) {
            pcap_dump((unsigned char*)capture_file, pkthdr, packet);
        }
    }
    
    // Update display every 1000 packets
    if (packet_count % 1000 == 0) {
        update_display();
    }
}

void update_network_database(const network_info_t *new_network) {
    // Check if network already exists
    for (int i = 0; i < network_count; i++) {
        if (memcmp(networks[i].bssid.addr, new_network->bssid.addr, MAC_ADDR_LEN) == 0) {
            // Update existing network
            if (strlen(new_network->ssid) > 0) {
                strcpy(networks[i].ssid, new_network->ssid);
            }
            if (new_network->channel > 0) {
                networks[i].channel = new_network->channel;
            }
            networks[i].packets++;
            networks[i].last_seen = time(NULL);
            networks[i].beacons += new_network->beacons;
            return;
        }
    }
    
    // Add new network
    if (network_count < MAX_NETWORKS) {
        networks[network_count] = *new_network;
        if (networks[network_count].first_seen == 0) {
            networks[network_count].first_seen = time(NULL);
        }
        networks[network_count].last_seen = time(NULL);
        network_count++;
    }
}

void update_client_database(const client_info_t *new_client) {
    // Check if client already exists
    for (int i = 0; i < client_count; i++) {
        if (memcmp(clients[i].mac.addr, new_client->mac.addr, MAC_ADDR_LEN) == 0) {
            // Update existing client
            clients[i].packets++;
            clients[i].last_seen = time(NULL);
            if (is_valid_mac(new_client->bssid.addr)) {
                memcpy(clients[i].bssid.addr, new_client->bssid.addr, MAC_ADDR_LEN);
            }
            return;
        }
    }
    
    // Add new client
    if (client_count < MAX_CLIENTS) {
        clients[client_count] = *new_client;
        if (clients[client_count].first_seen == 0) {
            clients[client_count].first_seen = time(NULL);
        }
        clients[client_count].last_seen = time(NULL);
        client_count++;
    }
}

void update_display(void) {
    system("clear");
    
    printf("AiroDump-Levi %s\n", AIRLEVI_VERSION);
    printf("CH %2d ][ Elapsed: %ld s ][ %s\n\n", 
           target_channel > 0 ? target_channel : 0, 
           time(NULL), 
           channel_hop ? "Channel hopping" : "Fixed channel");
    
    // Networks table
    printf("BSSID              PWR  Beacons    #Data, #/s  CH  MB   ENC  CIPHER AUTH ESSID\n\n");
    
    for (int i = 0; i < network_count; i++) {
        network_info_t *net = &networks[i];
        
        // Apply BSSID filter if set
        if (filter_bssid && memcmp(net->bssid.addr, target_bssid.addr, MAC_ADDR_LEN) != 0) {
            continue;
        }
        
        char enc_str[16] = "";
        switch (net->encryption) {
            case ENC_NONE: strcpy(enc_str, "OPN"); break;
            case ENC_WEP: strcpy(enc_str, "WEP"); break;
            case ENC_WPA: strcpy(enc_str, "WPA"); break;
            case ENC_WPA2: strcpy(enc_str, "WPA2"); break;
            case ENC_WPA3: strcpy(enc_str, "WPA3"); break;
        }
        
        print_mac(net->bssid.addr);
        printf("  %3d     %4d     %4ld   %2d   %2d  %4s                %s\n",
               net->signal_strength, net->beacons, net->data_packets,
               net->channel, 54, enc_str, net->ssid);
    }
    
    printf("\nBSSID              STATION            PWR   Rate    Lost    Frames  Probe\n\n");
    
    // Clients table
    for (int i = 0; i < client_count; i++) {
        client_info_t *cli = &clients[i];
        
        if (is_valid_mac(cli->bssid.addr)) {
            print_mac(cli->bssid.addr);
        } else {
            printf("(not associated)  ");
        }
        printf("  ");
        print_mac(cli->mac.addr);
        printf("  %3d    %3d     %4d     %4ld  %s\n",
               cli->signal_strength, 54, 0, cli->packets, cli->probe_ssid);
    }
    
    fflush(stdout);
}

void *channel_hopper(void *arg) {
    char *interface = (char*)arg;
    int channels[] = {1, 6, 11, 2, 7, 12, 3, 8, 13, 4, 9, 5, 10, 14};
    int channel_index = 0;
    
    while (running && channel_hop) {
        char command[256];
        int channel = channels[channel_index % 14];
        
        snprintf(command, sizeof(command), "iw dev %s set channel %d", interface, channel);
        system(command);
        
        channel_index++;
        sleep(1);
    }
    
    return NULL;
}

int main(int argc, char *argv[]) {
    char *interface = NULL;
    char errbuf[PCAP_ERRBUF_SIZE];
    pthread_t hopper_thread;
    
    if (!check_root_privileges()) {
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
        } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            target_channel = atoi(argv[++i]);
            channel_hop = 0;
        } else if (strcmp(argv[i], "-w") == 0 && i + 1 < argc) {
            strcpy(output_prefix, argv[++i]);
        } else if (strcmp(argv[i], "--bssid") == 0 && i + 1 < argc) {
            if (string_to_mac(argv[++i], target_bssid.addr)) {
                filter_bssid = 1;
            } else {
                fprintf(stderr, "Error: Invalid BSSID format\n");
                return 1;
            }
        } else if (argv[i][0] != '-') {
            interface = argv[i];
        }
    }
    
    if (!interface) {
        fprintf(stderr, "Error: Interface required\n");
        print_usage(argv[0]);
        return 1;
    }
    
    printf("[*] Opening interface %s in monitor mode\n", interface);
    
    // Open pcap handle
    pcap_handle = pcap_open_live(interface, 65536, 1, CAPTURE_TIMEOUT, errbuf);
    if (!pcap_handle) {
        fprintf(stderr, "Error opening interface: %s\n", errbuf);
        return 1;
    }
    
    // Set up capture file if requested
    if (strlen(output_prefix) > 0) {
        char filename[512];
        snprintf(filename, sizeof(filename), "%s-01.cap", output_prefix);
        
        pcap_dumper_t *dumper = pcap_dump_open(pcap_handle, filename);
        if (!dumper) {
            fprintf(stderr, "Error creating capture file: %s\n", pcap_geterr(pcap_handle));
        } else {
            capture_file = (FILE*)dumper;
            printf("[*] Writing packets to %s\n", filename);
        }
    }
    
    // Start channel hopping thread
    if (channel_hop) {
        if (pthread_create(&hopper_thread, NULL, channel_hopper, interface) != 0) {
            fprintf(stderr, "Error creating channel hopper thread\n");
            channel_hop = 0;
        }
    } else {
        // Set fixed channel
        char command[256];
        snprintf(command, sizeof(command), "iw dev %s set channel %d", interface, target_channel);
        system(command);
        printf("[*] Fixed channel: %d\n", target_channel);
    }
    
    printf("[*] Starting packet capture...\n");
    printf("[*] Press Ctrl+C to stop\n\n");
    
    // Start packet capture loop
    while (running) {
        int result = pcap_dispatch(pcap_handle, 100, packet_handler, NULL);
        if (result < 0) {
            fprintf(stderr, "Error in packet capture: %s\n", pcap_geterr(pcap_handle));
            break;
        }
        
        // Update display periodically
        static time_t last_update = 0;
        time_t now = time(NULL);
        if (now - last_update >= 2) {
            update_display();
            last_update = now;
        }
    }
    
    // Cleanup
    if (channel_hop && pthread_join(hopper_thread, NULL) != 0) {
        fprintf(stderr, "Error joining channel hopper thread\n");
    }
    
    if (capture_file) {
        pcap_dump_close((pcap_dumper_t*)capture_file);
        printf("\n[+] Capture file saved\n");
    }
    
    if (pcap_handle) {
        pcap_close(pcap_handle);
    }
    
    printf("\n[+] Captured %d networks and %d clients\n", network_count, client_count);
    cleanup_and_exit(0);
    
    return 0;
}
