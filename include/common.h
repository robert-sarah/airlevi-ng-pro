#ifndef COMMON_H
#define COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pcap.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <pthread.h>

// Version info
#define AIRLEVI_VERSION "1.0.0"
#define AIRLEVI_RELEASE "AirLevi-ng 1.0.0"
#define AIRLEVI_BANNER "\n" \
    "    ___    _      __           _                    \n" \
    "   /   |  (_)____/ /   ___   _(_)                   \n" \
    "  / /| | / / ___/ /   / _ \\ | / /                    \n" \
    " / ___ |/ / /  / /___/  __/ |/ /                     \n" \
    "/_/  |_/_/_/  /_____/\\___/|___/                      \n" \
    "                                                     \n" \
    "AirLevi-ng v%s - Advanced WiFi Security Suite       \n" \
    "Professional WiFi Penetration Testing Framework     \n" \
    "https://github.com/robert-sarah/airlevi-ng            \n\n"

// Common constants
#define MAX_SSID_LEN 32
#define MAC_ADDR_LEN 6
#define MAX_INTERFACES 16
#define MAX_CLIENTS 256
#define MAX_NETWORKS 512
#define CAPTURE_TIMEOUT 1000

// IEEE 802.11 frame types
#define IEEE80211_FTYPE_MGMT 0x00
#define IEEE80211_FTYPE_CTL  0x04
#define IEEE80211_FTYPE_DATA 0x08

#define IEEE80211_STYPE_BEACON       0x80
#define IEEE80211_STYPE_PROBE_REQ    0x40
#define IEEE80211_STYPE_PROBE_RESP   0x50
#define IEEE80211_STYPE_AUTH         0xB0
#define IEEE80211_STYPE_DEAUTH       0xC0
#define IEEE80211_STYPE_ASSOC_REQ    0x00
#define IEEE80211_STYPE_ASSOC_RESP   0x10
#define IEEE80211_STYPE_DISASSOC     0xA0

// Encryption types
typedef enum {
    ENC_NONE = 0,
    ENC_WEP,
    ENC_WPA,
    ENC_WPA2,
    ENC_WPA3
} encryption_type_t;

// MAC address structure
typedef struct {
    unsigned char addr[MAC_ADDR_LEN];
} mac_addr_t;

// Network information
typedef struct {
    mac_addr_t bssid;
    char ssid[MAX_SSID_LEN + 1];
    int channel;
    int signal_strength;
    encryption_type_t encryption;
    unsigned long packets;
    unsigned long data_packets;
    time_t first_seen;
    time_t last_seen;
    int beacons;
    int privacy;
} network_info_t;

// Client information
typedef struct {
    mac_addr_t mac;
    mac_addr_t bssid;
    int signal_strength;
    unsigned long packets;
    time_t first_seen;
    time_t last_seen;
    char probe_ssid[MAX_SSID_LEN + 1];
} client_info_t;

// IEEE 802.11 header
typedef struct {
    unsigned char frame_control[2];
    unsigned char duration[2];
    unsigned char addr1[6];  // Destination
    unsigned char addr2[6];  // Source
    unsigned char addr3[6];  // BSSID
    unsigned char seq_ctrl[2];
} __attribute__((packed)) ieee80211_hdr_t;

// Function prototypes
void print_airlevi_banner(const char *tool_name);
void print_mac(const unsigned char *mac);
void mac_to_string(const unsigned char *mac, char *str);
int string_to_mac(const char *str, unsigned char *mac);
void print_hex(const unsigned char *data, int len);
int is_valid_mac(const unsigned char *mac);
void get_timestamp(char *buffer, size_t size);
int check_root_privileges(void);
void signal_handler(int sig);
void cleanup_and_exit(int code);
void print_system_info(void);
void print_performance_stats(void);

// Global variables
extern volatile int running;
extern int verbose_mode;

#endif // COMMON_H
