#ifndef PLATFORM_H
#define PLATFORM_H

#include "common.h"

// Platform detection
#ifdef __linux__
    #define PLATFORM_LINUX 1
    #include <linux/wireless.h>
    #include <linux/if_packet.h>
    #include <linux/filter.h>
    #include <sys/prctl.h>
#elif __APPLE__
    #define PLATFORM_MACOS 1
    #include <sys/sysctl.h>
    #include <CoreFoundation/CoreFoundation.h>
    #include <IOKit/IOKitLib.h>
    #include <IOKit/network/IOEthernetInterface.h>
#endif

// Platform-specific constants
#ifdef PLATFORM_LINUX
    #define MAX_CPU_CORES 128
    #define NETLINK_SUPPORT 1
    #define PROC_NET_WIRELESS "/proc/net/wireless"
    #define SYSFS_NET_PATH "/sys/class/net"
#endif

#ifdef PLATFORM_MACOS
    #define MAX_CPU_CORES 64
    #define AIRPORT_SUPPORT 1
    #define AIRPORT_PATH "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
#endif

// Enhanced interface information
typedef struct {
    char interface[IFNAMSIZ];
    char driver[64];
    char chipset[64];
    char firmware_version[32];
    int monitor_capable;
    int injection_capable;
    int in_monitor_mode;
    int channel_range_2ghz[14];
    int channel_range_5ghz[64];
    int max_power_dbm;
    int current_power_dbm;
    int antenna_count;
    char mac_address[18];
    int link_quality;
    int signal_level;
    int noise_level;
    unsigned long rx_packets;
    unsigned long tx_packets;
    unsigned long rx_bytes;
    unsigned long tx_bytes;
    time_t last_update;
} enhanced_interface_t;

// GPS coordinates for wardriving
typedef struct {
    double latitude;
    double longitude;
    double altitude;
    double accuracy;
    time_t timestamp;
    int valid;
} gps_coords_t;

// System performance monitoring
typedef struct {
    int cpu_count;
    double cpu_usage;
    unsigned long memory_total;
    unsigned long memory_free;
    unsigned long memory_used;
    double load_average[3];
    time_t uptime;
} system_info_t;

// Network statistics
typedef struct {
    unsigned long total_packets;
    unsigned long mgmt_packets;
    unsigned long ctrl_packets;
    unsigned long data_packets;
    unsigned long beacon_packets;
    unsigned long probe_req_packets;
    unsigned long probe_resp_packets;
    unsigned long auth_packets;
    unsigned long deauth_packets;
    unsigned long assoc_packets;
    unsigned long disassoc_packets;
    unsigned long eapol_packets;
    unsigned long arp_packets;
    unsigned long encrypted_packets;
    double packets_per_second;
    double bytes_per_second;
    time_t start_time;
    time_t last_update;
} network_stats_t;

// Function prototypes
int detect_platform(void);
int get_enhanced_interface_info(const char *interface, enhanced_interface_t *info);
int set_interface_power(const char *interface, int power_dbm);
int get_system_info(system_info_t *info);
int get_cpu_count(void);
int set_cpu_affinity(int cpu_mask);
int enable_high_priority(void);
int get_gps_coordinates(gps_coords_t *coords);
int optimize_for_performance(void);
int setup_packet_filter(pcap_t *handle, const char *filter_expr);
int create_monitor_interface(const char *phy_interface, char *mon_interface);
int destroy_monitor_interface(const char *mon_interface);
int scan_available_channels(const char *interface, int *channels, int max_channels);
int set_regulatory_domain(const char *country_code);
int get_interface_capabilities(const char *interface, int *capabilities);

// Linux-specific functions
#ifdef PLATFORM_LINUX
int netlink_get_interface_info(const char *interface, enhanced_interface_t *info);
int sysfs_get_driver_info(const char *interface, char *driver, char *version);
int proc_get_wireless_stats(const char *interface, int *quality, int *signal, int *noise);
int setup_netlink_socket(void);
int monitor_kernel_events(void);
#endif

// macOS-specific functions
#ifdef PLATFORM_MACOS
int airport_scan_networks(network_info_t *networks, int max_networks);
int airport_set_channel(const char *interface, int channel);
int iokit_get_interface_info(const char *interface, enhanced_interface_t *info);
int corelocation_get_gps(gps_coords_t *coords);
#endif

#endif // PLATFORM_H
