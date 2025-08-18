#ifndef ADVANCED_H
#define ADVANCED_H

#include "common.h"
#include "platform.h"

// WPA3 support
#define WPA3_SAE_COMMIT    1
#define WPA3_SAE_CONFIRM   2
#define WPA3_OWE_DH_PARAM  3

// Advanced encryption types
typedef enum {
    ENC_NONE = 0,
    ENC_WEP,
    ENC_WPA_TKIP,
    ENC_WPA_CCMP,
    ENC_WPA2_TKIP,
    ENC_WPA2_CCMP,
    ENC_WPA3_SAE,
    ENC_WPA3_OWE,
    ENC_WPA3_SUITE_B
} advanced_encryption_t;

// WPA3 SAE (Simultaneous Authentication of Equals)
typedef struct {
    mac_addr_t peer_mac;
    unsigned char scalar[32];
    unsigned char element[64];
    unsigned char confirm[32];
    int state; // 0=initial, 1=committed, 2=confirmed
    time_t timestamp;
} wpa3_sae_t;

// Enhanced network information with WPA3 support
typedef struct {
    mac_addr_t bssid;
    char ssid[MAX_SSID_LEN + 1];
    int channel;
    int signal_strength;
    advanced_encryption_t encryption;
    unsigned long packets;
    unsigned long data_packets;
    time_t first_seen;
    time_t last_seen;
    int beacons;
    int privacy;
    
    // Advanced features
    gps_coords_t location;
    char country_code[4];
    int max_rate_mbps;
    int channel_width; // 20, 40, 80, 160 MHz
    int band; // 2.4GHz = 0, 5GHz = 1, 6GHz = 2
    unsigned char vendor_oui[3];
    char vendor_name[32];
    int wps_enabled;
    char wps_version[16];
    int pmf_required; // Protected Management Frames
    int transition_mode; // WPA2/WPA3 transition
    
    // Performance metrics
    double throughput_mbps;
    int client_count;
    int load_percentage;
    
    // Security analysis
    int weak_iv_count;
    int duplicate_iv_count;
    int suspicious_activity;
    time_t last_deauth;
    int deauth_count;
} enhanced_network_t;

// Advanced client information
typedef struct {
    mac_addr_t mac;
    mac_addr_t bssid;
    int signal_strength;
    unsigned long packets;
    time_t first_seen;
    time_t last_seen;
    char probe_ssid[MAX_SSID_LEN + 1];
    
    // Advanced features
    gps_coords_t location;
    char manufacturer[32];
    char device_type[32];
    int power_save_mode;
    int qos_enabled;
    int ht_supported; // 802.11n
    int vht_supported; // 802.11ac
    int he_supported; // 802.11ax (Wi-Fi 6)
    
    // Behavior analysis
    int roaming_count;
    mac_addr_t previous_bssids[8];
    char probed_ssids[16][MAX_SSID_LEN + 1];
    int probe_count;
    
    // Security
    int failed_auth_count;
    time_t last_failed_auth;
    int privacy_randomization; // MAC randomization
} enhanced_client_t;

// Real-time monitoring
typedef struct {
    enhanced_network_t *networks;
    enhanced_client_t *clients;
    int network_count;
    int client_count;
    network_stats_t stats;
    gps_coords_t current_location;
    system_info_t system;
    time_t session_start;
    char session_id[64];
} monitoring_session_t;

// Wardriving database
typedef struct {
    char database_path[256];
    sqlite3 *db;
    int total_networks;
    int unique_networks;
    double distance_covered;
    time_t first_scan;
    time_t last_scan;
} wardriving_db_t;

// Attack framework
typedef struct {
    int attack_id;
    char name[64];
    char description[256];
    int (*execute)(void *params);
    int (*validate)(void *params);
    void *parameters;
    int success_rate;
    time_t last_used;
} attack_module_t;

// Function prototypes

// WPA3 functions
int parse_wpa3_sae_frame(const unsigned char *packet, int len, wpa3_sae_t *sae);
int crack_wpa3_dictionary(const enhanced_network_t *network, const char *wordlist);
int detect_wpa3_downgrade_attack(const enhanced_network_t *network);

// Enhanced monitoring
int start_enhanced_monitoring(const char *interface, monitoring_session_t *session);
int update_enhanced_stats(monitoring_session_t *session);
int export_session_data(const monitoring_session_t *session, const char *format);

// Wardriving
int init_wardriving_db(wardriving_db_t *db, const char *path);
int store_network_scan(wardriving_db_t *db, const enhanced_network_t *network);
int generate_wardriving_report(const wardriving_db_t *db, const char *output_file);
int export_to_wigle(const wardriving_db_t *db, const char *csv_file);

// Advanced analysis
int detect_evil_twin(const enhanced_network_t *networks, int count);
int analyze_beacon_timing(const enhanced_network_t *network);
int detect_hidden_ssid(const unsigned char *beacon, int len);
int fingerprint_access_point(const enhanced_network_t *network, char *fingerprint);
int classify_device_type(const enhanced_client_t *client);

// Machine learning integration
int train_anomaly_detector(const monitoring_session_t *sessions, int session_count);
int detect_anomalous_behavior(const enhanced_network_t *network);
int predict_client_behavior(const enhanced_client_t *client);

// Performance optimization
int optimize_capture_performance(pcap_t *handle);
int enable_hardware_acceleration(const char *interface);
int setup_ring_buffer(const char *interface, int buffer_size);

// Visualization and reporting
int generate_heatmap(const enhanced_network_t *networks, int count, const char *output);
int create_timeline_analysis(const monitoring_session_t *session, const char *output);
int export_to_json(const monitoring_session_t *session, const char *filename);
int export_to_kml(const enhanced_network_t *networks, int count, const char *filename);

#endif // ADVANCED_H
