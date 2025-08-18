#ifndef IEEE80211_H
#define IEEE80211_H

#include "common.h"

// IEEE 802.11 constants
#define IEEE80211_MAX_FRAME_LEN 2346
#define IEEE80211_FCS_LEN 4
#define IEEE80211_HDRLEN 24
#define IEEE80211_MGMT_HDRLEN 24

// Frame Control field bits
#define IEEE80211_FC_VERSION_MASK   0x03
#define IEEE80211_FC_TYPE_MASK      0x0C
#define IEEE80211_FC_SUBTYPE_MASK   0xF0
#define IEEE80211_FC_TODS           0x0100
#define IEEE80211_FC_FROMDS         0x0200
#define IEEE80211_FC_MOREFRAGS      0x0400
#define IEEE80211_FC_RETRY          0x0800
#define IEEE80211_FC_PWRMGT         0x1000
#define IEEE80211_FC_MOREDATA       0x2000
#define IEEE80211_FC_PROTECTED      0x4000
#define IEEE80211_FC_ORDER          0x8000

// Information Element IDs
#define IEEE80211_ELEMID_SSID           0
#define IEEE80211_ELEMID_RATES          1
#define IEEE80211_ELEMID_FHPARMS        2
#define IEEE80211_ELEMID_DSPARMS        3
#define IEEE80211_ELEMID_CFPARMS        4
#define IEEE80211_ELEMID_TIM            5
#define IEEE80211_ELEMID_IBSSPARMS      6
#define IEEE80211_ELEMID_COUNTRY        7
#define IEEE80211_ELEMID_CHALLENGE      16
#define IEEE80211_ELEMID_PWRCNSTR       32
#define IEEE80211_ELEMID_PWRCAP         33
#define IEEE80211_ELEMID_TPCREQ         34
#define IEEE80211_ELEMID_TPCREP         35
#define IEEE80211_ELEMID_SUPPCHAN      36
#define IEEE80211_ELEMID_CHANSWITCHANN 37
#define IEEE80211_ELEMID_MEASREQ       38
#define IEEE80211_ELEMID_MEASREP       39
#define IEEE80211_ELEMID_QUIET         40
#define IEEE80211_ELEMID_IBSSDFS       41
#define IEEE80211_ELEMID_ERP           42
#define IEEE80211_ELEMID_RSN           48
#define IEEE80211_ELEMID_XRATES        50
#define IEEE80211_ELEMID_VENDOR        221

// WPA/WPA2 constants
#define WPA_OUI_TYPE    0x01
#define WPA2_OUI_TYPE   0x01
#define RSN_OUI         "\x00\x0f\xac"
#define WPA_OUI         "\x00\x50\xf2"

// Beacon frame structure
typedef struct {
    ieee80211_hdr_t hdr;
    unsigned char timestamp[8];
    unsigned char beacon_interval[2];
    unsigned char capability[2];
    unsigned char variable[0];
} __attribute__((packed)) ieee80211_beacon_t;

// Probe request/response
typedef struct {
    ieee80211_hdr_t hdr;
    unsigned char timestamp[8];
    unsigned char beacon_interval[2];
    unsigned char capability[2];
    unsigned char variable[0];
} __attribute__((packed)) ieee80211_probe_resp_t;

// Authentication frame
typedef struct {
    ieee80211_hdr_t hdr;
    unsigned char auth_alg[2];
    unsigned char auth_seq[2];
    unsigned char status_code[2];
    unsigned char variable[0];
} __attribute__((packed)) ieee80211_auth_t;

// Deauthentication frame
typedef struct {
    ieee80211_hdr_t hdr;
    unsigned char reason_code[2];
} __attribute__((packed)) ieee80211_deauth_t;

// Information Element
typedef struct {
    unsigned char id;
    unsigned char len;
    unsigned char data[0];
} __attribute__((packed)) ieee80211_ie_t;

// Function prototypes
int parse_ieee80211_frame(const unsigned char *packet, int len, network_info_t *network, client_info_t *client);
static int parse_mgmt_frame(const unsigned char *packet, int len, unsigned char subtype, network_info_t *network, client_info_t *client);
static int parse_data_frame(const unsigned char *packet, int len, network_info_t *network, client_info_t *client);
static int parse_ctrl_frame(const unsigned char *packet, int len, network_info_t *network, client_info_t *client);
static int parse_information_elements(const unsigned char *ie_data, int ie_len, network_info_t *network);
int extract_ssid(const unsigned char *ie_data, int ie_len, char *ssid);
encryption_type_t detect_encryption(const unsigned char *ie_data, int ie_len, int privacy);
int get_channel_from_ie(const unsigned char *ie_data, int ie_len);
int create_deauth_frame(unsigned char *frame, const unsigned char *target, const unsigned char *bssid);
int create_beacon_frame(unsigned char *frame, const char *ssid, const unsigned char *bssid, int channel);
int validate_ieee80211_frame(const unsigned char *packet, int len);

#endif // IEEE80211_H
