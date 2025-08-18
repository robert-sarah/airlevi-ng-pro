#include "../../include/ieee80211.h"

static int parse_mgmt_frame(const unsigned char *packet, int len, unsigned char subtype, network_info_t *network, client_info_t *client);
static int parse_data_frame(const unsigned char *packet, int len, network_info_t *network, client_info_t *client);
static int parse_ctrl_frame(const unsigned char *packet, int len, network_info_t *network, client_info_t *client);
static int parse_information_elements(const unsigned char *ie_data, int ie_len, network_info_t *network);

int parse_ieee80211_frame(const unsigned char *packet, int len, network_info_t *network, client_info_t *client) {
    if (len < IEEE80211_HDRLEN) return 0;
    
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)packet;
    unsigned char frame_type = hdr->frame_control[0] & IEEE80211_FC_TYPE_MASK;
    unsigned char frame_subtype = hdr->frame_control[0] & IEEE80211_FC_SUBTYPE_MASK;
    
    switch (frame_type) {
        case IEEE80211_FTYPE_MGMT:
            return parse_mgmt_frame(packet, len, frame_subtype, network, client);
        case IEEE80211_FTYPE_DATA:
            return parse_data_frame(packet, len, network, client);
        case IEEE80211_FTYPE_CTL:
            return parse_ctrl_frame(packet, len, network, client);
    }
    return 0;
}

static int parse_mgmt_frame(const unsigned char *packet, int len, unsigned char subtype, 
                           network_info_t *network, client_info_t *client) {
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)packet;
    
    switch (subtype) {
        case IEEE80211_STYPE_BEACON:
            if (network && len >= sizeof(ieee80211_beacon_t)) {
                ieee80211_beacon_t *beacon = (ieee80211_beacon_t *)packet;
                memcpy(network->bssid.addr, hdr->addr3, MAC_ADDR_LEN);
                
                // Parse information elements
                int ie_offset = sizeof(ieee80211_beacon_t);
                parse_information_elements(packet + ie_offset, len - ie_offset, network);
                
                network->beacons++;
                network->last_seen = time(NULL);
                if (network->first_seen == 0) network->first_seen = network->last_seen;
                
                return 1;
            }
            break;
            
        case IEEE80211_STYPE_PROBE_REQ:
            if (client) {
                memcpy(client->mac.addr, hdr->addr2, MAC_ADDR_LEN);
                client->last_seen = time(NULL);
                if (client->first_seen == 0) client->first_seen = client->last_seen;
                
                // Extract probed SSID
                int ie_offset = IEEE80211_HDRLEN;
                if (len > ie_offset) {
                    extract_ssid(packet + ie_offset, len - ie_offset, client->probe_ssid);
                }
                return 1;
            }
            break;
            
        case IEEE80211_STYPE_PROBE_RESP:
            if (network && len >= sizeof(ieee80211_probe_resp_t)) {
                memcpy(network->bssid.addr, hdr->addr3, MAC_ADDR_LEN);
                int ie_offset = sizeof(ieee80211_probe_resp_t);
                parse_information_elements(packet + ie_offset, len - ie_offset, network);
                return 1;
            }
            break;
            
        case IEEE80211_STYPE_AUTH:
        case IEEE80211_STYPE_DEAUTH:
            if (client) {
                memcpy(client->mac.addr, hdr->addr2, MAC_ADDR_LEN);
                memcpy(client->bssid.addr, hdr->addr1, MAC_ADDR_LEN);
                client->last_seen = time(NULL);
                return 1;
            }
            break;
    }
    return 0;
}

static int parse_data_frame(const unsigned char *packet, int len, network_info_t *network, client_info_t *client) {
    if (len < IEEE80211_HDRLEN) return 0;
    
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)packet;
    unsigned char to_ds = hdr->frame_control[1] & 0x01;
    unsigned char from_ds = hdr->frame_control[1] & 0x02;
    
    if (network) {
        if (to_ds && !from_ds) {
            // STA to AP
            memcpy(network->bssid.addr, hdr->addr1, MAC_ADDR_LEN);
        } else if (!to_ds && from_ds) {
            // AP to STA
            memcpy(network->bssid.addr, hdr->addr2, MAC_ADDR_LEN);
        }
        network->data_packets++;
        network->packets++;
    }
    
    if (client) {
        if (to_ds && !from_ds) {
            memcpy(client->mac.addr, hdr->addr2, MAC_ADDR_LEN);
            memcpy(client->bssid.addr, hdr->addr1, MAC_ADDR_LEN);
        } else if (!to_ds && from_ds) {
            memcpy(client->mac.addr, hdr->addr1, MAC_ADDR_LEN);
            memcpy(client->bssid.addr, hdr->addr2, MAC_ADDR_LEN);
        }
        client->packets++;
        client->last_seen = time(NULL);
    }
    
    return 1;
}

static int parse_ctrl_frame(const unsigned char *packet, int len, network_info_t *network, client_info_t *client) {
    // Control frames are typically short and don't contain much useful info
    return 0;
}

int extract_ssid(const unsigned char *ie_data, int ie_len, char *ssid) {
    int offset = 0;
    
    while (offset < ie_len - 2) {
        ieee80211_ie_t *ie = (ieee80211_ie_t *)(ie_data + offset);
        
        if (ie->id == IEEE80211_ELEMID_SSID) {
            int ssid_len = ie->len;
            if (ssid_len > MAX_SSID_LEN) ssid_len = MAX_SSID_LEN;
            
            memcpy(ssid, ie->data, ssid_len);
            ssid[ssid_len] = '\0';
            return ssid_len;
        }
        
        offset += 2 + ie->len;
    }
    
    ssid[0] = '\0';
    return 0;
}

encryption_type_t detect_encryption(const unsigned char *ie_data, int ie_len, int privacy) {
    if (!privacy) return ENC_NONE;
    
    int offset = 0;
    int has_wpa = 0, has_wpa2 = 0;
    
    while (offset < ie_len - 2) {
        ieee80211_ie_t *ie = (ieee80211_ie_t *)(ie_data + offset);
        
        if (ie->id == IEEE80211_ELEMID_RSN) {
            has_wpa2 = 1;
        } else if (ie->id == IEEE80211_ELEMID_VENDOR && ie->len >= 4) {
            if (memcmp(ie->data, WPA_OUI, 3) == 0 && ie->data[3] == WPA_OUI_TYPE) {
                has_wpa = 1;
            }
        }
        
        offset += 2 + ie->len;
    }
    
    if (has_wpa2) return ENC_WPA2;
    if (has_wpa) return ENC_WPA;
    return ENC_WEP;
}

int get_channel_from_ie(const unsigned char *ie_data, int ie_len) {
    int offset = 0;
    
    while (offset < ie_len - 2) {
        ieee80211_ie_t *ie = (ieee80211_ie_t *)(ie_data + offset);
        
        if (ie->id == IEEE80211_ELEMID_DSPARMS && ie->len >= 1) {
            return ie->data[0];
        }
        
        offset += 2 + ie->len;
    }
    
    return 0;
}

static int parse_information_elements(const unsigned char *ie_data, int ie_len, network_info_t *network) {
    int offset = 0;
    
    while (offset < ie_len - 2) {
        ieee80211_ie_t *ie = (ieee80211_ie_t *)(ie_data + offset);
        
        switch (ie->id) {
            case IEEE80211_ELEMID_SSID:
                extract_ssid(ie_data + offset, ie->len + 2, network->ssid);
                break;
            case IEEE80211_ELEMID_DSPARMS:
                if (ie->len >= 1) {
                    network->channel = ie->data[0];
                }
                break;
        }
        
        offset += 2 + ie->len;
    }
    
    return 1;
}

int create_deauth_frame(unsigned char *frame, const unsigned char *target, const unsigned char *bssid) {
    ieee80211_deauth_t *deauth = (ieee80211_deauth_t *)frame;
    
    // Frame control: deauthentication
    deauth->hdr.frame_control[0] = IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_DEAUTH;
    deauth->hdr.frame_control[1] = 0x00;
    
    // Duration
    deauth->hdr.duration[0] = 0x00;
    deauth->hdr.duration[1] = 0x00;
    
    // Addresses
    memcpy(deauth->hdr.addr1, target, MAC_ADDR_LEN);  // Destination
    memcpy(deauth->hdr.addr2, bssid, MAC_ADDR_LEN);   // Source (AP)
    memcpy(deauth->hdr.addr3, bssid, MAC_ADDR_LEN);   // BSSID
    
    // Sequence control
    static unsigned short seq_num = 0;
    deauth->hdr.seq_ctrl[0] = (seq_num & 0x0F) << 4;
    deauth->hdr.seq_ctrl[1] = (seq_num & 0xFF0) >> 4;
    seq_num++;
    
    // Reason code (7 = Class 3 frame received from nonassociated STA)
    deauth->reason_code[0] = 0x07;
    deauth->reason_code[1] = 0x00;
    
    return sizeof(ieee80211_deauth_t);
}

int create_beacon_frame(unsigned char *frame, const char *ssid, const unsigned char *bssid, int channel) {
    ieee80211_beacon_t *beacon = (ieee80211_beacon_t *)frame;
    int offset = sizeof(ieee80211_beacon_t);
    
    // Frame control: beacon
    beacon->hdr.frame_control[0] = IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_BEACON;
    beacon->hdr.frame_control[1] = 0x00;
    
    // Duration
    beacon->hdr.duration[0] = 0x00;
    beacon->hdr.duration[1] = 0x00;
    
    // Addresses (all same for beacon)
    memset(beacon->hdr.addr1, 0xFF, MAC_ADDR_LEN);  // Broadcast
    memcpy(beacon->hdr.addr2, bssid, MAC_ADDR_LEN); // Source
    memcpy(beacon->hdr.addr3, bssid, MAC_ADDR_LEN); // BSSID
    
    // Sequence control
    static unsigned short seq_num = 0;
    beacon->hdr.seq_ctrl[0] = (seq_num & 0x0F) << 4;
    beacon->hdr.seq_ctrl[1] = (seq_num & 0xFF0) >> 4;
    seq_num++;
    
    // Timestamp
    unsigned long long timestamp = time(NULL) * 1000000;
    memcpy(beacon->timestamp, &timestamp, 8);
    
    // Beacon interval (100 TU = 102.4ms)
    beacon->beacon_interval[0] = 0x64;
    beacon->beacon_interval[1] = 0x00;
    
    // Capability info
    beacon->capability[0] = 0x01; // ESS
    beacon->capability[1] = 0x00;
    
    // Add SSID IE
    frame[offset++] = IEEE80211_ELEMID_SSID;
    frame[offset++] = strlen(ssid);
    memcpy(frame + offset, ssid, strlen(ssid));
    offset += strlen(ssid);
    
    // Add channel IE
    frame[offset++] = IEEE80211_ELEMID_DSPARMS;
    frame[offset++] = 1;
    frame[offset++] = channel;
    
    return offset;
}

int validate_ieee80211_frame(const unsigned char *packet, int len) {
    if (len < IEEE80211_HDRLEN) return 0;
    
    ieee80211_hdr_t *hdr = (ieee80211_hdr_t *)packet;
    unsigned char version = hdr->frame_control[0] & IEEE80211_FC_VERSION_MASK;
    
    // Check version (should be 0)
    if (version != 0) return 0;
    
    // Basic sanity checks
    if (len > IEEE80211_MAX_FRAME_LEN) return 0;
    
    return 1;
}
