#include "../../include/crypto.h"

// WEP RC4 key scheduling and encryption/decryption
static void rc4_key_setup(unsigned char *S, const unsigned char *key, int key_len) {
    int i, j = 0;
    unsigned char temp;
    
    // Initialize S-box
    for (i = 0; i < 256; i++) {
        S[i] = i;
    }
    
    // Key scheduling
    for (i = 0; i < 256; i++) {
        j = (j + S[i] + key[i % key_len]) % 256;
        temp = S[i];
        S[i] = S[j];
        S[j] = temp;
    }
}

static void rc4_crypt(unsigned char *S, const unsigned char *input, unsigned char *output, int len) {
    int i = 0, j = 0, k;
    unsigned char temp;
    
    for (k = 0; k < len; k++) {
        i = (i + 1) % 256;
        j = (j + S[i]) % 256;
        
        temp = S[i];
        S[i] = S[j];
        S[j] = temp;
        
        output[k] = input[k] ^ S[(S[i] + S[j]) % 256];
    }
}

int wep_decrypt(const unsigned char *data, int len, const unsigned char *key, int key_len, unsigned char *output) {
    if (len < 4) return 0; // Need at least IV + 1 byte
    
    unsigned char full_key[WEP_KEY_LEN_256 + WEP_IV_LEN];
    unsigned char S[256];
    
    // Combine IV and key
    memcpy(full_key, data, WEP_IV_LEN); // IV
    memcpy(full_key + WEP_IV_LEN, key, key_len);
    
    // Setup RC4
    rc4_key_setup(S, full_key, WEP_IV_LEN + key_len);
    
    // Decrypt (skip IV and ICV)
    rc4_crypt(S, data + 4, output, len - 8);
    
    return len - 8;
}

int wep_encrypt(const unsigned char *data, int len, const unsigned char *key, int key_len, unsigned char *output) {
    unsigned char full_key[WEP_KEY_LEN_256 + WEP_IV_LEN];
    unsigned char S[256];
    unsigned char iv[WEP_IV_LEN];
    
    // Generate random IV
    for (int i = 0; i < WEP_IV_LEN; i++) {
        iv[i] = rand() % 256;
    }
    
    // Combine IV and key
    memcpy(full_key, iv, WEP_IV_LEN);
    memcpy(full_key + WEP_IV_LEN, key, key_len);
    
    // Setup RC4
    rc4_key_setup(S, full_key, WEP_IV_LEN + key_len);
    
    // Add IV to output
    memcpy(output, iv, WEP_IV_LEN);
    output[3] = 0; // Key ID
    
    // Encrypt data
    rc4_crypt(S, data, output + 4, len);
    
    // Calculate and add ICV (CRC32)
    unsigned long crc = crc32(data, len);
    memcpy(output + 4 + len, &crc, 4);
    
    return len + 8;
}

int wpa_pmk_to_ptk(const unsigned char *pmk, const unsigned char *addr1, const unsigned char *addr2,
                   const unsigned char *nonce1, const unsigned char *nonce2, unsigned char *ptk) {
    unsigned char data[76];
    unsigned char min_addr[6], max_addr[6];
    unsigned char min_nonce[32], max_nonce[32];
    
    // Determine lexicographically smaller addresses and nonces
    if (memcmp(addr1, addr2, 6) < 0) {
        memcpy(min_addr, addr1, 6);
        memcpy(max_addr, addr2, 6);
    } else {
        memcpy(min_addr, addr2, 6);
        memcpy(max_addr, addr1, 6);
    }
    
    if (memcmp(nonce1, nonce2, 32) < 0) {
        memcpy(min_nonce, nonce1, 32);
        memcpy(max_nonce, nonce2, 32);
    } else {
        memcpy(min_nonce, nonce2, 32);
        memcpy(max_nonce, nonce1, 32);
    }
    
    // Construct PRF input
    memcpy(data, "Pairwise key expansion", 22);
    memcpy(data + 22, min_addr, 6);
    memcpy(data + 28, max_addr, 6);
    memcpy(data + 34, min_nonce, 32);
    memcpy(data + 66, max_nonce, 32);
    
    // Generate PTK using HMAC-SHA1 PRF
    return hmac_sha1_prf(pmk, 32, data, 76, ptk, 64);
}

int wpa_verify_mic(const eapol_key_t *eapol, const unsigned char *ptk) {
    unsigned char calculated_mic[16];
    unsigned char eapol_copy[256];
    int eapol_len = sizeof(eapol_key_t) + ntohs(*(unsigned short*)eapol->key_data_length);
    
    // Copy EAPOL frame and zero out MIC field
    memcpy(eapol_copy, eapol, eapol_len);
    memset(eapol_copy + offsetof(eapol_key_t, mic), 0, 16);
    
    // Calculate MIC using KCK (first 16 bytes of PTK)
    HMAC(EVP_md5(), ptk, 16, eapol_copy, eapol_len, calculated_mic, NULL);
    
    return memcmp(calculated_mic, eapol->mic, 16) == 0;
}

int pbkdf2_sha1(const char *passphrase, const unsigned char *ssid, int ssid_len, int iterations, unsigned char *output) {
    return PKCS5_PBKDF2_HMAC(passphrase, strlen(passphrase), ssid, ssid_len, iterations, EVP_sha1(), 32, output);
}

void md5_hash(const unsigned char *data, int len, unsigned char *hash) {
    MD5(data, len, hash);
}

void sha1_hash(const unsigned char *data, int len, unsigned char *hash) {
    SHA1(data, len, hash);
}

int parse_eapol_frame(const unsigned char *packet, int len, wpa_handshake_t *handshake) {
    if (len < sizeof(eapol_key_t)) return 0;
    
    eapol_key_t *eapol = (eapol_key_t *)(packet + IEEE80211_HDRLEN + 8); // Skip LLC/SNAP
    
    if (eapol->type != EAPOL_KEY) return 0;
    
    unsigned short key_info = ntohs(*(unsigned short*)eapol->key_info);
    
    // Extract nonces based on message type
    if (key_info & WPA_KEY_INFO_ACK) {
        // Message 1 or 3 (from AP)
        memcpy(handshake->anonce, eapol->nonce, WPA_NONCE_LEN);
    } else {
        // Message 2 or 4 (from STA)
        memcpy(handshake->snonce, eapol->nonce, WPA_NONCE_LEN);
        if (key_info & WPA_KEY_INFO_MIC) {
            memcpy(handshake->mic, eapol->mic, WPA_MIC_LEN);
            memcpy(handshake->eapol, eapol, len - IEEE80211_HDRLEN - 8);
            handshake->eapol_len = len - IEEE80211_HDRLEN - 8;
            handshake->handshake_complete = 1;
        }
    }
    
    handshake->timestamp = time(NULL);
    return 1;
}

// Simple WEP key recovery using statistical analysis
int crack_wep_key(const unsigned char **ivs, const unsigned char **packets, int *packet_lens, int num_packets, wep_key_t *key) {
    unsigned char votes[13][256];
    memset(votes, 0, sizeof(votes));
    
    // Statistical analysis of first byte after IV
    for (int i = 0; i < num_packets; i++) {
        if (packet_lens[i] > 4) {
            unsigned char first_byte = packets[i][4]; // First encrypted byte
            unsigned char iv_sum = ivs[i][0] + ivs[i][1] + ivs[i][2];
            
            // Vote for key byte (simplified FMS attack)
            for (int key_byte = 0; key_byte < 13; key_byte++) {
                unsigned char candidate = first_byte ^ (iv_sum + key_byte);
                votes[key_byte][candidate]++;
            }
        }
    }
    
    // Find most voted key bytes
    key->key_len = 5; // Default to 64-bit WEP
    for (int i = 0; i < key->key_len; i++) {
        int max_votes = 0;
        for (int j = 0; j < 256; j++) {
            if (votes[i][j] > max_votes) {
                max_votes = votes[i][j];
                key->key[i] = j;
            }
        }
        key->votes += max_votes;
    }
    
    return key->votes > num_packets / 4; // Confidence threshold
}

int dictionary_attack_wpa(const wpa_handshake_t *handshake, const char *wordlist_file, char *password) {
    FILE *fp = fopen(wordlist_file, "r");
    if (!fp) return 0;
    
    char line[256];
    unsigned char pmk[32], ptk[64];
    
    while (fgets(line, sizeof(line), fp)) {
        // Remove newline
        line[strcspn(line, "\n")] = 0;
        
        // Generate PMK from passphrase
        char ssid[MAX_SSID_LEN + 1];
        // Extract SSID from handshake context (would need to be stored)
        
        if (pbkdf2_sha1(line, (unsigned char*)ssid, strlen(ssid), 4096, pmk) == 1) {
            // Generate PTK
            if (wpa_pmk_to_ptk(pmk, handshake->ap_mac.addr, handshake->client_mac.addr,
                              handshake->anonce, handshake->snonce, ptk) == 1) {
                // Verify MIC
                if (wpa_verify_mic((eapol_key_t*)handshake->eapol, ptk)) {
                    strcpy(password, line);
                    fclose(fp);
                    return 1;
                }
            }
        }
    }
    
    fclose(fp);
    return 0;
}

static int hmac_sha1_prf(const unsigned char *key, int key_len, const unsigned char *data, int data_len, 
                        unsigned char *output, int output_len) {
    unsigned char temp[20];
    int i, pos = 0;
    
    for (i = 0; pos < output_len; i++) {
        unsigned char counter = i;
        unsigned int temp_len;
        
        HMAC(EVP_sha1(), key, key_len, data, data_len, temp, &temp_len);
        HMAC(EVP_sha1(), key, key_len, &counter, 1, temp, &temp_len);
        
        int copy_len = (output_len - pos < 20) ? output_len - pos : 20;
        memcpy(output + pos, temp, copy_len);
        pos += copy_len;
    }
    
    return 1;
}

static unsigned long crc32(const unsigned char *data, int len) {
    unsigned long crc = 0xFFFFFFFF;
    static unsigned long crc_table[256];
    static int table_computed = 0;
    
    // Generate CRC table if not done
    if (!table_computed) {
        for (int i = 0; i < 256; i++) {
            unsigned long c = i;
            for (int j = 0; j < 8; j++) {
                if (c & 1) {
                    c = 0xEDB88320L ^ (c >> 1);
                } else {
                    c = c >> 1;
                }
            }
            crc_table[i] = c;
        }
        table_computed = 1;
    }
    
    // Calculate CRC
    for (int i = 0; i < len; i++) {
        crc = crc_table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    }
    
    return crc ^ 0xFFFFFFFF;
}
