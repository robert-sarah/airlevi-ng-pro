#ifndef CRYPTO_H
#define CRYPTO_H

#include "common.h"

// WEP constants
#define WEP_KEY_LEN_64  5
#define WEP_KEY_LEN_128 13
#define WEP_KEY_LEN_256 29
#define WEP_IV_LEN      3

// WPA constants
#define WPA_PMK_LEN     32
#define WPA_PTK_LEN     64
#define WPA_MIC_LEN     16
#define WPA_NONCE_LEN   32

// EAPOL frame types
#define EAPOL_KEY       3
#define EAPOL_VERSION   1

// Key information flags
#define WPA_KEY_INFO_TYPE_MASK          0x0007
#define WPA_KEY_INFO_KEY_TYPE           0x0008
#define WPA_KEY_INFO_KEY_INDEX_MASK     0x0030
#define WPA_KEY_INFO_INSTALL            0x0040
#define WPA_KEY_INFO_TXRX_MASK          0x0080
#define WPA_KEY_INFO_ACK                0x0080
#define WPA_KEY_INFO_MIC                0x0100
#define WPA_KEY_INFO_SECURE             0x0200
#define WPA_KEY_INFO_ERROR              0x0400
#define WPA_KEY_INFO_REQUEST            0x0800
#define WPA_KEY_INFO_ENCR_KEY_DATA      0x1000

// WPA handshake structure
typedef struct {
    mac_addr_t ap_mac;
    mac_addr_t client_mac;
    unsigned char anonce[WPA_NONCE_LEN];
    unsigned char snonce[WPA_NONCE_LEN];
    unsigned char mic[WPA_MIC_LEN];
    unsigned char eapol[256];
    int eapol_len;
    int handshake_complete;
    time_t timestamp;
} wpa_handshake_t;

// EAPOL key frame
typedef struct {
    unsigned char version;
    unsigned char type;
    unsigned char length[2];
    unsigned char descriptor_type;
    unsigned char key_info[2];
    unsigned char key_length[2];
    unsigned char replay_counter[8];
    unsigned char nonce[WPA_NONCE_LEN];
    unsigned char iv[16];
    unsigned char rsc[8];
    unsigned char id[8];
    unsigned char mic[WPA_MIC_LEN];
    unsigned char key_data_length[2];
    unsigned char key_data[0];
} __attribute__((packed)) eapol_key_t;

// WEP key structure
typedef struct {
    unsigned char key[WEP_KEY_LEN_256];
    int key_len;
    unsigned long votes;
} wep_key_t;

// Function prototypes
int wep_decrypt(const unsigned char *data, int len, const unsigned char *key, int key_len, unsigned char *output);
int wep_encrypt(const unsigned char *data, int len, const unsigned char *key, int key_len, unsigned char *output);
int wpa_pmk_to_ptk(const unsigned char *pmk, const unsigned char *addr1, const unsigned char *addr2,
                   const unsigned char *nonce1, const unsigned char *nonce2, unsigned char *ptk);
int wpa_verify_mic(const eapol_key_t *eapol, const unsigned char *ptk);
int pbkdf2_sha1(const char *passphrase, const unsigned char *ssid, int ssid_len, int iterations, unsigned char *output);
void md5_hash(const unsigned char *data, int len, unsigned char *hash);
void sha1_hash(const unsigned char *data, int len, unsigned char *hash);
int parse_eapol_frame(const unsigned char *packet, int len, wpa_handshake_t *handshake);
int crack_wep_key(const unsigned char **ivs, const unsigned char **packets, int *packet_lens, int num_packets, wep_key_t *key);
int dictionary_attack_wpa(const wpa_handshake_t *handshake, const char *wordlist_file, char *password);
static int hmac_sha1_prf(const unsigned char *key, int key_len, const unsigned char *data, int data_len, unsigned char *output, int output_len);
static unsigned long crc32(const unsigned char *data, int len);

#endif // CRYPTO_H
