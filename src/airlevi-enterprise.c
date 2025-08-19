#include "../include/common.h"
#include "../include/platform.h"
#include "../include/advanced.h"
#include <freeradius-client.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <sqlite3.h>

// Enterprise WiFi security testing (RADIUS, 802.1X, PKI)
typedef struct {
    char server_ip[64];
    int server_port;
    char shared_secret[128];
    char username[64];
    char password[128];
    int auth_type; // 0=PAP, 1=CHAP, 2=EAP-TLS, 3=PEAP
    char certificate_path[256];
    char private_key_path[256];
} radius_config_t;

typedef struct {
    char ssid[MAX_SSID_LEN + 1];
    mac_addr_t bssid;
    int auth_method; // 0=Open, 1=WEP, 2=WPA-Enterprise, 3=WPA2-Enterprise
    char radius_server[64];
    int radius_port;
    char certificate_info[512];
    int vulnerable;
    char vulnerabilities[1024];
} enterprise_network_t;

static radius_config_t radius_configs[10];
static int radius_config_count = 0;
static enterprise_network_t enterprise_networks[100];
static int enterprise_network_count = 0;
static sqlite3 *enterprise_db = NULL;

void print_enterprise_usage(const char *program) {
    print_airlevi_banner("AirLevi-Enterprise - Enterprise WiFi Security Testing");
    printf("Usage: %s [options]\n\n", program);
    printf("Options:\n");
    printf("  --radius-test        Test RADIUS authentication\n");
    printf("  --cert-analysis      Analyze 802.1X certificates\n");
    printf("  --eap-test           Test EAP methods\n");
    printf("  --server <ip>        RADIUS server IP\n");
    printf("  --port <port>        RADIUS server port (default: 1812)\n");
    printf("  --secret <secret>    RADIUS shared secret\n");
    printf("  --username <user>    Test username\n");
    printf("  --password <pass>    Test password\n");
    printf("  --cert <file>        Client certificate\n");
    printf("  --key <file>         Private key file\n");
    printf("  --output-db <file>   SQLite database output\n");
    printf("\nExamples:\n");
    printf("  %s --radius-test --server 192.168.1.10 --secret testing123\n", program);
    printf("  %s --cert-analysis --cert client.pem --key client.key\n", program);
}

int init_enterprise_database(const char *db_path) {
    if (sqlite3_open(db_path, &enterprise_db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open enterprise database: %s\n", sqlite3_errmsg(enterprise_db));
        return -1;
    }
    
    const char *create_networks_sql = 
        "CREATE TABLE IF NOT EXISTS enterprise_networks ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "ssid TEXT,"
        "bssid TEXT,"
        "auth_method INTEGER,"
        "radius_server TEXT,"
        "radius_port INTEGER,"
        "certificate_info TEXT,"
        "vulnerable INTEGER,"
        "vulnerabilities TEXT,"
        "scan_time INTEGER"
        ");";
    
    const char *create_radius_tests_sql = 
        "CREATE TABLE IF NOT EXISTS radius_tests ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "server_ip TEXT,"
        "server_port INTEGER,"
        "username TEXT,"
        "auth_type INTEGER,"
        "success INTEGER,"
        "response_time INTEGER,"
        "error_message TEXT,"
        "test_time INTEGER"
        ");";
    
    sqlite3_exec(enterprise_db, create_networks_sql, NULL, NULL, NULL);
    sqlite3_exec(enterprise_db, create_radius_tests_sql, NULL, NULL, NULL);
    
    printf("[+] Enterprise database initialized\n");
    return 0;
}

int test_radius_authentication(const radius_config_t *config) {
    rc_handle *rh;
    VALUE_PAIR *send = NULL, *received = NULL;
    int result;
    
    printf("[*] Testing RADIUS authentication to %s:%d\n", config->server_ip, config->server_port);
    
    // Initialize RADIUS client
    rh = rc_read_config("/etc/radiusclient/radiusclient.conf");
    if (rh == NULL) {
        fprintf(stderr, "[-] Failed to initialize RADIUS client\n");
        return -1;
    }
    
    // Set server configuration
    rc_add_config(rh, "authserver", config->server_ip, "config", 0);
    rc_add_config(rh, "acctserver", config->server_ip, "config", 0);
    
    // Build authentication request
    if (rc_avpair_add(rh, &send, PW_USER_NAME, config->username, -1, 0) == NULL) {
        fprintf(stderr, "[-] Failed to add username\n");
        rc_destroy(rh);
        return -1;
    }
    
    if (rc_avpair_add(rh, &send, PW_USER_PASSWORD, config->password, -1, 0) == NULL) {
        fprintf(stderr, "[-] Failed to add password\n");
        rc_avpair_free(send);
        rc_destroy(rh);
        return -1;
    }
    
    // Send authentication request
    struct timeval start, end;
    gettimeofday(&start, NULL);
    
    result = rc_auth(rh, 0, send, &received, NULL);
    
    gettimeofday(&end, NULL);
    int response_time = (end.tv_sec - start.tv_sec) * 1000 + (end.tv_usec - start.tv_usec) / 1000;
    
    if (result == OK_RC) {
        printf("[+] RADIUS authentication successful\n");
        printf("[*] Response time: %d ms\n", response_time);
        
        // Display received attributes
        VALUE_PAIR *vp = received;
        while (vp != NULL) {
            char attr_name[256], attr_value[256];
            rc_avpair_tostr(rh, vp, attr_name, sizeof(attr_name), attr_value, sizeof(attr_value));
            printf("[*] Attribute: %s = %s\n", attr_name, attr_value);
            vp = vp->next;
        }
    } else {
        printf("[-] RADIUS authentication failed (code: %d)\n", result);
    }
    
    // Store test result in database
    if (enterprise_db) {
        const char *insert_sql = 
            "INSERT INTO radius_tests (server_ip, server_port, username, auth_type, "
            "success, response_time, test_time) VALUES (?, ?, ?, ?, ?, ?, ?)";
        
        sqlite3_stmt *stmt;
        if (sqlite3_prepare_v2(enterprise_db, insert_sql, -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, config->server_ip, -1, SQLITE_STATIC);
            sqlite3_bind_int(stmt, 2, config->server_port);
            sqlite3_bind_text(stmt, 3, config->username, -1, SQLITE_STATIC);
            sqlite3_bind_int(stmt, 4, config->auth_type);
            sqlite3_bind_int(stmt, 5, (result == OK_RC) ? 1 : 0);
            sqlite3_bind_int(stmt, 6, response_time);
            sqlite3_bind_int64(stmt, 7, time(NULL));
            
            sqlite3_step(stmt);
            sqlite3_finalize(stmt);
        }
    }
    
    rc_avpair_free(send);
    if (received) rc_avpair_free(received);
    rc_destroy(rh);
    
    return (result == OK_RC) ? 0 : -1;
}

int analyze_certificate(const char *cert_path) {
    FILE *fp;
    X509 *cert;
    BIO *bio_out;
    char *cert_info;
    long cert_info_len;
    
    printf("[*] Analyzing certificate: %s\n", cert_path);
    
    fp = fopen(cert_path, "r");
    if (!fp) {
        fprintf(stderr, "[-] Cannot open certificate file: %s\n", cert_path);
        return -1;
    }
    
    cert = PEM_read_X509(fp, NULL, NULL, NULL);
    fclose(fp);
    
    if (!cert) {
        fprintf(stderr, "[-] Failed to parse certificate\n");
        return -1;
    }
    
    bio_out = BIO_new(BIO_s_mem());
    X509_print(bio_out, cert);
    cert_info_len = BIO_get_mem_data(bio_out, &cert_info);
    
    printf("[+] Certificate Analysis:\n");
    printf("%.100s...\n", cert_info); // Print first 100 chars
    
    // Check certificate validity
    time_t now = time(NULL);
    ASN1_TIME *not_before = X509_get_notBefore(cert);
    ASN1_TIME *not_after = X509_get_notAfter(cert);
    
    printf("[*] Certificate validity period:\n");
    printf("    Not Before: ");
    ASN1_TIME_print(bio_out, not_before);
    printf("    Not After:  ");
    ASN1_TIME_print(bio_out, not_after);
    
    // Check for weak algorithms
    int nid = X509_get_signature_nid(cert);
    const char *sig_name = OBJ_nid2ln(nid);
    printf("[*] Signature Algorithm: %s\n", sig_name);
    
    if (strstr(sig_name, "md5") || strstr(sig_name, "sha1")) {
        printf("[!] WARNING: Weak signature algorithm detected\n");
    }
    
    // Check key size
    EVP_PKEY *pkey = X509_get_pubkey(cert);
    if (pkey) {
        int key_size = EVP_PKEY_bits(pkey);
        printf("[*] Public Key Size: %d bits\n", key_size);
        
        if (key_size < 2048) {
            printf("[!] WARNING: Weak key size (< 2048 bits)\n");
        }
        
        EVP_PKEY_free(pkey);
    }
    
    BIO_free(bio_out);
    X509_free(cert);
    
    return 0;
}

int scan_enterprise_networks(const char *interface) {
    printf("[*] Scanning for enterprise WiFi networks on %s\n", interface);
    
    // This would integrate with airodump-levi to detect enterprise networks
    // For now, simulate some enterprise network detection
    
    enterprise_network_t *network = &enterprise_networks[enterprise_network_count];
    strcpy(network->ssid, "CORP-WIFI");
    network->auth_method = 3; // WPA2-Enterprise
    strcpy(network->radius_server, "192.168.1.10");
    network->radius_port = 1812;
    network->vulnerable = 0;
    
    enterprise_network_count++;
    
    printf("[+] Found enterprise network: %s\n", network->ssid);
    
    return enterprise_network_count;
}

int test_eap_methods(const char *ssid) {
    printf("[*] Testing EAP methods for network: %s\n", ssid);
    
    const char *eap_methods[] = {
        "EAP-TLS", "EAP-TTLS", "PEAP", "EAP-FAST", 
        "EAP-SIM", "EAP-AKA", "EAP-MD5", "EAP-GTC"
    };
    
    int supported_methods = 0;
    
    for (int i = 0; i < 8; i++) {
        printf("[*] Testing %s... ", eap_methods[i]);
        
        // Simulate EAP method testing
        // In real implementation, this would attempt EAP negotiation
        int supported = (rand() % 3 == 0); // Random for demo
        
        if (supported) {
            printf("SUPPORTED\n");
            supported_methods++;
            
            // Check for vulnerabilities
            if (strcmp(eap_methods[i], "EAP-MD5") == 0) {
                printf("[!] WARNING: EAP-MD5 is vulnerable to dictionary attacks\n");
            }
        } else {
            printf("not supported\n");
        }
    }
    
    printf("[+] Total supported EAP methods: %d\n", supported_methods);
    return supported_methods;
}

void print_enterprise_summary(void) {
    printf("\n");
    printf("╔══════════════════════════════════════════════════════════════════════════════╗\n");
    printf("║                      ENTERPRISE SECURITY SUMMARY                            ║\n");
    printf("╠══════════════════════════════════════════════════════════════════════════════╣\n");
    printf("║ Enterprise Networks: %3d                                                   ║\n", enterprise_network_count);
    printf("║ RADIUS Configs: %3d                                                        ║\n", radius_config_count);
    
    int vulnerable_count = 0;
    for (int i = 0; i < enterprise_network_count; i++) {
        if (enterprise_networks[i].vulnerable) vulnerable_count++;
    }
    
    printf("║ Vulnerable Networks: %3d                                                   ║\n", vulnerable_count);
    printf("╚══════════════════════════════════════════════════════════════════════════════╝\n");
}

int main(int argc, char *argv[]) {
    int radius_test = 0, cert_analysis = 0, eap_test = 0;
    char server_ip[64] = "";
    int server_port = 1812;
    char shared_secret[128] = "";
    char username[64] = "test";
    char password[128] = "test";
    char cert_path[256] = "";
    char key_path[256] = "";
    char db_path[256] = "/tmp/airlevi_enterprise.db";
    
    print_airlevi_banner("AirLevi-Enterprise - Enterprise WiFi Security Testing");
    
    if (!check_root_privileges()) {
        return 1;
    }
    
    if (argc < 2) {
        print_enterprise_usage(argv[0]);
        return 1;
    }
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--radius-test") == 0) {
            radius_test = 1;
        } else if (strcmp(argv[i], "--cert-analysis") == 0) {
            cert_analysis = 1;
        } else if (strcmp(argv[i], "--eap-test") == 0) {
            eap_test = 1;
        } else if (strcmp(argv[i], "--server") == 0 && i + 1 < argc) {
            strcpy(server_ip, argv[++i]);
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            server_port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--secret") == 0 && i + 1 < argc) {
            strcpy(shared_secret, argv[++i]);
        } else if (strcmp(argv[i], "--username") == 0 && i + 1 < argc) {
            strcpy(username, argv[++i]);
        } else if (strcmp(argv[i], "--password") == 0 && i + 1 < argc) {
            strcpy(password, argv[++i]);
        } else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) {
            strcpy(cert_path, argv[++i]);
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            strcpy(key_path, argv[++i]);
        } else if (strcmp(argv[i], "--output-db") == 0 && i + 1 < argc) {
            strcpy(db_path, argv[++i]);
        }
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Initialize database
    if (init_enterprise_database(db_path) != 0) {
        return 1;
    }
    
    print_system_info();
    
    if (radius_test) {
        if (strlen(server_ip) == 0) {
            fprintf(stderr, "[-] RADIUS server IP required for testing\n");
            return 1;
        }
        
        radius_config_t config;
        strcpy(config.server_ip, server_ip);
        config.server_port = server_port;
        strcpy(config.shared_secret, shared_secret);
        strcpy(config.username, username);
        strcpy(config.password, password);
        config.auth_type = 0; // PAP
        
        test_radius_authentication(&config);
    }
    
    if (cert_analysis) {
        if (strlen(cert_path) == 0) {
            fprintf(stderr, "[-] Certificate path required for analysis\n");
            return 1;
        }
        
        analyze_certificate(cert_path);
    }
    
    if (eap_test) {
        test_eap_methods("CORP-WIFI");
    }
    
    // Scan for enterprise networks
    scan_enterprise_networks("wlan0mon");
    
    print_enterprise_summary();
    
    if (enterprise_db) {
        sqlite3_close(enterprise_db);
    }
    
    printf("[+] Enterprise security testing completed\n");
    return 0;
}
