#include "../include/common.h"
#include "../include/advanced.h"
#include "../include/platform.h"
#include <math.h>

// Machine Learning Engine for WiFi Security Analysis
typedef struct {
    double features[32];
    int label; // 0=normal, 1=anomaly, 2=attack
    double confidence;
} ml_sample_t;

typedef struct {
    double weights[32];
    double bias;
    double learning_rate;
    int trained_samples;
} neural_network_t;

static neural_network_t anomaly_detector;
static ml_sample_t training_data[10000];
static int training_count = 0;

void extract_ml_features(const enhanced_network_t *network, const enhanced_client_t *client, double *features) {
    memset(features, 0, 32 * sizeof(double));
    
    if (network) {
        features[0] = network->signal_strength / 100.0;
        features[1] = network->channel / 14.0;
        features[2] = network->packets / 10000.0;
        features[3] = network->beacon_count / 1000.0;
        features[4] = (double)network->encryption / 10.0;
        features[5] = network->client_count / 50.0;
        features[6] = network->throughput_mbps / 1000.0;
        features[7] = network->deauth_count / 100.0;
        
        // Time-based features
        time_t now = time(NULL);
        features[8] = (now - network->first_seen) / 3600.0; // Hours active
        features[9] = (now - network->last_seen) / 60.0;    // Minutes since last seen
        
        // Security features
        features[10] = network->weak_iv_count / 1000.0;
        features[11] = network->duplicate_iv_count / 100.0;
        features[12] = network->pmf_required ? 1.0 : 0.0;
        features[13] = network->wps_enabled ? 1.0 : 0.0;
        
        // Behavioral features
        features[14] = network->load_percentage / 100.0;
        features[15] = network->suspicious_activity ? 1.0 : 0.0;
    }
    
    if (client) {
        features[16] = client->signal_strength / 100.0;
        features[17] = client->packets / 1000.0;
        features[18] = client->roaming_count / 10.0;
        features[19] = client->probe_count / 50.0;
        features[20] = client->failed_auth_count / 10.0;
        features[21] = client->power_save_mode ? 1.0 : 0.0;
        features[22] = client->privacy_randomization ? 1.0 : 0.0;
        
        // Device capability features
        features[23] = client->ht_supported ? 1.0 : 0.0;
        features[24] = client->vht_supported ? 1.0 : 0.0;
        features[25] = client->he_supported ? 1.0 : 0.0;
    }
}

double sigmoid(double x) {
    return 1.0 / (1.0 + exp(-x));
}

double predict_anomaly(const double *features) {
    double sum = anomaly_detector.bias;
    
    for (int i = 0; i < 32; i++) {
        sum += features[i] * anomaly_detector.weights[i];
    }
    
    return sigmoid(sum);
}

int train_anomaly_detector_online(const double *features, int label) {
    double prediction = predict_anomaly(features);
    double error = label - prediction;
    
    // Update weights using gradient descent
    for (int i = 0; i < 32; i++) {
        anomaly_detector.weights[i] += anomaly_detector.learning_rate * error * features[i];
    }
    anomaly_detector.bias += anomaly_detector.learning_rate * error;
    
    anomaly_detector.trained_samples++;
    return 0;
}

int detect_evil_twin_ml(const enhanced_network_t *networks, int count) {
    for (int i = 0; i < count; i++) {
        for (int j = i + 1; j < count; j++) {
            // Same SSID but different BSSID
            if (strcmp(networks[i].ssid, networks[j].ssid) == 0 &&
                memcmp(networks[i].bssid.addr, networks[j].bssid.addr, MAC_ADDR_LEN) != 0) {
                
                // Check signal strength difference
                int signal_diff = abs(networks[i].signal_strength - networks[j].signal_strength);
                
                // Check vendor difference
                int vendor_diff = strcmp(networks[i].vendor_name, networks[j].vendor_name) != 0;
                
                // Check encryption mismatch
                int enc_diff = networks[i].encryption != networks[j].encryption;
                
                // Calculate evil twin probability
                double evil_twin_score = 0.0;
                if (signal_diff > 20) evil_twin_score += 0.3;
                if (vendor_diff) evil_twin_score += 0.4;
                if (enc_diff) evil_twin_score += 0.3;
                
                if (evil_twin_score > 0.7) {
                    printf("[!] EVIL TWIN DETECTED: %s\n", networks[i].ssid);
                    printf("    Original: ");
                    print_mac(networks[i].bssid.addr);
                    printf(" (%s)\n", networks[i].vendor_name);
                    printf("    Fake:     ");
                    print_mac(networks[j].bssid.addr);
                    printf(" (%s)\n", networks[j].vendor_name);
                    printf("    Confidence: %.1f%%\n", evil_twin_score * 100);
                    return 1;
                }
            }
        }
    }
    return 0;
}

int analyze_client_behavior_ml(const enhanced_client_t *client) {
    double features[32];
    extract_ml_features(NULL, client, features);
    
    double anomaly_score = predict_anomaly(features);
    
    if (anomaly_score > 0.8) {
        printf("[!] SUSPICIOUS CLIENT: ");
        print_mac(client->mac.addr);
        printf(" (Score: %.2f)\n", anomaly_score);
        
        if (client->probe_count > 20) {
            printf("    - Excessive probing (%d SSIDs)\n", client->probe_count);
        }
        if (client->roaming_count > 5) {
            printf("    - Frequent roaming (%d APs)\n", client->roaming_count);
        }
        if (client->failed_auth_count > 3) {
            printf("    - Multiple auth failures (%d)\n", client->failed_auth_count);
        }
        
        return 1;
    }
    
    return 0;
}

int detect_deauth_flood_ml(void) {
    static unsigned long last_deauth_count = 0;
    static time_t last_check = 0;
    
    time_t now = time(NULL);
    if (now - last_check >= 10) { // Check every 10 seconds
        unsigned long current_deauth = current_session.stats.deauth_packets;
        double deauth_rate = (double)(current_deauth - last_deauth_count) / 10.0;
        
        if (deauth_rate > 50) { // More than 50 deauth/sec
            printf("[!] DEAUTH FLOOD DETECTED: %.1f packets/sec\n", deauth_rate);
            return 1;
        }
        
        last_deauth_count = current_deauth;
        last_check = now;
    }
    
    return 0;
}

int main(int argc, char *argv[]) {
    print_airlevi_banner("AirLevi-ML - Machine Learning Engine");
    print_system_info();
    if (argc < 2) {
        printf("Usage: %s <capture_file>\n", argv[0]);
        return 1;
    }
    
    // Initialize ML engine
    anomaly_detector.learning_rate = 0.01;
    for (int i = 0; i < 32; i++) {
        anomaly_detector.weights[i] = ((double)rand() / RAND_MAX) * 0.1 - 0.05;
    }
    
    printf("[*] ML anomaly detection engine initialized\n");
    printf("[*] Processing %s...\n", argv[1]);
    
    // Process capture file for ML training/analysis
    // Implementation would analyze packets and extract features
    
    return 0;
}
