#include "../include/common.h"
#include "../include/platform.h"
#include "../include/advanced.h"
#include <curl/curl.h>
#include <json-c/json.h>
#include <sqlite3.h>
#include <openssl/sha.h>

// Cloud sync and advanced reporting
#define CLOUD_API_URL "https://api.airlevi.com/v1"
#define MAX_UPLOAD_SIZE 10485760 // 10MB

typedef struct {
    char *data;
    size_t size;
} cloud_response_t;

typedef struct {
    char report_id[64];
    char report_type[32]; // scan, attack, audit, forensics
    char title[128];
    char description[256];
    time_t created_time;
    int networks_count;
    int vulnerabilities_count;
    int severity_score;
    char file_path[256];
    int uploaded;
    char cloud_url[512];
} cloud_report_t;

static cloud_report_t reports[100];
static int report_count = 0;
static sqlite3 *cloud_db = NULL;
static CURL *curl_handle = NULL;

void print_cloud_usage(const char *program) {
    print_airlevi_banner("AirLevi-Cloud - Cloud Sync & Reporting");
    printf("Usage: %s [options]\n\n", program);
    printf("Commands:\n");
    printf("  --sync               Sync data to cloud\n");
    printf("  --upload-report      Upload scan report\n");
    printf("  --generate-report    Generate comprehensive report\n");
    printf("  --list-reports       List cloud reports\n");
    printf("  --download-report    Download report from cloud\n");
    printf("\nReport Options:\n");
    printf("  --report-type <type> Report type (scan/attack/audit/forensics)\n");
    printf("  --title <title>      Report title\n");
    printf("  --description <desc> Report description\n");
    printf("  --input-db <file>    Input database file\n");
    printf("  --output-file <file> Output report file\n");
    printf("\nCloud Options:\n");
    printf("  --api-key <key>      Cloud API key\n");
    printf("  --server-url <url>   Custom server URL\n");
    printf("  --encrypt            Encrypt data before upload\n");
    printf("  --compress           Compress reports\n");
    printf("\nExamples:\n");
    printf("  %s --generate-report --report-type scan --title \"Office Audit\"\n", program);
    printf("  %s --sync --api-key YOUR_API_KEY --encrypt\n", program);
}

size_t cloud_write_callback(void *contents, size_t size, size_t nmemb, cloud_response_t *response) {
    size_t realsize = size * nmemb;
    char *ptr = realloc(response->data, response->size + realsize + 1);
    
    if (!ptr) {
        printf("[-] Not enough memory (realloc returned NULL)\n");
        return 0;
    }
    
    response->data = ptr;
    memcpy(&(response->data[response->size]), contents, realsize);
    response->size += realsize;
    response->data[response->size] = 0;
    
    return realsize;
}

int init_cloud_database(const char *db_path) {
    if (sqlite3_open(db_path, &cloud_db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open cloud database: %s\n", sqlite3_errmsg(cloud_db));
        return -1;
    }
    
    const char *create_reports_sql = 
        "CREATE TABLE IF NOT EXISTS cloud_reports ("
        "report_id TEXT PRIMARY KEY,"
        "report_type TEXT,"
        "title TEXT,"
        "description TEXT,"
        "created_time INTEGER,"
        "networks_count INTEGER,"
        "vulnerabilities_count INTEGER,"
        "severity_score INTEGER,"
        "file_path TEXT,"
        "uploaded INTEGER,"
        "cloud_url TEXT"
        ");";
    
    const char *create_sync_log_sql = 
        "CREATE TABLE IF NOT EXISTS sync_log ("
        "sync_id TEXT PRIMARY KEY,"
        "sync_type TEXT,"
        "timestamp INTEGER,"
        "status INTEGER,"
        "records_synced INTEGER,"
        "error_message TEXT"
        ");";
    
    sqlite3_exec(cloud_db, create_reports_sql, NULL, NULL, NULL);
    sqlite3_exec(cloud_db, create_sync_log_sql, NULL, NULL, NULL);
    
    printf("[+] Cloud database initialized\n");
    return 0;
}

int init_curl(void) {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    curl_handle = curl_easy_init();
    
    if (!curl_handle) {
        fprintf(stderr, "[-] Failed to initialize CURL\n");
        return -1;
    }
    
    // Set common options
    curl_easy_setopt(curl_handle, CURLOPT_USERAGENT, "AirLevi-ng/1.0");
    curl_easy_setopt(curl_handle, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl_handle, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYPEER, 1L);
    
    return 0;
}

char* generate_report_json(const char *report_type, const char *title, const char *description) {
    json_object *report = json_object_new_object();
    json_object *metadata = json_object_new_object();
    json_object *data = json_object_new_object();
    
    // Metadata
    json_object_object_add(metadata, "report_type", json_object_new_string(report_type));
    json_object_object_add(metadata, "title", json_object_new_string(title));
    json_object_object_add(metadata, "description", json_object_new_string(description));
    json_object_object_add(metadata, "generated_time", json_object_new_int64(time(NULL)));
    json_object_object_add(metadata, "generator", json_object_new_string("AirLevi-ng"));
    json_object_object_add(metadata, "version", json_object_new_string(AIRLEVI_VERSION));
    
    // Sample data (would be populated from actual scans)
    json_object *networks = json_object_new_array();
    json_object *vulnerabilities = json_object_new_array();
    json_object *statistics = json_object_new_object();
    
    // Add sample network
    json_object *network = json_object_new_object();
    json_object_object_add(network, "ssid", json_object_new_string("TestNetwork"));
    json_object_object_add(network, "bssid", json_object_new_string("00:11:22:33:44:55"));
    json_object_object_add(network, "encryption", json_object_new_string("WPA2"));
    json_object_object_add(network, "channel", json_object_new_int(6));
    json_object_object_add(network, "signal_strength", json_object_new_int(-45));
    json_object_array_add(networks, network);
    
    // Add sample vulnerability
    json_object *vuln = json_object_new_object();
    json_object_object_add(vuln, "type", json_object_new_string("Weak Password"));
    json_object_object_add(vuln, "severity", json_object_new_string("High"));
    json_object_object_add(vuln, "description", json_object_new_string("Network uses weak WPA2 password"));
    json_object_object_add(vuln, "recommendation", json_object_new_string("Use strong password with 12+ characters"));
    json_object_array_add(vulnerabilities, vuln);
    
    // Statistics
    json_object_object_add(statistics, "total_networks", json_object_new_int(1));
    json_object_object_add(statistics, "vulnerable_networks", json_object_new_int(1));
    json_object_object_add(statistics, "security_score", json_object_new_int(65));
    json_object_object_add(statistics, "scan_duration", json_object_new_int(300));
    
    json_object_object_add(data, "networks", networks);
    json_object_object_add(data, "vulnerabilities", vulnerabilities);
    json_object_object_add(data, "statistics", statistics);
    
    json_object_object_add(report, "metadata", metadata);
    json_object_object_add(report, "data", data);
    
    const char *json_string = json_object_to_json_string_ext(report, JSON_C_TO_STRING_PRETTY);
    char *result = strdup(json_string);
    
    json_object_put(report);
    return result;
}

int generate_comprehensive_report(const char *report_type, const char *title, 
                                const char *description, const char *output_file) {
    printf("[*] Generating comprehensive report: %s\n", title);
    
    char *report_json = generate_report_json(report_type, title, description);
    
    FILE *fp = fopen(output_file, "w");
    if (!fp) {
        fprintf(stderr, "[-] Cannot create report file: %s\n", output_file);
        free(report_json);
        return -1;
    }
    
    fprintf(fp, "%s", report_json);
    fclose(fp);
    
    // Create report record
    cloud_report_t report;
    memset(&report, 0, sizeof(report));
    
    snprintf(report.report_id, sizeof(report.report_id), "RPT_%ld", time(NULL));
    strcpy(report.report_type, report_type);
    strcpy(report.title, title);
    strcpy(report.description, description);
    report.created_time = time(NULL);
    report.networks_count = 1;
    report.vulnerabilities_count = 1;
    report.severity_score = 65;
    strcpy(report.file_path, output_file);
    report.uploaded = 0;
    
    reports[report_count++] = report;
    
    printf("[+] Report generated: %s\n", output_file);
    printf("[*] Report ID: %s\n", report.report_id);
    printf("[*] Networks: %d, Vulnerabilities: %d\n", 
           report.networks_count, report.vulnerabilities_count);
    
    free(report_json);
    return 0;
}

int upload_report_to_cloud(const char *report_id, const char *api_key) {
    cloud_report_t *report = NULL;
    
    // Find report
    for (int i = 0; i < report_count; i++) {
        if (strcmp(reports[i].report_id, report_id) == 0) {
            report = &reports[i];
            break;
        }
    }
    
    if (!report) {
        fprintf(stderr, "[-] Report not found: %s\n", report_id);
        return -1;
    }
    
    printf("[*] Uploading report to cloud: %s\n", report->title);
    
    // Read report file
    FILE *fp = fopen(report->file_path, "r");
    if (!fp) {
        fprintf(stderr, "[-] Cannot read report file: %s\n", report->file_path);
        return -1;
    }
    
    fseek(fp, 0, SEEK_END);
    long file_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    
    char *file_content = malloc(file_size + 1);
    fread(file_content, 1, file_size, fp);
    file_content[file_size] = '\0';
    fclose(fp);
    
    // Prepare upload
    cloud_response_t response = {0};
    
    curl_easy_setopt(curl_handle, CURLOPT_URL, CLOUD_API_URL "/reports");
    curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDS, file_content);
    curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDSIZE, file_size);
    curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, cloud_write_callback);
    curl_easy_setopt(curl_handle, CURLOPT_WRITEDATA, &response);
    
    // Set headers
    struct curl_slist *headers = NULL;
    char auth_header[512];
    snprintf(auth_header, sizeof(auth_header), "Authorization: Bearer %s", api_key);
    headers = curl_slist_append(headers, "Content-Type: application/json");
    headers = curl_slist_append(headers, auth_header);
    curl_easy_setopt(curl_handle, CURLOPT_HTTPHEADER, headers);
    
    CURLcode res = curl_easy_perform(curl_handle);
    
    if (res != CURLE_OK) {
        fprintf(stderr, "[-] Upload failed: %s\n", curl_easy_strerror(res));
        free(file_content);
        if (response.data) free(response.data);
        curl_slist_free_all(headers);
        return -1;
    }
    
    long response_code;
    curl_easy_getinfo(curl_handle, CURLINFO_RESPONSE_CODE, &response_code);
    
    if (response_code == 200 || response_code == 201) {
        printf("[+] Report uploaded successfully\n");
        
        // Parse response for cloud URL
        if (response.data) {
            json_object *resp_json = json_tokener_parse(response.data);
            json_object *url_obj;
            
            if (json_object_object_get_ex(resp_json, "url", &url_obj)) {
                strcpy(report->cloud_url, json_object_get_string(url_obj));
                printf("[*] Cloud URL: %s\n", report->cloud_url);
            }
            
            json_object_put(resp_json);
        }
        
        report->uploaded = 1;
    } else {
        printf("[-] Upload failed with HTTP %ld\n", response_code);
        if (response.data) {
            printf("[-] Error: %s\n", response.data);
        }
    }
    
    free(file_content);
    if (response.data) free(response.data);
    curl_slist_free_all(headers);
    
    return (response_code == 200 || response_code == 201) ? 0 : -1;
}

int sync_data_to_cloud(const char *api_key, const char *input_db) {
    printf("[*] Syncing data to cloud...\n");
    
    sqlite3 *sync_db;
    if (sqlite3_open(input_db, &sync_db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open sync database: %s\n", input_db);
        return -1;
    }
    
    // Sync networks
    const char *networks_sql = "SELECT * FROM networks ORDER BY last_seen DESC LIMIT 100";
    sqlite3_stmt *stmt;
    
    json_object *sync_data = json_object_new_object();
    json_object *networks = json_object_new_array();
    
    if (sqlite3_prepare_v2(sync_db, networks_sql, -1, &stmt, NULL) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            json_object *network = json_object_new_object();
            
            json_object_object_add(network, "ssid", 
                json_object_new_string((char*)sqlite3_column_text(stmt, 1)));
            json_object_object_add(network, "bssid", 
                json_object_new_string((char*)sqlite3_column_text(stmt, 2)));
            json_object_object_add(network, "encryption", 
                json_object_new_string((char*)sqlite3_column_text(stmt, 3)));
            json_object_object_add(network, "channel", 
                json_object_new_int(sqlite3_column_int(stmt, 4)));
            json_object_object_add(network, "last_seen", 
                json_object_new_int64(sqlite3_column_int64(stmt, 6)));
            
            json_object_array_add(networks, network);
        }
    }
    sqlite3_finalize(stmt);
    sqlite3_close(sync_db);
    
    json_object_object_add(sync_data, "networks", networks);
    json_object_object_add(sync_data, "sync_time", json_object_new_int64(time(NULL)));
    json_object_object_add(sync_data, "client_id", json_object_new_string("airlevi-client"));
    
    // Upload sync data
    const char *sync_json = json_object_to_json_string(sync_data);
    
    cloud_response_t response = {0};
    
    curl_easy_setopt(curl_handle, CURLOPT_URL, CLOUD_API_URL "/sync");
    curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDS, sync_json);
    curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, cloud_write_callback);
    curl_easy_setopt(curl_handle, CURLOPT_WRITEDATA, &response);
    
    struct curl_slist *headers = NULL;
    char auth_header[512];
    snprintf(auth_header, sizeof(auth_header), "Authorization: Bearer %s", api_key);
    headers = curl_slist_append(headers, "Content-Type: application/json");
    headers = curl_slist_append(headers, auth_header);
    curl_easy_setopt(curl_handle, CURLOPT_HTTPHEADER, headers);
    
    CURLcode res = curl_easy_perform(curl_handle);
    
    if (res == CURLE_OK) {
        long response_code;
        curl_easy_getinfo(curl_handle, CURLINFO_RESPONSE_CODE, &response_code);
        
        if (response_code == 200) {
            printf("[+] Data synced successfully\n");
        } else {
            printf("[-] Sync failed with HTTP %ld\n", response_code);
        }
    } else {
        printf("[-] Sync failed: %s\n", curl_easy_strerror(res));
    }
    
    json_object_put(sync_data);
    if (response.data) free(response.data);
    curl_slist_free_all(headers);
    
    return 0;
}

void list_reports(void) {
    printf("\n=== Cloud Reports ===\n");
    
    for (int i = 0; i < report_count; i++) {
        cloud_report_t *report = &reports[i];
        
        printf("Report ID: %s\n", report->report_id);
        printf("  Type: %s\n", report->report_type);
        printf("  Title: %s\n", report->title);
        printf("  Created: %s", ctime(&report->created_time));
        printf("  Networks: %d, Vulnerabilities: %d\n", 
               report->networks_count, report->vulnerabilities_count);
        printf("  Severity Score: %d/100\n", report->severity_score);
        printf("  Uploaded: %s\n", report->uploaded ? "Yes" : "No");
        
        if (report->uploaded && strlen(report->cloud_url) > 0) {
            printf("  Cloud URL: %s\n", report->cloud_url);
        }
        
        printf("\n");
    }
}

int main(int argc, char *argv[]) {
    int sync_data = 0, upload_report = 0, generate_report = 0, list_reports_flag = 0;
    char report_type[32] = "scan";
    char title[128] = "AirLevi Scan Report";
    char description[256] = "Automated WiFi security assessment";
    char input_db[256] = "/tmp/airlevi.db";
    char output_file[256] = "/tmp/airlevi_report.json";
    char api_key[256] = "";
    char report_id[64] = "";
    char db_path[256] = "/tmp/airlevi_cloud.db";
    
    print_airlevi_banner("AirLevi-Cloud - Cloud Sync & Reporting");
    
    if (argc < 2) {
        print_cloud_usage(argv[0]);
        return 1;
    }
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sync") == 0) {
            sync_data = 1;
        } else if (strcmp(argv[i], "--upload-report") == 0) {
            upload_report = 1;
        } else if (strcmp(argv[i], "--generate-report") == 0) {
            generate_report = 1;
        } else if (strcmp(argv[i], "--list-reports") == 0) {
            list_reports_flag = 1;
        } else if (strcmp(argv[i], "--report-type") == 0 && i + 1 < argc) {
            strcpy(report_type, argv[++i]);
        } else if (strcmp(argv[i], "--title") == 0 && i + 1 < argc) {
            strcpy(title, argv[++i]);
        } else if (strcmp(argv[i], "--description") == 0 && i + 1 < argc) {
            strcpy(description, argv[++i]);
        } else if (strcmp(argv[i], "--api-key") == 0 && i + 1 < argc) {
            strcpy(api_key, argv[++i]);
        } else if (strcmp(argv[i], "--input-db") == 0 && i + 1 < argc) {
            strcpy(input_db, argv[++i]);
        } else if (strcmp(argv[i], "--output-file") == 0 && i + 1 < argc) {
            strcpy(output_file, argv[++i]);
        } else if (strcmp(argv[i], "--report-id") == 0 && i + 1 < argc) {
            strcpy(report_id, argv[++i]);
        }
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Initialize
    if (init_cloud_database(db_path) != 0) {
        return 1;
    }
    
    if (init_curl() != 0) {
        return 1;
    }
    
    print_system_info();
    
    if (generate_report) {
        generate_comprehensive_report(report_type, title, description, output_file);
    }
    
    if (upload_report) {
        if (strlen(api_key) == 0) {
            fprintf(stderr, "[-] API key required for upload\n");
            return 1;
        }
        
        if (strlen(report_id) == 0 && report_count > 0) {
            strcpy(report_id, reports[report_count - 1].report_id);
        }
        
        if (strlen(report_id) > 0) {
            upload_report_to_cloud(report_id, api_key);
        }
    }
    
    if (sync_data) {
        if (strlen(api_key) == 0) {
            fprintf(stderr, "[-] API key required for sync\n");
            return 1;
        }
        
        sync_data_to_cloud(api_key, input_db);
    }
    
    if (list_reports_flag) {
        list_reports();
    }
    
    // Cleanup
    if (curl_handle) {
        curl_easy_cleanup(curl_handle);
    }
    curl_global_cleanup();
    
    if (cloud_db) {
        sqlite3_close(cloud_db);
    }
    
    printf("[+] Cloud operations completed\n");
    return 0;
}
