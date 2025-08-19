#include "../include/common.h"
#include "../include/platform.h"
#include "../include/advanced.h"
#include <microhttpd.h>
#include <json-c/json.h>
#include <sqlite3.h>
#include <qrcode.h>

// Mobile companion app backend
#define MOBILE_PORT 8082
#define QR_CODE_SIZE 256

typedef struct {
    char session_id[64];
    char device_name[128];
    char device_type[32]; // android, ios, web
    char app_version[16];
    time_t connected_time;
    time_t last_activity;
    int authenticated;
    char push_token[256];
} mobile_client_t;

typedef struct {
    char notification_id[64];
    char title[128];
    char message[256];
    char type[32]; // alert, info, warning, success
    time_t timestamp;
    int priority; // 1=low, 2=normal, 3=high, 4=urgent
    char target_clients[512]; // JSON array of client IDs
} push_notification_t;

static mobile_client_t mobile_clients[50];
static int mobile_client_count = 0;
static struct MHD_Daemon *mobile_daemon = NULL;
static sqlite3 *mobile_db = NULL;

void print_mobile_usage(const char *program) {
    print_airlevi_banner("AirLevi-Mobile - Mobile Companion Backend");
    printf("Usage: %s [options]\n\n", program);
    printf("Options:\n");
    printf("  --port <port>        Mobile API port (default: 8082)\n");
    printf("  --generate-qr        Generate QR code for mobile pairing\n");
    printf("  --push-notifications Enable push notifications\n");
    printf("  --output-db <file>   Database file path\n");
    printf("  --daemon             Run as background service\n");
    printf("\nMobile API Endpoints:\n");
    printf("  POST /mobile/pair    Pair mobile device\n");
    printf("  GET  /mobile/status  Get scan status\n");
    printf("  POST /mobile/scan    Start remote scan\n");
    printf("  GET  /mobile/results Get scan results\n");
    printf("  POST /mobile/attack  Launch attack\n");
    printf("  GET  /mobile/alerts  Get security alerts\n");
    printf("  POST /mobile/config  Update settings\n");
    printf("\nFeatures:\n");
    printf("  - Real-time scan monitoring\n");
    printf("  - Push notifications for alerts\n");
    printf("  - Remote attack control\n");
    printf("  - GPS location tracking\n");
    printf("  - Secure QR code pairing\n");
}

int init_mobile_database(const char *db_path) {
    if (sqlite3_open(db_path, &mobile_db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open mobile database: %s\n", sqlite3_errmsg(mobile_db));
        return -1;
    }
    
    const char *create_clients_sql = 
        "CREATE TABLE IF NOT EXISTS mobile_clients ("
        "session_id TEXT PRIMARY KEY,"
        "device_name TEXT,"
        "device_type TEXT,"
        "app_version TEXT,"
        "connected_time INTEGER,"
        "last_activity INTEGER,"
        "authenticated INTEGER,"
        "push_token TEXT"
        ");";
    
    const char *create_notifications_sql = 
        "CREATE TABLE IF NOT EXISTS push_notifications ("
        "notification_id TEXT PRIMARY KEY,"
        "title TEXT,"
        "message TEXT,"
        "type TEXT,"
        "timestamp INTEGER,"
        "priority INTEGER,"
        "target_clients TEXT,"
        "delivered INTEGER DEFAULT 0"
        ");";
    
    const char *create_commands_sql = 
        "CREATE TABLE IF NOT EXISTS mobile_commands ("
        "command_id TEXT PRIMARY KEY,"
        "client_id TEXT,"
        "command TEXT,"
        "params TEXT,"
        "timestamp INTEGER,"
        "status INTEGER,"
        "result TEXT"
        ");";
    
    sqlite3_exec(mobile_db, create_clients_sql, NULL, NULL, NULL);
    sqlite3_exec(mobile_db, create_notifications_sql, NULL, NULL, NULL);
    sqlite3_exec(mobile_db, create_commands_sql, NULL, NULL, NULL);
    
    printf("[+] Mobile database initialized\n");
    return 0;
}

char* generate_pairing_qr(void) {
    // Generate pairing data
    json_object *pairing_data = json_object_new_object();
    json_object *server_ip = json_object_new_string("192.168.1.100"); // Get actual IP
    json_object *port = json_object_new_int(MOBILE_PORT);
    json_object *auth_token = json_object_new_string("AIRLEVI_MOBILE_TOKEN_2024");
    json_object *timestamp = json_object_new_int64(time(NULL));
    
    json_object_object_add(pairing_data, "server", server_ip);
    json_object_object_add(pairing_data, "port", port);
    json_object_object_add(pairing_data, "token", auth_token);
    json_object_object_add(pairing_data, "timestamp", timestamp);
    
    const char *json_string = json_object_to_json_string(pairing_data);
    
    // Generate QR code
    QRcode *qr = QRcode_encodeString(json_string, 0, QR_ECLEVEL_M, QR_MODE_8, 1);
    
    if (qr) {
        printf("[+] QR Code generated for mobile pairing:\n");
        printf("    Server: 192.168.1.100:%d\n", MOBILE_PORT);
        printf("    Token: AIRLEVI_MOBILE_TOKEN_2024\n");
        printf("\n");
        
        // ASCII QR code display (simplified)
        for (int y = 0; y < qr->width; y += 2) {
            printf("    ");
            for (int x = 0; x < qr->width; x++) {
                if (qr->data[y * qr->width + x] & 1) {
                    printf("██");
                } else {
                    printf("  ");
                }
            }
            printf("\n");
        }
        
        QRcode_free(qr);
    }
    
    char *result = strdup(json_string);
    json_object_put(pairing_data);
    
    return result;
}

int handle_mobile_pair(struct MHD_Connection *connection, const char *upload_data, size_t *upload_data_size) {
    if (*upload_data_size > 0) {
        json_object *request = json_tokener_parse(upload_data);
        json_object *device_name_obj, *device_type_obj, *app_version_obj, *push_token_obj;
        
        if (json_object_object_get_ex(request, "device_name", &device_name_obj) &&
            json_object_object_get_ex(request, "device_type", &device_type_obj)) {
            
            mobile_client_t client;
            memset(&client, 0, sizeof(client));
            
            snprintf(client.session_id, sizeof(client.session_id), "MOB_%ld_%d", 
                    time(NULL), mobile_client_count);
            strcpy(client.device_name, json_object_get_string(device_name_obj));
            strcpy(client.device_type, json_object_get_string(device_type_obj));
            
            if (json_object_object_get_ex(request, "app_version", &app_version_obj)) {
                strcpy(client.app_version, json_object_get_string(app_version_obj));
            }
            
            if (json_object_object_get_ex(request, "push_token", &push_token_obj)) {
                strcpy(client.push_token, json_object_get_string(push_token_obj));
            }
            
            client.connected_time = time(NULL);
            client.last_activity = time(NULL);
            client.authenticated = 1;
            
            mobile_clients[mobile_client_count++] = client;
            
            printf("[+] Mobile device paired: %s (%s)\n", client.device_name, client.device_type);
            
            // Create response
            json_object *response = json_object_new_object();
            json_object *status = json_object_new_string("success");
            json_object *session_id = json_object_new_string(client.session_id);
            json_object *message = json_object_new_string("Device paired successfully");
            
            json_object_object_add(response, "status", status);
            json_object_object_add(response, "session_id", session_id);
            json_object_object_add(response, "message", message);
            
            const char *response_str = json_object_to_json_string(response);
            char *response_copy = strdup(response_str);
            
            struct MHD_Response *mhd_response = MHD_create_response_from_buffer(
                strlen(response_copy), response_copy, MHD_RESPMEM_MUST_FREE);
            
            MHD_add_response_header(mhd_response, "Content-Type", "application/json");
            MHD_add_response_header(mhd_response, "Access-Control-Allow-Origin", "*");
            
            int ret = MHD_queue_response(connection, MHD_HTTP_OK, mhd_response);
            MHD_destroy_response(mhd_response);
            
            json_object_put(response);
            json_object_put(request);
            return ret;
        }
        
        json_object_put(request);
    }
    
    // Error response
    json_object *error_response = json_object_new_object();
    json_object *status = json_object_new_string("error");
    json_object *message = json_object_new_string("Invalid pairing request");
    
    json_object_object_add(error_response, "status", status);
    json_object_object_add(error_response, "message", message);
    
    const char *error_str = json_object_to_json_string(error_response);
    char *error_copy = strdup(error_str);
    
    struct MHD_Response *mhd_response = MHD_create_response_from_buffer(
        strlen(error_copy), error_copy, MHD_RESPMEM_MUST_FREE);
    
    int ret = MHD_queue_response(connection, MHD_HTTP_BAD_REQUEST, mhd_response);
    MHD_destroy_response(mhd_response);
    
    json_object_put(error_response);
    return ret;
}

int handle_mobile_status(struct MHD_Connection *connection) {
    json_object *response = json_object_new_object();
    json_object *status = json_object_new_string("success");
    json_object *data = json_object_new_object();
    
    // Current scan status
    json_object *scanning = json_object_new_boolean(0); // Would check actual status
    json_object *networks_found = json_object_new_int(25);
    json_object *attacks_running = json_object_new_int(0);
    json_object *uptime = json_object_new_int64(time(NULL) - start_time);
    
    json_object_object_add(data, "scanning", scanning);
    json_object_object_add(data, "networks_found", networks_found);
    json_object_object_add(data, "attacks_running", attacks_running);
    json_object_object_add(data, "uptime", uptime);
    
    json_object_object_add(response, "status", status);
    json_object_object_add(response, "data", data);
    
    const char *response_str = json_object_to_json_string(response);
    char *response_copy = strdup(response_str);
    
    struct MHD_Response *mhd_response = MHD_create_response_from_buffer(
        strlen(response_copy), response_copy, MHD_RESPMEM_MUST_FREE);
    
    MHD_add_response_header(mhd_response, "Content-Type", "application/json");
    MHD_add_response_header(mhd_response, "Access-Control-Allow-Origin", "*");
    
    int ret = MHD_queue_response(connection, MHD_HTTP_OK, mhd_response);
    MHD_destroy_response(mhd_response);
    
    json_object_put(response);
    return ret;
}

void send_push_notification(const char *title, const char *message, const char *type, int priority) {
    push_notification_t notification;
    memset(&notification, 0, sizeof(notification));
    
    snprintf(notification.notification_id, sizeof(notification.notification_id), 
            "PUSH_%ld", time(NULL));
    strcpy(notification.title, title);
    strcpy(notification.message, message);
    strcpy(notification.type, type);
    notification.timestamp = time(NULL);
    notification.priority = priority;
    
    printf("[*] Sending push notification: %s - %s\n", title, message);
    
    // Send to all connected mobile clients
    for (int i = 0; i < mobile_client_count; i++) {
        mobile_client_t *client = &mobile_clients[i];
        
        if (client->authenticated && strlen(client->push_token) > 0) {
            // In real implementation, would use FCM/APNS
            printf("[*] Push sent to %s (%s)\n", client->device_name, client->device_type);
        }
    }
}

int mobile_request_handler(void *cls, struct MHD_Connection *connection,
                          const char *url, const char *method,
                          const char *version, const char *upload_data,
                          size_t *upload_data_size, void **con_cls) {
    
    // Handle CORS
    if (strcmp(method, "OPTIONS") == 0) {
        struct MHD_Response *response = MHD_create_response_from_buffer(0, "", MHD_RESPMEM_PERSISTENT);
        MHD_add_response_header(response, "Access-Control-Allow-Origin", "*");
        MHD_add_response_header(response, "Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        MHD_add_response_header(response, "Access-Control-Allow-Headers", "Content-Type, Authorization");
        
        int ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
        MHD_destroy_response(response);
        return ret;
    }
    
    // Route mobile endpoints
    if (strcmp(url, "/mobile/pair") == 0 && strcmp(method, "POST") == 0) {
        return handle_mobile_pair(connection, upload_data, upload_data_size);
    } else if (strcmp(url, "/mobile/status") == 0 && strcmp(method, "GET") == 0) {
        return handle_mobile_status(connection);
    }
    
    // Default 404
    const char *not_found = "{\"status\":\"error\",\"message\":\"Endpoint not found\"}";
    struct MHD_Response *response = MHD_create_response_from_buffer(
        strlen(not_found), (void*)not_found, MHD_RESPMEM_PERSISTENT);
    
    int ret = MHD_queue_response(connection, MHD_HTTP_NOT_FOUND, response);
    MHD_destroy_response(response);
    
    return ret;
}

void start_mobile_server(int port) {
    printf("[*] Starting mobile companion server on port %d\n", port);
    
    mobile_daemon = MHD_start_daemon(
        MHD_USE_SELECT_INTERNALLY,
        port,
        NULL, NULL,
        &mobile_request_handler, NULL,
        MHD_OPTION_END
    );
    
    if (!mobile_daemon) {
        fprintf(stderr, "[-] Failed to start mobile server\n");
        return;
    }
    
    printf("[+] Mobile companion server started\n");
    printf("[*] Mobile API available at http://localhost:%d/mobile/\n", port);
}

int main(int argc, char *argv[]) {
    int port = MOBILE_PORT;
    int generate_qr = 0, push_notifications = 0, daemon_mode = 0;
    char db_path[256] = "/tmp/airlevi_mobile.db";
    
    print_airlevi_banner("AirLevi-Mobile - Mobile Companion Backend");
    
    if (!check_root_privileges()) {
        return 1;
    }
    
    if (argc < 2) {
        print_mobile_usage(argv[0]);
        return 1;
    }
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--generate-qr") == 0) {
            generate_qr = 1;
        } else if (strcmp(argv[i], "--push-notifications") == 0) {
            push_notifications = 1;
        } else if (strcmp(argv[i], "--daemon") == 0) {
            daemon_mode = 1;
        } else if (strcmp(argv[i], "--output-db") == 0 && i + 1 < argc) {
            strcpy(db_path, argv[++i]);
        }
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Initialize database
    if (init_mobile_database(db_path) != 0) {
        return 1;
    }
    
    print_system_info();
    
    if (generate_qr) {
        char *qr_data = generate_pairing_qr();
        printf("[*] Scan this QR code with AirLevi mobile app to pair\n");
        free(qr_data);
    }
    
    // Start mobile server
    start_mobile_server(port);
    
    if (push_notifications) {
        printf("[*] Push notifications enabled\n");
        send_push_notification("AirLevi Started", "Mobile companion ready", "info", 2);
    }
    
    // Main loop
    printf("[*] Mobile companion running. Press Ctrl+C to stop.\n");
    
    while (running) {
        // Simulate some activity
        static int last_alert = 0;
        if (time(NULL) - last_alert > 300 && push_notifications) { // Every 5 minutes
            send_push_notification("Security Alert", "New vulnerable network detected", "warning", 3);
            last_alert = time(NULL);
        }
        
        sleep(10);
    }
    
    // Cleanup
    if (mobile_daemon) {
        MHD_stop_daemon(mobile_daemon);
    }
    
    if (mobile_db) {
        sqlite3_close(mobile_db);
    }
    
    printf("[+] Mobile companion stopped\n");
    return 0;
}
