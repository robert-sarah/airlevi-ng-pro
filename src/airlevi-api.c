#include "../include/common.h"
#include "../include/platform.h"
#include "../include/advanced.h"
#include <microhttpd.h>
#include <json-c/json.h>
#include <sqlite3.h>
#include <websocket.h>

// REST API server for remote control
#define API_PORT 8081
#define MAX_CLIENTS 100

typedef struct {
    int client_id;
    struct MHD_Connection *connection;
    time_t last_activity;
    char auth_token[128];
} api_client_t;

typedef struct {
    char command[256];
    char params[512];
    int priority;
    time_t timestamp;
    char client_id[64];
} api_command_t;

static struct MHD_Daemon *api_daemon = NULL;
static api_client_t clients[MAX_CLIENTS];
static int client_count = 0;
static api_command_t command_queue[1000];
static int queue_head = 0, queue_tail = 0;
static sqlite3 *api_db = NULL;

void print_api_usage(const char *program) {
    print_airlevi_banner("AirLevi-API - Remote Control REST API");
    printf("Usage: %s [options]\n\n", program);
    printf("Options:\n");
    printf("  --port <port>        API server port (default: 8081)\n");
    printf("  --auth-token <token> Authentication token\n");
    printf("  --ssl-cert <file>    SSL certificate file\n");
    printf("  --ssl-key <file>     SSL private key file\n");
    printf("  --daemon             Run as background daemon\n");
    printf("  --output-db <file>   Database file path\n");
    printf("\nAPI Endpoints:\n");
    printf("  GET  /api/status     Server status\n");
    printf("  GET  /api/networks   Network scan results\n");
    printf("  POST /api/scan       Start network scan\n");
    printf("  POST /api/attack     Launch attack\n");
    printf("  POST /api/crack      Start cracking\n");
    printf("  GET  /api/results    Get results\n");
    printf("  POST /api/config     Update configuration\n");
    printf("\nAuthentication:\n");
    printf("  Authorization: Bearer <token>\n");
}

int authenticate_client(struct MHD_Connection *connection) {
    const char *auth_header = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "Authorization");
    
    if (!auth_header || strncmp(auth_header, "Bearer ", 7) != 0) {
        return 0;
    }
    
    const char *token = auth_header + 7;
    // Simple token validation - in production use proper JWT
    if (strlen(token) < 32) {
        return 0;
    }
    
    return 1;
}

char* create_json_response(const char *status, const char *message, json_object *data) {
    json_object *response = json_object_new_object();
    json_object *status_obj = json_object_new_string(status);
    json_object *message_obj = json_object_new_string(message);
    
    json_object_object_add(response, "status", status_obj);
    json_object_object_add(response, "message", message_obj);
    
    if (data) {
        json_object_object_add(response, "data", data);
    }
    
    const char *json_string = json_object_to_json_string(response);
    char *result = strdup(json_string);
    json_object_put(response);
    
    return result;
}

int handle_api_status(struct MHD_Connection *connection) {
    json_object *data = json_object_new_object();
    json_object *uptime = json_object_new_int64(time(NULL) - start_time);
    json_object *clients = json_object_new_int(client_count);
    json_object *version = json_object_new_string(AIRLEVI_VERSION);
    
    json_object_object_add(data, "uptime", uptime);
    json_object_object_add(data, "connected_clients", clients);
    json_object_object_add(data, "version", version);
    
    char *response = create_json_response("success", "Server status", data);
    
    struct MHD_Response *mhd_response = MHD_create_response_from_buffer(
        strlen(response), response, MHD_RESPMEM_MUST_FREE);
    
    MHD_add_response_header(mhd_response, "Content-Type", "application/json");
    MHD_add_response_header(mhd_response, "Access-Control-Allow-Origin", "*");
    
    int ret = MHD_queue_response(connection, MHD_HTTP_OK, mhd_response);
    MHD_destroy_response(mhd_response);
    
    return ret;
}

int handle_api_networks(struct MHD_Connection *connection) {
    json_object *networks = json_object_new_array();
    
    // Query networks from database
    const char *sql = "SELECT ssid, bssid, channel, encryption, signal_strength, last_seen FROM networks ORDER BY signal_strength DESC LIMIT 50";
    sqlite3_stmt *stmt;
    
    if (sqlite3_prepare_v2(api_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            json_object *network = json_object_new_object();
            
            json_object_object_add(network, "ssid", 
                json_object_new_string((char*)sqlite3_column_text(stmt, 0)));
            json_object_object_add(network, "bssid", 
                json_object_new_string((char*)sqlite3_column_text(stmt, 1)));
            json_object_object_add(network, "channel", 
                json_object_new_int(sqlite3_column_int(stmt, 2)));
            json_object_object_add(network, "encryption", 
                json_object_new_string((char*)sqlite3_column_text(stmt, 3)));
            json_object_object_add(network, "signal_strength", 
                json_object_new_int(sqlite3_column_int(stmt, 4)));
            json_object_object_add(network, "last_seen", 
                json_object_new_int64(sqlite3_column_int64(stmt, 5)));
            
            json_object_array_add(networks, network);
        }
    }
    sqlite3_finalize(stmt);
    
    char *response = create_json_response("success", "Networks retrieved", networks);
    
    struct MHD_Response *mhd_response = MHD_create_response_from_buffer(
        strlen(response), response, MHD_RESPMEM_MUST_FREE);
    
    MHD_add_response_header(mhd_response, "Content-Type", "application/json");
    MHD_add_response_header(mhd_response, "Access-Control-Allow-Origin", "*");
    
    int ret = MHD_queue_response(connection, MHD_HTTP_OK, mhd_response);
    MHD_destroy_response(mhd_response);
    
    return ret;
}

int handle_api_scan(struct MHD_Connection *connection, const char *upload_data, size_t *upload_data_size) {
    if (*upload_data_size > 0) {
        json_object *request = json_tokener_parse(upload_data);
        json_object *interface_obj, *duration_obj, *channel_obj;
        
        if (json_object_object_get_ex(request, "interface", &interface_obj) &&
            json_object_object_get_ex(request, "duration", &duration_obj)) {
            
            const char *interface = json_object_get_string(interface_obj);
            int duration = json_object_get_int(duration_obj);
            int channel = 0;
            
            if (json_object_object_get_ex(request, "channel", &channel_obj)) {
                channel = json_object_get_int(channel_obj);
            }
            
            // Queue scan command
            api_command_t cmd;
            strcpy(cmd.command, "scan");
            snprintf(cmd.params, sizeof(cmd.params), 
                    "{\"interface\":\"%s\",\"duration\":%d,\"channel\":%d}", 
                    interface, duration, channel);
            cmd.priority = 1;
            cmd.timestamp = time(NULL);
            
            command_queue[queue_tail] = cmd;
            queue_tail = (queue_tail + 1) % 1000;
            
            char *response = create_json_response("success", "Scan started", NULL);
            
            struct MHD_Response *mhd_response = MHD_create_response_from_buffer(
                strlen(response), response, MHD_RESPMEM_MUST_FREE);
            
            MHD_add_response_header(mhd_response, "Content-Type", "application/json");
            MHD_add_response_header(mhd_response, "Access-Control-Allow-Origin", "*");
            
            int ret = MHD_queue_response(connection, MHD_HTTP_OK, mhd_response);
            MHD_destroy_response(mhd_response);
            
            json_object_put(request);
            return ret;
        }
        
        json_object_put(request);
    }
    
    char *response = create_json_response("error", "Invalid request", NULL);
    struct MHD_Response *mhd_response = MHD_create_response_from_buffer(
        strlen(response), response, MHD_RESPMEM_MUST_FREE);
    
    int ret = MHD_queue_response(connection, MHD_HTTP_BAD_REQUEST, mhd_response);
    MHD_destroy_response(mhd_response);
    
    return ret;
}

int api_request_handler(void *cls, struct MHD_Connection *connection,
                       const char *url, const char *method,
                       const char *version, const char *upload_data,
                       size_t *upload_data_size, void **con_cls) {
    
    // Authentication check
    if (!authenticate_client(connection)) {
        char *response = create_json_response("error", "Unauthorized", NULL);
        struct MHD_Response *mhd_response = MHD_create_response_from_buffer(
            strlen(response), response, MHD_RESPMEM_MUST_FREE);
        
        int ret = MHD_queue_response(connection, MHD_HTTP_UNAUTHORIZED, mhd_response);
        MHD_destroy_response(mhd_response);
        return ret;
    }
    
    // Handle CORS preflight
    if (strcmp(method, "OPTIONS") == 0) {
        struct MHD_Response *response = MHD_create_response_from_buffer(0, "", MHD_RESPMEM_PERSISTENT);
        MHD_add_response_header(response, "Access-Control-Allow-Origin", "*");
        MHD_add_response_header(response, "Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
        MHD_add_response_header(response, "Access-Control-Allow-Headers", "Content-Type, Authorization");
        
        int ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
        MHD_destroy_response(response);
        return ret;
    }
    
    // Route API endpoints
    if (strcmp(url, "/api/status") == 0 && strcmp(method, "GET") == 0) {
        return handle_api_status(connection);
    } else if (strcmp(url, "/api/networks") == 0 && strcmp(method, "GET") == 0) {
        return handle_api_networks(connection);
    } else if (strcmp(url, "/api/scan") == 0 && strcmp(method, "POST") == 0) {
        return handle_api_scan(connection, upload_data, upload_data_size);
    }
    
    // 404 Not Found
    char *response = create_json_response("error", "Endpoint not found", NULL);
    struct MHD_Response *mhd_response = MHD_create_response_from_buffer(
        strlen(response), response, MHD_RESPMEM_MUST_FREE);
    
    int ret = MHD_queue_response(connection, MHD_HTTP_NOT_FOUND, mhd_response);
    MHD_destroy_response(mhd_response);
    
    return ret;
}

void process_command_queue(void) {
    while (queue_head != queue_tail && running) {
        api_command_t *cmd = &command_queue[queue_head];
        
        printf("[*] Processing API command: %s\n", cmd->command);
        
        if (strcmp(cmd->command, "scan") == 0) {
            // Execute scan command
            char exec_cmd[512];
            snprintf(exec_cmd, sizeof(exec_cmd), 
                    "timeout 60 airodump-levi -w /tmp/api_scan wlan0mon &");
            system(exec_cmd);
        }
        
        queue_head = (queue_head + 1) % 1000;
        usleep(100000); // 100ms delay
    }
}

int init_api_database(const char *db_path) {
    if (sqlite3_open(db_path, &api_db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open API database: %s\n", sqlite3_errmsg(api_db));
        return -1;
    }
    
    const char *create_commands_sql = 
        "CREATE TABLE IF NOT EXISTS api_commands ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "command TEXT,"
        "params TEXT,"
        "client_id TEXT,"
        "timestamp INTEGER,"
        "status INTEGER,"
        "result TEXT"
        ");";
    
    const char *create_sessions_sql = 
        "CREATE TABLE IF NOT EXISTS api_sessions ("
        "session_id TEXT PRIMARY KEY,"
        "client_ip TEXT,"
        "auth_token TEXT,"
        "start_time INTEGER,"
        "last_activity INTEGER,"
        "commands_executed INTEGER"
        ");";
    
    sqlite3_exec(api_db, create_commands_sql, NULL, NULL, NULL);
    sqlite3_exec(api_db, create_sessions_sql, NULL, NULL, NULL);
    
    printf("[+] API database initialized\n");
    return 0;
}

void start_api_server(int port) {
    printf("[*] Starting REST API server on port %d\n", port);
    
    api_daemon = MHD_start_daemon(
        MHD_USE_SELECT_INTERNALLY,
        port,
        NULL, NULL,
        &api_request_handler, NULL,
        MHD_OPTION_END
    );
    
    if (!api_daemon) {
        fprintf(stderr, "[-] Failed to start API server\n");
        return;
    }
    
    printf("[+] REST API server started successfully\n");
    printf("[*] API endpoints available at http://localhost:%d/api/\n", port);
}

int main(int argc, char *argv[]) {
    int port = API_PORT;
    int daemon_mode = 0;
    char auth_token[128] = "";
    char ssl_cert[256] = "";
    char ssl_key[256] = "";
    char db_path[256] = "/tmp/airlevi_api.db";
    
    print_airlevi_banner("AirLevi-API - Remote Control REST API");
    
    if (!check_root_privileges()) {
        return 1;
    }
    
    if (argc < 2) {
        print_api_usage(argv[0]);
        return 1;
    }
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--auth-token") == 0 && i + 1 < argc) {
            strcpy(auth_token, argv[++i]);
        } else if (strcmp(argv[i], "--daemon") == 0) {
            daemon_mode = 1;
        } else if (strcmp(argv[i], "--output-db") == 0 && i + 1 < argc) {
            strcpy(db_path, argv[++i]);
        }
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Initialize database
    if (init_api_database(db_path) != 0) {
        return 1;
    }
    
    print_system_info();
    
    // Start API server
    start_api_server(port);
    
    // Main loop
    printf("[*] API server running. Press Ctrl+C to stop.\n");
    
    while (running) {
        process_command_queue();
        sleep(1);
    }
    
    // Cleanup
    if (api_daemon) {
        MHD_stop_daemon(api_daemon);
    }
    
    if (api_db) {
        sqlite3_close(api_db);
    }
    
    printf("[+] API server stopped\n");
    return 0;
}
