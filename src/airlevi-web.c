#include "../include/common.h"
#include "../include/platform.h"
#include "../include/advanced.h"
#include <microhttpd.h>
#include <json-c/json.h>
#include <sqlite3.h>
#include <pthread.h>

// Web interface for real-time monitoring and control
#define WEB_PORT 8080
#define MAX_CLIENTS 100
#define API_VERSION "v1"

static struct MHD_Daemon *web_daemon = NULL;
static sqlite3 *web_db = NULL;

void print_web_usage(const char *program) {
    print_airlevi_banner("AirLevi-Web - Real-time Web Interface");
    printf("Usage: %s [options]\n\n", program);
    printf("Options:\n");
    printf("  --port <port>        Web interface port (default: 8080)\n");
    printf("  --auth-required      Require authentication\n");
    printf("  --db-path <path>     Database path\n");
    printf("\nExamples:\n");
    printf("  %s --port 8080\n", program);
}

json_object* get_networks_json(void) {
    json_object *networks_array = json_object_new_array();
    
    const char *query = "SELECT bssid, ssid, channel, signal_strength, encryption, "
                       "vendor, first_seen, last_seen FROM networks ORDER BY last_seen DESC LIMIT 100";
    
    sqlite3_stmt *stmt;
    if (sqlite3_prepare_v2(web_db, query, -1, &stmt, NULL) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            json_object *network = json_object_new_object();
            
            json_object_object_add(network, "bssid", 
                json_object_new_string((char*)sqlite3_column_text(stmt, 0)));
            json_object_object_add(network, "ssid", 
                json_object_new_string((char*)sqlite3_column_text(stmt, 1)));
            json_object_object_add(network, "channel", 
                json_object_new_int(sqlite3_column_int(stmt, 2)));
            json_object_object_add(network, "signal", 
                json_object_new_int(sqlite3_column_int(stmt, 3)));
            json_object_object_add(network, "encryption", 
                json_object_new_string((char*)sqlite3_column_text(stmt, 4)));
            json_object_object_add(network, "vendor", 
                json_object_new_string((char*)sqlite3_column_text(stmt, 5)));
            
            json_object_array_add(networks_array, network);
        }
        sqlite3_finalize(stmt);
    }
    
    return networks_array;
}

static int answer_to_connection(void *cls, struct MHD_Connection *connection,
                               const char *url, const char *method,
                               const char *version, const char *upload_data,
                               size_t *upload_data_size, void **con_cls) {
    
    // Handle API endpoints
    if (strncmp(url, "/api/v1/networks", 16) == 0) {
        json_object *networks = get_networks_json();
        const char *json_string = json_object_to_json_string(networks);
        
        struct MHD_Response *response = MHD_create_response_from_buffer(
            strlen(json_string), (void*)json_string, MHD_RESPMEM_MUST_COPY);
        
        MHD_add_response_header(response, "Content-Type", "application/json");
        MHD_add_response_header(response, "Access-Control-Allow-Origin", "*");
        
        int ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
        MHD_destroy_response(response);
        json_object_put(networks);
        return ret;
    }
    
    // Serve main HTML interface
    const char *page = "<!DOCTYPE html><html><head><title>AirLevi-ng</title></head><body>"
                      "<h1>AirLevi-ng Web Interface</h1>"
                      "<div id='networks'></div>"
                      "<script>"
                      "setInterval(() => {"
                      "fetch('/api/v1/networks').then(r=>r.json()).then(data=>{"
                      "document.getElementById('networks').innerHTML = "
                      "data.map(n=>`<p>${n.ssid} (${n.bssid}) - ${n.encryption}</p>`).join('');"
                      "});"
                      "}, 2000);"
                      "</script></body></html>";
    
    struct MHD_Response *response = MHD_create_response_from_buffer(
        strlen(page), (void*)page, MHD_RESPMEM_PERSISTENT);
    
    int ret = MHD_queue_response(connection, MHD_HTTP_OK, response);
    MHD_destroy_response(response);
    return ret;
}

int main(int argc, char *argv[]) {
    int port = WEB_PORT;
    char db_path[256] = "/tmp/airlevi_web.db";
    
    print_airlevi_banner("AirLevi-Web - Real-time Web Interface");
    
    if (!check_root_privileges()) {
        return 1;
    }
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--db-path") == 0 && i + 1 < argc) {
            strcpy(db_path, argv[++i]);
        }
    }
    
    // Initialize database
    if (sqlite3_open(db_path, &web_db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open database: %s\n", sqlite3_errmsg(web_db));
        return 1;
    }
    
    printf("[*] Starting web interface on port %d\n", port);
    printf("[*] Database: %s\n", db_path);
    
    web_daemon = MHD_start_daemon(MHD_USE_SELECT_INTERNALLY, port, NULL, NULL,
                                  &answer_to_connection, NULL, MHD_OPTION_END);
    
    if (web_daemon == NULL) {
        fprintf(stderr, "[-] Failed to start web daemon\n");
        return 1;
    }
    
    printf("[+] Web interface started: http://localhost:%d\n", port);
    printf("[*] Press Enter to stop...\n");
    
    getchar();
    
    MHD_stop_daemon(web_daemon);
    sqlite3_close(web_db);
    
    return 0;
}
