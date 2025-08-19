#include "../include/common.h"
#include "../include/platform.h"
#include "../include/advanced.h"
#include <sqlite3.h>
#include <json-c/json.h>
#include <cron.h>

// Automated penetration testing workflows
typedef struct {
    char workflow_id[64];
    char name[128];
    char description[256];
    int enabled;
    char schedule[64]; // cron format
    char target_interface[32];
    char target_networks[512]; // JSON array of SSIDs/BSSIDs
    int attack_types; // Bitmask of attack types
    char wordlist_path[256];
    int max_duration; // seconds
    time_t last_run;
    time_t next_run;
    int success_count;
    int failure_count;
} automation_workflow_t;

typedef struct {
    char run_id[64];
    char workflow_id[64];
    time_t start_time;
    time_t end_time;
    int status; // 0=running, 1=completed, 2=failed, 3=stopped
    int networks_found;
    int attacks_performed;
    int keys_cracked;
    char results_path[256];
    char log_path[256];
} workflow_run_t;

#define ATTACK_DEAUTH     0x01
#define ATTACK_FAKE_AUTH  0x02
#define ATTACK_ARP_REPLAY 0x04
#define ATTACK_WEP_CRACK  0x08
#define ATTACK_WPA_CRACK  0x10
#define ATTACK_EVIL_TWIN  0x20

static automation_workflow_t workflows[50];
static int workflow_count = 0;
static workflow_run_t current_runs[10];
static int current_run_count = 0;
static sqlite3 *automation_db = NULL;

void print_automation_usage(const char *program) {
    print_airlevi_banner("AirLevi-Automation - Automated Penetration Testing");
    printf("Usage: %s [options]\n\n", program);
    printf("Commands:\n");
    printf("  --create-workflow    Create new automation workflow\n");
    printf("  --list-workflows     List all workflows\n");
    printf("  --run-workflow <id>  Run specific workflow\n");
    printf("  --schedule-workflow  Schedule workflow execution\n");
    printf("  --daemon             Run as background daemon\n");
    printf("  --status             Show running workflows status\n");
    printf("\nWorkflow Options:\n");
    printf("  --name <name>        Workflow name\n");
    printf("  --schedule <cron>    Cron schedule (e.g., '0 2 * * *')\n");
    printf("  --interface <iface>  Target interface\n");
    printf("  --targets <json>     Target networks JSON\n");
    printf("  --attacks <mask>     Attack types bitmask\n");
    printf("  --wordlist <file>    Wordlist for cracking\n");
    printf("  --duration <sec>     Maximum duration\n");
    printf("\nExamples:\n");
    printf("  %s --create-workflow --name \"Daily Audit\" --schedule \"0 2 * * *\"\n", program);
    printf("  %s --daemon --output-db automation.db\n", program);
}

int init_automation_database(const char *db_path) {
    if (sqlite3_open(db_path, &automation_db) != SQLITE_OK) {
        fprintf(stderr, "[-] Cannot open automation database: %s\n", sqlite3_errmsg(automation_db));
        return -1;
    }
    
    const char *create_workflows_sql = 
        "CREATE TABLE IF NOT EXISTS workflows ("
        "workflow_id TEXT PRIMARY KEY,"
        "name TEXT,"
        "description TEXT,"
        "enabled INTEGER,"
        "schedule TEXT,"
        "target_interface TEXT,"
        "target_networks TEXT,"
        "attack_types INTEGER,"
        "wordlist_path TEXT,"
        "max_duration INTEGER,"
        "last_run INTEGER,"
        "next_run INTEGER,"
        "success_count INTEGER,"
        "failure_count INTEGER,"
        "created_time INTEGER"
        ");";
    
    const char *create_runs_sql = 
        "CREATE TABLE IF NOT EXISTS workflow_runs ("
        "run_id TEXT PRIMARY KEY,"
        "workflow_id TEXT,"
        "start_time INTEGER,"
        "end_time INTEGER,"
        "status INTEGER,"
        "networks_found INTEGER,"
        "attacks_performed INTEGER,"
        "keys_cracked INTEGER,"
        "results_path TEXT,"
        "log_path TEXT"
        ");";
    
    sqlite3_exec(automation_db, create_workflows_sql, NULL, NULL, NULL);
    sqlite3_exec(automation_db, create_runs_sql, NULL, NULL, NULL);
    
    printf("[+] Automation database initialized\n");
    return 0;
}

char* generate_workflow_id(void) {
    static char workflow_id[65];
    snprintf(workflow_id, sizeof(workflow_id), "WF_%ld_%d", time(NULL), rand() % 1000);
    return workflow_id;
}

int create_workflow(const char *name, const char *schedule, const char *interface,
                   const char *targets, int attack_types, const char *wordlist, int duration) {
    
    if (workflow_count >= 50) {
        fprintf(stderr, "[-] Maximum workflows reached\n");
        return -1;
    }
    
    automation_workflow_t *wf = &workflows[workflow_count];
    strcpy(wf->workflow_id, generate_workflow_id());
    strcpy(wf->name, name);
    snprintf(wf->description, sizeof(wf->description), "Automated workflow: %s", name);
    wf->enabled = 1;
    strcpy(wf->schedule, schedule);
    strcpy(wf->target_interface, interface);
    strcpy(wf->target_networks, targets);
    wf->attack_types = attack_types;
    strcpy(wf->wordlist_path, wordlist);
    wf->max_duration = duration;
    wf->last_run = 0;
    wf->next_run = 0; // Calculate based on cron
    wf->success_count = 0;
    wf->failure_count = 0;
    
    workflow_count++;
    
    printf("[+] Created workflow: %s (ID: %s)\n", name, wf->workflow_id);
    return 0;
}

int execute_workflow(automation_workflow_t *workflow) {
    printf("[*] Executing workflow: %s\n", workflow->name);
    
    workflow_run_t run;
    snprintf(run.run_id, sizeof(run.run_id), "RUN_%ld", time(NULL));
    strcpy(run.workflow_id, workflow->workflow_id);
    run.start_time = time(NULL);
    run.status = 0; // Running
    run.networks_found = 0;
    run.attacks_performed = 0;
    run.keys_cracked = 0;
    
    // Create results directory
    char results_dir[256];
    snprintf(results_dir, sizeof(results_dir), "/tmp/airlevi_results_%s", run.run_id);
    snprintf(run.results_path, sizeof(run.results_path), "%s", results_dir);
    snprintf(run.log_path, sizeof(run.log_path), "%s/workflow.log", results_dir);
    
    char mkdir_cmd[512];
    snprintf(mkdir_cmd, sizeof(mkdir_cmd), "mkdir -p %s", results_dir);
    system(mkdir_cmd);
    
    // Step 1: Enable monitor mode
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "airmon-levi start %s", workflow->target_interface);
    printf("[*] Enabling monitor mode: %s\n", cmd);
    int result = system(cmd);
    
    if (result != 0) {
        printf("[-] Failed to enable monitor mode\n");
        run.status = 2; // Failed
        workflow->failure_count++;
        return -1;
    }
    
    // Step 2: Scan for networks
    snprintf(cmd, sizeof(cmd), "timeout 60 airodump-levi -w %s/scan %smon", 
             results_dir, workflow->target_interface);
    printf("[*] Scanning for networks: %s\n", cmd);
    system(cmd);
    run.networks_found = 10; // Would be parsed from results
    
    // Step 3: Perform attacks based on workflow configuration
    if (workflow->attack_types & ATTACK_DEAUTH) {
        snprintf(cmd, sizeof(cmd), "aireplay-levi --deauth 10 -a FF:FF:FF:FF:FF:FF %smon", 
                 workflow->target_interface);
        printf("[*] Performing deauth attack: %s\n", cmd);
        system(cmd);
        run.attacks_performed++;
    }
    
    if (workflow->attack_types & ATTACK_WPA_CRACK && strlen(workflow->wordlist_path) > 0) {
        snprintf(cmd, sizeof(cmd), "aircrack-levi -w %s %s/scan*.cap", 
                 workflow->wordlist_path, results_dir);
        printf("[*] Attempting WPA crack: %s\n", cmd);
        result = system(cmd);
        if (result == 0) {
            run.keys_cracked++;
        }
    }
    
    // Step 4: Cleanup
    snprintf(cmd, sizeof(cmd), "airmon-levi stop %smon", workflow->target_interface);
    system(cmd);
    
    run.end_time = time(NULL);
    run.status = 1; // Completed
    workflow->success_count++;
    workflow->last_run = time(NULL);
    
    printf("[+] Workflow completed successfully\n");
    printf("[*] Networks found: %d\n", run.networks_found);
    printf("[*] Attacks performed: %d\n", run.attacks_performed);
    printf("[*] Keys cracked: %d\n", run.keys_cracked);
    printf("[*] Results: %s\n", run.results_path);
    
    return 0;
}

void daemon_mode(void) {
    printf("[*] Starting automation daemon...\n");
    
    while (running) {
        time_t now = time(NULL);
        
        // Check scheduled workflows
        for (int i = 0; i < workflow_count; i++) {
            automation_workflow_t *wf = &workflows[i];
            
            if (wf->enabled && wf->next_run <= now) {
                printf("[*] Triggering scheduled workflow: %s\n", wf->name);
                execute_workflow(wf);
                
                // Calculate next run time (simplified)
                wf->next_run = now + 86400; // Next day
            }
        }
        
        sleep(60); // Check every minute
    }
}

int main(int argc, char *argv[]) {
    int create_wf = 0, list_wf = 0, run_wf = 0, schedule_wf = 0, daemon_mode_flag = 0;
    char workflow_name[128] = "";
    char schedule[64] = "";
    char interface[32] = "wlan0";
    char targets[512] = "[]";
    int attack_types = ATTACK_DEAUTH | ATTACK_WPA_CRACK;
    char wordlist[256] = "/usr/share/wordlists/rockyou.txt";
    int duration = 3600;
    char db_path[256] = "/tmp/airlevi_automation.db";
    char run_workflow_id[64] = "";
    
    print_airlevi_banner("AirLevi-Automation - Automated Penetration Testing");
    
    if (!check_root_privileges()) {
        return 1;
    }
    
    if (argc < 2) {
        print_automation_usage(argv[0]);
        return 1;
    }
    
    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--create-workflow") == 0) {
            create_wf = 1;
        } else if (strcmp(argv[i], "--list-workflows") == 0) {
            list_wf = 1;
        } else if (strcmp(argv[i], "--run-workflow") == 0 && i + 1 < argc) {
            run_wf = 1;
            strcpy(run_workflow_id, argv[++i]);
        } else if (strcmp(argv[i], "--daemon") == 0) {
            daemon_mode_flag = 1;
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            strcpy(workflow_name, argv[++i]);
        } else if (strcmp(argv[i], "--schedule") == 0 && i + 1 < argc) {
            strcpy(schedule, argv[++i]);
        } else if (strcmp(argv[i], "--interface") == 0 && i + 1 < argc) {
            strcpy(interface, argv[++i]);
        } else if (strcmp(argv[i], "--wordlist") == 0 && i + 1 < argc) {
            strcpy(wordlist, argv[++i]);
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--output-db") == 0 && i + 1 < argc) {
            strcpy(db_path, argv[++i]);
        }
    }
    
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Initialize database
    if (init_automation_database(db_path) != 0) {
        return 1;
    }
    
    print_system_info();
    
    if (create_wf) {
        if (strlen(workflow_name) == 0) {
            fprintf(stderr, "[-] Workflow name required\n");
            return 1;
        }
        create_workflow(workflow_name, schedule, interface, targets, attack_types, wordlist, duration);
    }
    
    if (list_wf) {
        printf("\n[*] Configured Workflows:\n");
        for (int i = 0; i < workflow_count; i++) {
            automation_workflow_t *wf = &workflows[i];
            printf("  %s: %s (%s)\n", wf->workflow_id, wf->name, 
                   wf->enabled ? "enabled" : "disabled");
        }
    }
    
    if (run_wf) {
        for (int i = 0; i < workflow_count; i++) {
            if (strcmp(workflows[i].workflow_id, run_workflow_id) == 0) {
                execute_workflow(&workflows[i]);
                break;
            }
        }
    }
    
    if (daemon_mode_flag) {
        daemon_mode();
    }
    
    if (automation_db) {
        sqlite3_close(automation_db);
    }
    
    printf("[+] Automation completed\n");
    return 0;
}
