#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// ============================================================================
// CONSTANT DEFINITIONS
// ============================================================================

#define MAX_LINE 256           // Maximum characters per log line
#define MAX_USERS 100          // Maximum number of unique users to track
#define MAX_IPS 100            // Maximum number of unique IP addresses to track
#define MAX_USERNAME 50        // Maximum length of username
#define MAX_IP 20              // Maximum length of IP address
#define BRUTE_FORCE_THRESHOLD 3  // Failed attempts needed to trigger brute force alert
#define UNUSUAL_HOUR_START 23  // Hour after which logins are considered unusual (11 PM)
#define UNUSUAL_HOUR_END 5     // Hour before which logins are considered unusual (5 AM)
#define MAX_FAILED_IPS 10      // Maximum number of top failed IPs to display

// ============================================================================
// DATA STRUCTURES
// ============================================================================

// Structure to store information about each user's login attempts
typedef struct {
    char username[MAX_USERNAME];  // Username string
    int failed_attempts;           // Count of failed login attempts
    int success_attempts;          // Count of successful login attempts
    int unusual_time_logins;       // Count of logins at unusual hours
    char last_ip[MAX_IP];          // Last IP address used by this user
} UserRecord;

// Structure to store information about each IP address's activity
typedef struct {
    char ip[MAX_IP];              // IP address string
    int failed_attempts;           // Count of failed login attempts from this IP
    int success_attempts;          // Count of successful login attempts from this IP
    int unique_users_targeted;     // Number of different users targeted from this IP
    char users_targeted[MAX_USERS][MAX_USERNAME];  // List of usernames targeted
} IPRecord;

// ============================================================================
// GLOBAL VARIABLES
// ============================================================================

// Overall statistics counters
int total_attempts = 0;        // Total number of login attempts processed
int total_success = 0;         // Total successful logins
int total_failed = 0;          // Total failed logins
int unusual_time_count = 0;    // Total logins at unusual hours

// Arrays to store records
UserRecord users[MAX_USERS];   // Array storing all user records
IPRecord ips[MAX_IPS];         // Array storing all IP records
int user_count = 0;            // Current number of unique users tracked
int ip_count = 0;              // Current number of unique IPs tracked

// ============================================================================
// FUNCTION PROTOTYPES
// ============================================================================

void parse_log_line(char *line, char *date, char *time_str, char *status, char *username, char *ip);
int extract_hour(char *time_str);
int find_user_index(char *username);
int find_ip_index(char *ip);
void update_user_record(char *username, int is_success, char *ip, char *time_str);
void update_ip_record(char *ip, int is_success, char *username);
void check_brute_force();
void check_suspicious_ips();
void check_unusual_time(char *time_str, char *username);
void check_distributed_attack();
void find_most_targeted_users();
void find_most_suspicious_ips();
void generate_report(FILE *report_file);
void generate_alert_file();
void print_summary();
void print_banner();
void calculate_success_rate();

// ============================================================================
// MAIN FUNCTION
// ============================================================================

int main() {
    FILE *log_file, *report_file;  // File pointers for input and output
    char line[MAX_LINE];            // Buffer to store each line from log file
    char date[15], time_str[10], status[20], username[MAX_USERNAME], ip[MAX_IP];  // Parsed fields
    char log_filename[100];         // User-provided log filename

    // Display the application banner
    print_banner();

    // Prompt user to enter the log file name
    printf("Enter log file name (e.g., log.txt): ");
    scanf("%s", log_filename);
    printf("\n");

    // Attempt to open the log file for reading
    log_file = fopen(log_filename, "r");
    if (log_file == NULL) {
        // If file doesn't exist, display error and exit
        printf("ERROR: Cannot open log file '%s'\n", log_filename);
        printf("Please ensure the file exists in the same directory.\n");
        return 1;
    }

    // Create the security report file for writing
    report_file = fopen("security_report.txt", "w");
    if (report_file == NULL) {
        // If report file cannot be created, display error and exit
        printf("ERROR: Cannot create report file.\n");
        fclose(log_file);  // Close the log file before exiting
        return 1;
    }

    printf("Reading log file...\n\n");

    // Main processing loop - read the log file line by line
    while (fgets(line, MAX_LINE, log_file) != NULL) {
        // Skip lines that are too short to contain valid data
        if (strlen(line) < 10) continue;

        // Parse the current line to extract all fields
        parse_log_line(line, date, time_str, status, username, ip);

        // Increment the total attempts counter
        total_attempts++;

        // Determine if this login attempt was successful
        int is_success = 0;
        if (strcmp(status, "LOGIN_SUCCESS") == 0) {
            total_success++;  // Increment successful login counter
            is_success = 1;
        } else if (strcmp(status, "LOGIN_FAIL") == 0) {
            total_failed++;   // Increment failed login counter
            is_success = 0;
        }

        // Update records for this user and IP address
        update_user_record(username, is_success, ip, time_str);
        update_ip_record(ip, is_success, username);

        // Check if login occurred at an unusual time
        check_unusual_time(time_str, username);
    }

    // Analysis complete - display results
    printf("Log analysis complete!\n\n");
    printf("================================================================================\n");
    printf("                            SECURITY ALERTS\n");
    printf("================================================================================\n\n");

    // Run all security checks and display alerts
    check_brute_force();        // Check for brute force attacks on user accounts
    printf("\n");
    check_suspicious_ips();     // Check for suspicious IP addresses
    printf("\n");
    check_distributed_attack(); // Check for distributed attacks (one IP, many users)
    printf("\n");
    find_most_targeted_users(); // Find users with most failed attempts
    printf("\n");
    find_most_suspicious_ips(); // Display top suspicious IPs

    // Generate the detailed text report
    generate_report(report_file);

    // Generate a separate alert file for critical issues
    generate_alert_file();

    // Display summary statistics to console
    print_summary();

    // Display success rate analysis
    calculate_success_rate();

    // Clean up - close all open files
    fclose(log_file);
    fclose(report_file);

    return 0;  // Exit successfully
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

/**
 * Displays the application banner/logo
 */
void print_banner() {
    printf("\n");
    printf("================================================================================\n");
    printf("   _____  __     __ ____   ______  _____   _     _   ___  _____  _____  _   _ \n");
    printf("  / ____| \\ \\   / /|  _ \\ |  ____||  __ \\ | |   | | /   ||_   _|/ ____|| | | |\n");
    printf(" | |       \\ \\_/ / | |_) || |__   | |__) || |   | |/ /| |  | | | |     | |_| |\n");
    printf(" | |        \\   /  |  _ < |  __|  |  _  / | |   | / /_| |  | | | |     |  _  |\n");
    printf(" | |____     | |   | |_) || |____ | | \\ \\ | |/\\| /    | |  | | | |____ | | | |\n");
    printf("  \\_____|    |_|   |____/ |______||_|  \\_\\|_/  \\__    |_|  |_|  \\_____||_| |_|\n");
    printf("                                                                                \n");
    printf("           Automated Attack Detection Using System Log Files                   \n");
    printf("                       GROUP 06 - PST 11209                                    \n");
    printf("                    Structured Programming Project                             \n");
    printf("================================================================================\n");
    printf("\n");
}

/**
 * Parse a single log line and extract all relevant fields
 * Expected format: DATE TIME STATUS user=USERNAME ip=IPADDRESS
 */
void parse_log_line(char *line, char *date, char *time_str, char *status, char *username, char *ip) {
    char temp_line[MAX_LINE];
    strcpy(temp_line, line);  // Create a copy to avoid modifying original

    // Extract date (first token separated by space)
    char *token = strtok(temp_line, " ");
    if (token != NULL) strcpy(date, token);

    // Extract time (second token)
    token = strtok(NULL, " ");
    if (token != NULL) strcpy(time_str, token);

    // Extract login status (third token - LOGIN_SUCCESS or LOGIN_FAIL)
    token = strtok(NULL, " ");
    if (token != NULL) strcpy(status, token);

    // Extract username (after "user=" prefix)
    token = strtok(NULL, " ");
    if (token != NULL) {
        sscanf(token, "user=%s", username);
    }

    // Extract IP address (after "ip=" prefix)
    token = strtok(NULL, " ");
    if (token != NULL) {
        sscanf(token, "ip=%s", ip);
    }
}

/**
 * Extract the hour component from a time string
 * Expected format: HH:MM:SS
 * Returns: Hour as integer (0-23)
 */
int extract_hour(char *time_str) {
    int hour;
    sscanf(time_str, "%d:", &hour);  // Read only the hour part before the colon
    return hour;
}

/**
 * Search for a username in the users array
 * Returns: Index if found, -1 if not found
 */
int find_user_index(char *username) {
    for (int i = 0; i < user_count; i++) {
        if (strcmp(users[i].username, username) == 0) {
            return i;  // Username found at index i
        }
    }
    return -1;  // Username not found in array
}

/**
 * Search for an IP address in the ips array
 * Returns: Index if found, -1 if not found
 */
int find_ip_index(char *ip) {
    for (int i = 0; i < ip_count; i++) {
        if (strcmp(ips[i].ip, ip) == 0) {
            return i;  // IP found at index i
        }
    }
    return -1;  // IP not found in array
}

/**
 * Update or create a user record with login attempt information
 * Tracks success/failure, unusual times, and last IP used
 */
void update_user_record(char *username, int is_success, char *ip, char *time_str) {
    int index = find_user_index(username);

    // If user doesn't exist, create a new record
    if (index == -1) {
        if (user_count < MAX_USERS) {  // Check if we have space
            strcpy(users[user_count].username, username);
            users[user_count].failed_attempts = 0;
            users[user_count].success_attempts = 0;
            users[user_count].unusual_time_logins = 0;
            index = user_count;  // Use the new slot
            user_count++;        // Increment user counter
        } else {
            return;  // Array is full, cannot add more users
        }
    }

    // Update success or failure count
    if (is_success) {
        users[index].success_attempts++;
    } else {
        users[index].failed_attempts++;
    }

    // Store the last IP address used by this user
    strcpy(users[index].last_ip, ip);

    // Check if login time was unusual and update counter
    int hour = extract_hour(time_str);
    if (hour >= UNUSUAL_HOUR_START || hour < UNUSUAL_HOUR_END) {
        users[index].unusual_time_logins++;
    }
}

/**
 * Update or create an IP record with login attempt information
 * Tracks which users were targeted from this IP
 */
void update_ip_record(char *ip, int is_success, char *username) {
    int index = find_ip_index(ip);

    // If IP doesn't exist, create a new record
    if (index == -1) {
        if (ip_count < MAX_IPS) {  // Check if we have space
            strcpy(ips[ip_count].ip, ip);
            ips[ip_count].failed_attempts = 0;
            ips[ip_count].success_attempts = 0;
            ips[ip_count].unique_users_targeted = 0;
            index = ip_count;  // Use the new slot
            ip_count++;        // Increment IP counter
        } else {
            return;  // Array is full, cannot add more IPs
        }
    }

    // Update success or failure count
    if (is_success) {
        ips[index].success_attempts++;
    } else {
        ips[index].failed_attempts++;
    }

    // Track which users this IP has targeted (for distributed attack detection)
    int user_already_tracked = 0;
    for (int i = 0; i < ips[index].unique_users_targeted; i++) {
        if (strcmp(ips[index].users_targeted[i], username) == 0) {
            user_already_tracked = 1;  // User already in the list
            break;
        }
    }

    // If this is a new user being targeted, add them to the list
    if (!user_already_tracked && ips[index].unique_users_targeted < MAX_USERS) {
        strcpy(ips[index].users_targeted[ips[index].unique_users_targeted], username);
        ips[index].unique_users_targeted++;
    }
}

// ============================================================================
// SECURITY CHECK FUNCTIONS
// ============================================================================

/**
 * Check for brute force attacks on user accounts
 * Alert when a user has multiple failed login attempts
 */
void check_brute_force() {
    int alert_count = 0;

    // Loop through all users
    for (int i = 0; i < user_count; i++) {
        // Check if failed attempts exceed threshold
        if (users[i].failed_attempts >= BRUTE_FORCE_THRESHOLD) {
            printf("ALERT: Brute force detected for user '%s' (%d failed attempts)\n",
                   users[i].username, users[i].failed_attempts);
            alert_count++;
        }
    }

    // If no alerts, display a positive message
    if (alert_count == 0) {
        printf("✓ No brute force attacks detected.\n");
    } else {
        printf("   Total users under brute force attack: %d\n", alert_count);
    }
}

/**
 * Check for suspicious IP addresses with multiple failed attempts
 */
void check_suspicious_ips() {
    int alert_count = 0;

    // Loop through all IP addresses
    for (int i = 0; i < ip_count; i++) {
        // Check if failed attempts exceed threshold
        if (ips[i].failed_attempts >= BRUTE_FORCE_THRESHOLD) {
            printf("ALERT: Suspicious IP detected: %s (%d failed attempts)\n",
                   ips[i].ip, ips[i].failed_attempts);
            alert_count++;
        }
    }

    // If no alerts, display a positive message
    if (alert_count == 0) {
        printf("✓ No suspicious IPs detected.\n");
    } else {
        printf("   Total suspicious IPs: %d\n", alert_count);
    }
}

/**
 * Check for logins at unusual hours (before 5 AM or after 11 PM)
 * These could indicate unauthorized access or compromised accounts
 */
void check_unusual_time(char *time_str, char *username) {
    int hour = extract_hour(time_str);

    // Check if hour falls in unusual range
    if (hour >= UNUSUAL_HOUR_START || hour < UNUSUAL_HOUR_END) {
        unusual_time_count++;  // Increment global counter
    }
}

/**
 * NEW FEATURE: Check for distributed attacks
 * Detects when a single IP targets multiple different user accounts
 */
void check_distributed_attack() {
    int alert_count = 0;

    printf("DISTRIBUTED ATTACK DETECTION:\n");

    // Loop through all IPs
    for (int i = 0; i < ip_count; i++) {
        // If an IP has targeted 3 or more different users, it's suspicious
        if (ips[i].unique_users_targeted >= 3) {
            printf("⚠️  ALERT: IP %s targeted %d different users (possible credential stuffing)\n",
                   ips[i].ip, ips[i].unique_users_targeted);
            alert_count++;
        }
    }

    if (alert_count == 0) {
        printf("✓ No distributed attacks detected.\n");
    }
}

/**
 * NEW FEATURE: Find and display the most targeted user accounts
 * Shows top 5 users with highest failed login attempts
 */
void find_most_targeted_users() {
    printf("MOST TARGETED USER ACCOUNTS:\n");

    // Simple bubble sort to find users with most failed attempts
    UserRecord temp;
    UserRecord sorted_users[MAX_USERS];

    // Copy users array to avoid modifying original
    for (int i = 0; i < user_count; i++) {
        sorted_users[i] = users[i];
    }

    // Sort in descending order by failed attempts
    for (int i = 0; i < user_count - 1; i++) {
        for (int j = 0; j < user_count - i - 1; j++) {
            if (sorted_users[j].failed_attempts < sorted_users[j + 1].failed_attempts) {
                temp = sorted_users[j];
                sorted_users[j] = sorted_users[j + 1];
                sorted_users[j + 1] = temp;
            }
        }
    }

    // Display top 5 (or fewer if less than 5 users)
    int display_count = user_count < 5 ? user_count : 5;
    for (int i = 0; i < display_count; i++) {
        if (sorted_users[i].failed_attempts > 0) {
            printf("   %d. User '%s': %d failed attempts\n",
                   i + 1, sorted_users[i].username, sorted_users[i].failed_attempts);
        }
    }

    if (display_count == 0 || sorted_users[0].failed_attempts == 0) {
        printf("   No failed login attempts recorded.\n");
    }
}

/**
 * NEW FEATURE: Display the most suspicious IP addresses
 * Shows top IPs by number of failed attempts
 */
void find_most_suspicious_ips() {
    printf("TOP SUSPICIOUS IP ADDRESSES:\n");

    // Simple bubble sort for IPs by failed attempts
    IPRecord temp;
    IPRecord sorted_ips[MAX_IPS];

    // Copy IPs array
    for (int i = 0; i < ip_count; i++) {
        sorted_ips[i] = ips[i];
    }

    // Sort in descending order
    for (int i = 0; i < ip_count - 1; i++) {
        for (int j = 0; j < ip_count - i - 1; j++) {
            if (sorted_ips[j].failed_attempts < sorted_ips[j + 1].failed_attempts) {
                temp = sorted_ips[j];
                sorted_ips[j] = sorted_ips[j + 1];
                sorted_ips[j + 1] = temp;
            }
        }
    }

    // Display top 5
    int display_count = ip_count < 5 ? ip_count : 5;
    for (int i = 0; i < display_count; i++) {
        if (sorted_ips[i].failed_attempts > 0) {
            printf("   %d. IP %s: %d failed attempts (targeted %d users)\n",
                   i + 1, sorted_ips[i].ip, sorted_ips[i].failed_attempts,
                   sorted_ips[i].unique_users_targeted);
        }
    }

    if (display_count == 0 || sorted_ips[0].failed_attempts == 0) {
        printf("   No failed attempts from any IP.\n");
    }
}

/**
 * NEW FEATURE: Calculate and display success rate statistics
 */
void calculate_success_rate() {
    printf("\n================================================================================\n");
    printf("                        SUCCESS RATE ANALYSIS\n");
    printf("================================================================================\n\n");

    // Overall success rate
    if (total_attempts > 0) {
        float overall_rate = (float)total_success / total_attempts * 100;
        printf("Overall login success rate: %.2f%%\n", overall_rate);
    }

    // Success rate by user
    printf("\nPer-User Success Rates:\n");
    for (int i = 0; i < user_count; i++) {
        int total = users[i].success_attempts + users[i].failed_attempts;
        if (total > 0) {
            float rate = (float)users[i].success_attempts / total * 100;
            printf("   User '%s': %.2f%% (%d/%d successful)\n",
                   users[i].username, rate, users[i].success_attempts, total);
        }
    }

    printf("\n");
}

// ============================================================================
// REPORT GENERATION FUNCTIONS
// ============================================================================

/**
 * Generate comprehensive security report to file
 */
void generate_report(FILE *report_file) {
    fprintf(report_file, "================================================================================\n");
    fprintf(report_file, "                       CYBERWATCH SECURITY REPORT\n");
    fprintf(report_file, "                         Generated: %s", ctime(&(time_t){time(NULL)}));
    fprintf(report_file, "================================================================================\n\n");

    // Section 1: Overall Statistics
    fprintf(report_file, "OVERALL STATISTICS:\n");
    fprintf(report_file, "-------------------\n");
    fprintf(report_file, "Total login attempts: %d\n", total_attempts);
    fprintf(report_file, "Successful logins: %d\n", total_success);
    fprintf(report_file, "Failed logins: %d\n", total_failed);
    fprintf(report_file, "Unusual time logins: %d\n\n", unusual_time_count);

    // Section 2: Brute Force Detection
    fprintf(report_file, "BRUTE FORCE DETECTION:\n");
    fprintf(report_file, "----------------------\n");
    int brute_found = 0;
    for (int i = 0; i < user_count; i++) {
        if (users[i].failed_attempts >= BRUTE_FORCE_THRESHOLD) {
            fprintf(report_file, "WARNING: User '%s' has %d failed login attempts\n",
                    users[i].username, users[i].failed_attempts);
            brute_found = 1;
        }
    }
    if (!brute_found) {
        fprintf(report_file, "No brute force attacks detected.\n");
    }
    fprintf(report_file, "\n");

    // Section 3: Suspicious IPs
    fprintf(report_file, "SUSPICIOUS IP ADDRESSES:\n");
    fprintf(report_file, "------------------------\n");
    int suspicious_found = 0;
    for (int i = 0; i < ip_count; i++) {
        if (ips[i].failed_attempts >= BRUTE_FORCE_THRESHOLD) {
            fprintf(report_file, "WARNING: IP '%s' has %d failed login attempts\n",
                    ips[i].ip, ips[i].failed_attempts);
            fprintf(report_file, "         Targeted %d unique users\n",
                    ips[i].unique_users_targeted);
            suspicious_found = 1;
        }
    }
    if (!suspicious_found) {
        fprintf(report_file, "No suspicious IPs detected.\n");
    }
    fprintf(report_file, "\n");

    // Section 4: Unusual Time Logins
    fprintf(report_file, "UNUSUAL TIME LOGIN ANALYSIS:\n");
    fprintf(report_file, "----------------------------\n");
    int unusual_found = 0;
    for (int i = 0; i < user_count; i++) {
        if (users[i].unusual_time_logins > 0) {
            fprintf(report_file, "User '%s' had %d login(s) outside normal hours (5AM-11PM)\n",
                    users[i].username, users[i].unusual_time_logins);
            unusual_found = 1;
        }
    }
    if (!unusual_found) {
        fprintf(report_file, "No unusual time logins detected.\n");
    }
    fprintf(report_file, "\n");

    // Section 5: Detailed User Statistics
    fprintf(report_file, "DETAILED USER STATISTICS:\n");
    fprintf(report_file, "-------------------------\n");
    for (int i = 0; i < user_count; i++) {
        fprintf(report_file, "User: %s\n", users[i].username);
        fprintf(report_file, "  Successful logins: %d\n", users[i].success_attempts);
        fprintf(report_file, "  Failed logins: %d\n", users[i].failed_attempts);
        fprintf(report_file, "  Unusual time logins: %d\n", users[i].unusual_time_logins);
        fprintf(report_file, "  Last IP used: %s\n", users[i].last_ip);
        fprintf(report_file, "\n");
    }

    // Section 6: Detailed IP Statistics
    fprintf(report_file, "DETAILED IP STATISTICS:\n");
    fprintf(report_file, "-----------------------\n");
    for (int i = 0; i < ip_count; i++) {
        fprintf(report_file, "IP Address: %s\n", ips[i].ip);
        fprintf(report_file, "  Successful logins: %d\n", ips[i].success_attempts);
        fprintf(report_file, "  Failed logins: %d\n", ips[i].failed_attempts);
        fprintf(report_file, "  Unique users targeted: %d\n", ips[i].unique_users_targeted);
        fprintf(report_file, "\n");
    }

    fprintf(report_file, "================================================================================\n");
    fprintf(report_file, "                            END OF REPORT\n");
    fprintf(report_file, "================================================================================\n");
}

/**
 * NEW FEATURE: Generate a separate alert file for critical issues only
 * This file contains only high-priority security alerts
 */
void generate_alert_file() {
    FILE *alert_file = fopen("security_alerts.txt", "w");
    if (alert_file == NULL) {
        return;  // Fail silently, not critical
    }

    fprintf(alert_file, "================================================================================\n");
    fprintf(alert_file, "                    CYBERWATCH CRITICAL SECURITY ALERTS\n");
    fprintf(alert_file, "                         Generated: %s", ctime(&(time_t){time(NULL)}));
    fprintf(alert_file, "================================================================================\n\n");

    int total_alerts = 0;

    // Alert 1: Brute force attacks
    fprintf(alert_file, "BRUTE FORCE ATTACKS:\n");
    for (int i = 0; i < user_count; i++) {
        if (users[i].failed_attempts >= BRUTE_FORCE_THRESHOLD) {
            fprintf(alert_file, "  - User '%s': %d failed attempts\n",
                    users[i].username, users[i].failed_attempts);
            total_alerts++;
        }
    }
    fprintf(alert_file, "\n");

    // Alert 2: Suspicious IPs
    fprintf(alert_file, "SUSPICIOUS IP ADDRESSES:\n");
    for (int i = 0; i < ip_count; i++) {
        if (ips[i].failed_attempts >= BRUTE_FORCE_THRESHOLD) {
            fprintf(alert_file, "  - IP %s: %d failed attempts, targeted %d users\n",
                    ips[i].ip, ips[i].failed_attempts, ips[i].unique_users_targeted);
            total_alerts++;
        }
    }
    fprintf(alert_file, "\n");

    // Alert 3: Distributed attacks
    fprintf(alert_file, "DISTRIBUTED ATTACKS:\n");
    for (int i = 0; i < ip_count; i++) {
        if (ips[i].unique_users_targeted >= 3) {
            fprintf(alert_file, "  - IP %s targeted %d different user accounts\n",
                    ips[i].ip, ips[i].unique_users_targeted);
            total_alerts++;
        }
    }
    fprintf(alert_file, "\n");

    fprintf(alert_file, "TOTAL CRITICAL ALERTS: %d\n", total_alerts);
    fprintf(alert_file, "================================================================================\n");

    fclose(alert_file);
}

/**
 * Display summary statistics to the console
 */
void print_summary() {
    printf("\n================================================================================\n");
    printf("                              SUMMARY\n");
    printf("================================================================================\n\n");
    printf("Total login attempts: %d\n", total_attempts);
    printf("Successful logins: %d\n", total_success);
    printf("Failed logins: %d\n", total_failed);
    printf("Unusual time logins: %d\n", unusual_time_count);
    printf("\nUnique users detected: %d\n", user_count);
    printf("Unique IP addresses: %d\n", ip_count);
    printf("\n================================================================================\n");
    printf("Reports saved to:\n");
    printf("  - security_report.txt (Detailed analysis)\n");
    printf("  - security_alerts.txt (Critical alerts only)\n");
    printf("================================================================================\n\n");
}
