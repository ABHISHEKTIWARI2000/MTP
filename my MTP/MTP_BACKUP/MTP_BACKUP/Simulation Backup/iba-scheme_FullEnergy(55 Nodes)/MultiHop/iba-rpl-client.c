/* iba-node.c */
#include "contiki.h"
#include "net/routing/routing.h"
#include "net/netstack.h"
#include "net/ipv6/simple-udp.h"
#include "net/ipv6/uip.h"
#include "net/ipv6/uip-ds6.h"
#include "net/routing/rpl-lite/rpl.h" // Include RPL for network functions
#include "sys/etimer.h"
#include "os/sys/log.h"
#include "coap-engine.h"
#include "coap-blocking-api.h"
#include "sys/node-id.h"
#include "net/ipv6/uiplib.h" // For uiplib_ipaddr_snprint
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include "sys/energest.h"

#include "lib/random.h"
#include "sha256.h"

#define LOG_MODULE "IBA-Node"
#define LOG_LEVEL LOG_LEVEL_INFO

#define REGISTRATION_URI "iba/register"
#define AUTHENTICATION_URI "iba/auth"
// ACK_URI is not used by client sending requests, only for resource definition
// #define ACK_URI "iba/ack" // This resource is not strictly needed for the client part of IBA logic
#define MAX_IR_ENTRIES 10
#define AUTH_TIMEOUT 10
#define MAX_TRIES 3
#define WINDOW_SIZE 3
#define TIMESTAMP_DELTA 30

#ifndef UIP_NTOHL
#define UIP_NTOHL(x) (((x) << 24) | (((x) << 8) & 0x00ff0000) | \
                      (((x) >> 8) & 0x0000ff00) | ((x) >> 24))
#endif

/* MODIFICATION: Interaction Record stores PIDs for source/dest */
typedef struct
{
    uint32_t timestamp;     /* T */
    uint8_t source_pid[16]; /* S - Source PID */
    uint8_t dest_pid[16];   /* D - Destination PID */
    uint16_t object;        /* F - Interaction object */
    uint8_t operation;      /* O - Operation type */
    uint8_t metadata[8];    /* M - Additional metadata */
} interaction_record_t;

typedef struct
{
    uint8_t pid[16];      /* My current temporary identity (PID_s for initiator, PID_d for responder) */
    uint8_t peer_pid[16]; /* Peer's temporary identity (PID_d for initiator, PID_s for responder) - filled after registration */
    uint8_t secret[16];   /* Secret f (shared with the specific peer) */
    uint8_t is_registered_with_peer;
    uip_ipaddr_t peer_ipaddr; /* Store peer's global IP after discovery */
    uint8_t peer_ip_known;
} registration_info_t;

#define AUTH_IDLE 0
#define AUTH_REGISTRATION_SENT 1
#define AUTH_REGISTRATION_DONE 2
#define AUTH_STEP_1_SENT 3
#define AUTH_STEP_2_RECEIVED 4
#define AUTH_STEP_3_SENT 5
#define AUTH_COMPLETE 6

#define PLATFORM_VOLTAGE (3.0f)
#define PLATFORM_CURRENT_CPU (0.0018f)      // Amperes (1.8 mA)
#define PLATFORM_CURRENT_LPM (0.00002f)     // Amperes (0.02 mA / 20 uA)
#define PLATFORM_CURRENT_RADIO_TX (0.0174f) // Amperes (17.4 mA)
#define PLATFORM_CURRENT_RADIO_RX (0.0188f) // Amperes (18.8 mA)

// Critical: RTIMER_ARCH_SECOND is usually the most accurate for Energest ticks.
// If not defined by your platform, RTIMER_SECOND is often the fallback.
// Ensure this reflects the actual frequency of your Rtimer.
#ifndef RTIMER_ARCH_SECOND
#warning "RTIMER_ARCH_SECOND not defined, using RTIMER_SECOND as fallback for Energest ticks. Verify!"
#define RTIMER_ARCH_SECOND RTIMER_SECOND
#endif

// Define these based on RTIMER_ARCH_SECOND for consistency.
#define MY_ENERGEST_CPU_LPM_TICKS_PER_SECOND ((float)RTIMER_ARCH_SECOND)
#define MY_ENERGEST_RADIO_TICKS_PER_SECOND ((float)RTIMER_ARCH_SECOND)

static struct etimer state_timer;
static struct etimer debug_timer;
static interaction_record_t ir_database[MAX_IR_ENTRIES];
static int ir_count = 0;
static registration_info_t reg_info; // One per peer, for this example, we assume one peer
static uint8_t session_key[32];
static coap_endpoint_t peer_ep; // Dynamically configured
static char node_name_str[16];  // Renamed from node_name to avoid conflict
// static char peer_name[16]; // Less relevant with dynamic peers
// static char peer_uri[64]; // Will be constructed
static uint8_t is_initiator = 0;
static uint8_t auth_state = AUTH_IDLE;
static uint8_t auth_retry_count = 0;
static uint8_t should_restart_auth = 0;
static uint16_t my_peer_node_id = 0;

static uint32_t stored_c0;
static uint32_t stored_t2;
static uint32_t stored_c_indices[WINDOW_SIZE];
static uint8_t step2_payload[4 + 32 + WINDOW_SIZE * 4];
static int step2_payload_len = 0;
static coap_message_t coap_req[1]; // Renamed from request
static uint8_t step3_payload_buffer[sizeof(uint32_t) + 32];

static uint8_t has_completed_one_successful_auth = 0; // Add this globally
static uint8_t responder_has_serviced_one_auth = 0;   // Add globally for responder

static void generate_temporary_id(uint8_t *pid_arg); // Renamed parameter
static void hash_data(const uint8_t *data, size_t data_len, uint8_t *output);
static void add_interaction_record(interaction_record_t record);
static interaction_record_t get_ir_by_index(int idx);
static uint32_t get_timestamp(void);
// static void set_static_ipv6_address(void); // REMOVE
static void setup_peer_endpoint_dynamic(void); // MODIFIED
static void prepare_registration_request(void);
static void prepare_authentication_step1(void);
static void prepare_authentication_step3(void);
static void process_authentication_step2(void);
static void create_consistent_interaction_records_dynamic(uint8_t *my_pid_for_ir, uint8_t *peer_pid_for_ir); // MODIFIED

static void print_interaction_records(void);
static void print_network_status(void); // Keep this, useful for RPL
// static void dump_ir_dynamic(interaction_record_t *ir, const char *label); // MODIFIED

// static clock_time_t auth_start_wall_time;
// static rtimer_clock_t energest_start_cpu, energest_start_transmit, energest_start_listen;
static rtimer_clock_t iba_auth_phase_start_rtimer_val;
static uint32_t iba_energest_cpu_start_val;
static uint32_t iba_energest_lpm_start_val;
static uint32_t iba_energest_transmit_start_val;
static uint32_t iba_energest_listen_start_val;
static uint8_t initiator_measurement_active = 0;
static uint8_t responder_measurement_active = 0;

static rtimer_clock_t fs_iba_scheme_start_rtimer_val;
static uint32_t fs_iba_energest_cpu_start_val;
static uint32_t fs_iba_energest_lpm_start_val;
static uint32_t fs_iba_energest_transmit_start_val;
static uint32_t fs_iba_energest_listen_start_val;
static uint8_t fs_iba_measurement_active = 0;

// Flag to indicate if authentication measurement is active
static uint8_t auth_measurement_active = 0;

static void res_registration_handler(coap_message_t *request_msg, coap_message_t *response,
                                     uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void res_authentication_handler(coap_message_t *request_msg, coap_message_t *response,
                                       uint8_t *buffer, uint16_t preferred_size, int32_t *offset);

static void client_registration_handler(coap_message_t *response);
static void client_authentication_step2_handler(coap_message_t *response);
static void client_authentication_step3_handler(coap_message_t *response);

// static void print_performance_metrics(const char *role_label, clock_time_t wall_duration_ticks,
//                                       rtimer_clock_t cpu_time_ticks,
//                                       rtimer_clock_t tx_time_ticks,
//                                       rtimer_clock_t rx_time_ticks)
// {
//     unsigned long wall_duration_ms = (unsigned long)wall_duration_ticks * 1000 / CLOCK_SECOND;
//     unsigned long cpu_active_ms = (unsigned long)cpu_time_ticks * 1000 / RTIMER_SECOND;
//     LOG_INFO("-----------------------------------------------------\n");
//     LOG_INFO("IBA Performance Metrics for: %s\n", role_label);
//     LOG_INFO("-----------------------------------------------------\n");
//     LOG_INFO("Total Authentication Wall-Clock Time: %lu ms\n", wall_duration_ms);
//     LOG_INFO("CPU Active Time: %lu ms\n", cpu_active_ms);
//     LOG_INFO("-----------------------------------------------------\n");
// }

static void dump_hex(const uint8_t *data, size_t len, const char *prefix)
{
    int i;
    char buffer[128]; // Increased buffer size
    int pos = 0;

    // Ensure prefix is not null
    if (!prefix)
        prefix = "";

    pos += snprintf(buffer, sizeof(buffer), "%s: ", prefix);

    for (i = 0; i < len && pos < (int)sizeof(buffer) - 3; i++)
    { // -3 for "xx\0"
        pos += snprintf(buffer + pos, sizeof(buffer) - pos, "%02x", data[i]);
    }
    LOG_INFO_("%s\n", buffer); // Print in one go
}

/* MODIFIED: Print detailed info about an interaction record with PIDs */
// static void dump_ir_dynamic(interaction_record_t *ir, const char *label)
// {
//     LOG_INFO("%s: T=%lu, O=%u, OP=%u", label,
//              (unsigned long)ir->timestamp, ir->object, ir->operation);
//     dump_hex(ir->source_pid, 16, "  SourcePID");
//     dump_hex(ir->dest_pid, 16, "  DestPID");
//     dump_hex(ir->metadata, 8, "  Metadata");
// }

static void start_auth_measurements(void) // Renamed to avoid conflict if used in same project
{
    if (auth_measurement_active)
    {
        LOG_WARN("IBA: Auth measurement already active. Not restarting.\n");
        return;
    }
    LOG_INFO("IBA: MA Phase Measurement START (Node %u)\n", node_id);
    energest_flush();
    iba_auth_phase_start_rtimer_val = RTIMER_NOW();
    iba_energest_cpu_start_val = energest_type_time(ENERGEST_TYPE_CPU);
    iba_energest_lpm_start_val = energest_type_time(ENERGEST_TYPE_LPM);
    iba_energest_transmit_start_val = energest_type_time(ENERGEST_TYPE_TRANSMIT);
    iba_energest_listen_start_val = energest_type_time(ENERGEST_TYPE_LISTEN);
    auth_measurement_active = 1;
}

static void start_full_iba_scheme_measurements(void)
{
    if (fs_iba_measurement_active)
    {
        LOG_WARN("FullIBA: Measurement already active. Not restarting.\n");
        return;
    }
    LOG_INFO("FullIBA: OVERALL SCHEME MEASUREMENT START (Node %u)\n", node_id);
    energest_flush(); // Update energest counters before reading
    fs_iba_scheme_start_rtimer_val = RTIMER_NOW();
    fs_iba_energest_cpu_start_val = energest_type_time(ENERGEST_TYPE_CPU);
    fs_iba_energest_lpm_start_val = energest_type_time(ENERGEST_TYPE_LPM);
    fs_iba_energest_transmit_start_val = energest_type_time(ENERGEST_TYPE_TRANSMIT);
    fs_iba_energest_listen_start_val = energest_type_time(ENERGEST_TYPE_LISTEN);
    fs_iba_measurement_active = 1;
}

static void stop_and_print_auth_measurements(const char *role_label) // Renamed
{
    if (!auth_measurement_active)
    {
        LOG_WARN("IBA: Auth measurement was not active. Cannot stop.\n");
        return;
    }

    rtimer_clock_t auth_phase_end_rtimer = RTIMER_NOW();
    energest_flush();

    rtimer_clock_t rtimer_duration_ticks = auth_phase_end_rtimer - iba_auth_phase_start_rtimer_val;
    uint32_t cpu_duration_ticks = energest_type_time(ENERGEST_TYPE_CPU) - iba_energest_cpu_start_val;
    uint32_t lpm_duration_ticks = energest_type_time(ENERGEST_TYPE_LPM) - iba_energest_lpm_start_val;
    uint32_t transmit_duration_ticks = energest_type_time(ENERGEST_TYPE_TRANSMIT) - iba_energest_transmit_start_val;
    uint32_t listen_duration_ticks = energest_type_time(ENERGEST_TYPE_LISTEN) - iba_energest_listen_start_val;

    float time_cpu_sec = (float)cpu_duration_ticks / MY_ENERGEST_CPU_LPM_TICKS_PER_SECOND;
    float time_lpm_sec = (float)lpm_duration_ticks / MY_ENERGEST_CPU_LPM_TICKS_PER_SECOND;
    float time_transmit_sec = (float)transmit_duration_ticks / MY_ENERGEST_RADIO_TICKS_PER_SECOND;
    float time_listen_sec = (float)listen_duration_ticks / MY_ENERGEST_RADIO_TICKS_PER_SECOND;

    double energy_cpu_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_CPU * time_cpu_sec;
    double energy_lpm_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_LPM * time_lpm_sec;
    double energy_transmit_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_RADIO_TX * time_transmit_sec;
    double energy_listen_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_RADIO_RX * time_listen_sec;
    double total_energy_J = energy_cpu_J + energy_lpm_J + energy_transmit_J + energy_listen_J;

    char buf[64]; // For float to string conversion for LOG_INFO

    LOG_INFO("----------------------------------------------------------\n");
    LOG_INFO("IBA MUTUAL AUTHENTICATION PHASE - ENERGY METRICS\n");
    LOG_INFO("Role: %s, Node ID: %u\n", role_label, node_id);
    // You might want to log the peer ID here if available, e.g., reg_info.peer_node_id
    LOG_INFO("----------------------------------------------------------\n");
    LOG_INFO("  Total MA Phase Duration (RTimer): %lu ticks (~%lu us)\n",
             (unsigned long)rtimer_duration_ticks,
             (unsigned long)((uint64_t)rtimer_duration_ticks * 1000000 / RTIMER_ARCH_SECOND));

    LOG_INFO("  Time CPU: %lu ms, LPM: %lu ms, TX: %lu ms, RX: %lu ms\n",
             (unsigned long)(time_cpu_sec * 1000.0f),
             (unsigned long)(time_lpm_sec * 1000.0f),
             (unsigned long)(time_transmit_sec * 1000.0f),
             (unsigned long)(time_listen_sec * 1000.0f));

    snprintf(buf, sizeof(buf), "%.3f", energy_cpu_J * 1000.0);
    LOG_INFO("  Energy CPU: %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_lpm_J * 1000.0);
    LOG_INFO("  Energy LPM: %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_transmit_J * 1000.0);
    LOG_INFO("  Energy TX:  %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_listen_J * 1000.0);
    LOG_INFO("  Energy RX:  %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", total_energy_J * 1000.0);
    LOG_INFO("  Total Energy Consumed: %s mJ\n", buf);
    LOG_INFO("----------------------------------------------------------\n");

    auth_measurement_active = 0;
}

/*---------------------------------------------------------------------------*/
/* Helper function to stop and print measurements for the full IBA scheme */
static void stop_and_print_full_iba_scheme_measurements(const char *reason_for_stop)
{
    if (!fs_iba_measurement_active)
    {
        LOG_WARN("FullIBA: Measurement was not active. Cannot stop.\n");
        return;
    }

    rtimer_clock_t scheme_end_rtimer = RTIMER_NOW();
    energest_flush(); // Update energest counters before reading

    rtimer_clock_t rtimer_duration_ticks = scheme_end_rtimer - fs_iba_scheme_start_rtimer_val;
    uint32_t cpu_duration_ticks = energest_type_time(ENERGEST_TYPE_CPU) - fs_iba_energest_cpu_start_val;
    uint32_t lpm_duration_ticks = energest_type_time(ENERGEST_TYPE_LPM) - fs_iba_energest_lpm_start_val;
    uint32_t transmit_duration_ticks = energest_type_time(ENERGEST_TYPE_TRANSMIT) - fs_iba_energest_transmit_start_val;
    uint32_t listen_duration_ticks = energest_type_time(ENERGEST_TYPE_LISTEN) - fs_iba_energest_listen_start_val;

    // Convert durations from ticks to seconds
    float time_cpu_sec = (float)cpu_duration_ticks / MY_ENERGEST_CPU_LPM_TICKS_PER_SECOND;
    float time_lpm_sec = (float)lpm_duration_ticks / MY_ENERGEST_CPU_LPM_TICKS_PER_SECOND;
    float time_transmit_sec = (float)transmit_duration_ticks / MY_ENERGEST_RADIO_TICKS_PER_SECOND;
    float time_listen_sec = (float)listen_duration_ticks / MY_ENERGEST_RADIO_TICKS_PER_SECOND;

    // Calculate energy consumption for each state
    double energy_cpu_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_CPU * time_cpu_sec;
    double energy_lpm_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_LPM * time_lpm_sec;
    double energy_transmit_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_RADIO_TX * time_transmit_sec;
    double energy_listen_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_RADIO_RX * time_listen_sec;
    double total_energy_J = energy_cpu_J + energy_lpm_J + energy_transmit_J + energy_listen_J;

    char buf[64]; // Buffer for float to string conversion

    LOG_INFO("----------------------------------------------------------\n");
    LOG_INFO("FULL IBA SCHEME (Registration + Auth) - ENERGY METRICS\n");
    LOG_INFO("Node ID: %u, Role: %s, Stopped because: %s\n",
             node_id, is_initiator ? "Initiator" : "Responder", reason_for_stop);
    LOG_INFO("----------------------------------------------------------\n");
    LOG_INFO("  Total Scheme Duration (RTimer): %lu ticks (~%lu us)\n",
             (unsigned long)rtimer_duration_ticks,
             (unsigned long)((uint64_t)rtimer_duration_ticks * 1000000 / RTIMER_ARCH_SECOND));

    LOG_INFO("  Full Time CPU: %lu ms, LPM: %lu ms, TX: %lu ms, RX: %lu ms\n",
             (unsigned long)(time_cpu_sec * 1000.0f),
             (unsigned long)(time_lpm_sec * 1000.0f),
             (unsigned long)(time_transmit_sec * 1000.0f),
             (unsigned long)(time_listen_sec * 1000.0f));

    snprintf(buf, sizeof(buf), "%.3f", energy_cpu_J * 1000.0);
    LOG_INFO("  Energy CPU: %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_lpm_J * 1000.0);
    LOG_INFO("  Energy LPM: %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_transmit_J * 1000.0);
    LOG_INFO("  Energy TX:  %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_listen_J * 1000.0);
    LOG_INFO("  Energy RX:  %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", total_energy_J * 1000.0);
    LOG_INFO("  Full Total Energy Consumed: %s mJ\n", buf); // Matched your previous log output style
    LOG_INFO("----------------------------------------------------------\n");

    fs_iba_measurement_active = 0; // Mark measurement as stopped
}

static void print_interaction_records(void)
{
    LOG_INFO("------ INTERACTION RECORDS (Total: %d) ------\n", ir_count);
    for (int i = 0; i < ir_count; i++)
    {
        LOG_INFO("Record %d: timestamp=%lu\n", i, (unsigned long)ir_database[i].timestamp);
        dump_hex(ir_database[i].source_pid, 16, "  SourcePID");
        dump_hex(ir_database[i].dest_pid, 16, "  DestPID");
        LOG_INFO("  Object=%u, Operation=%u\n", ir_database[i].object, ir_database[i].operation);
    }
    LOG_INFO("--------------------------------\n");
}

static void print_network_status(void) // Keep as is
{
    LOG_INFO("------ NETWORK STATUS ------\n");
    bool has_global_addr = false;
    LOG_INFO("My IPv6 Addresses:\n");
    for (int i = 0; i < UIP_DS6_ADDR_NB; i++)
    {
        if (uip_ds6_if.addr_list[i].isused)
        {
            LOG_INFO("- ");
            LOG_INFO_6ADDR(&uip_ds6_if.addr_list[i].ipaddr);

            // Check address type
            if (uip_is_addr_linklocal(&uip_ds6_if.addr_list[i].ipaddr))
            {
                LOG_INFO_(" (Link-Local)\n");
            }
            else if (uip_is_addr_loopback(&uip_ds6_if.addr_list[i].ipaddr))
            {
                LOG_INFO_(" (Loopback)\n");
            }
            else if (uip_is_addr_mcast(&uip_ds6_if.addr_list[i].ipaddr))
            {
                LOG_INFO_(" (Multicast)\n");
                // If it's not any of the above special types, it's likely global unicast or ULA
                // For RPL, we're primarily interested in global unicast formed from the DODAG prefix
            }
            else
            {
                // A simple heuristic for "global" in many RPL contexts is that it's not link-local.
                // More robustly, a global address would have a global prefix.
                // uip_ds6_get_global(ADDR_PREFERRED) would give you one, but we're iterating.
                // For the purpose of this log, "not link-local and not loopback" is often sufficient
                // to imply it's a routable unicast address (global or ULA).
                LOG_INFO_(" (Unicast/Global)\n"); // Changed this for clarity
                has_global_addr = true;           // Assume non-link-local, non-loopback, non-mcast are effectively global for routing
            }
        }
    }
    if (!has_global_addr)
    {
        // LOG_INFO("No global IPv6 address yet.\n");
        LOG_INFO("No global-like IPv6 address yet (other than link-local).\n");
    }

    rpl_dag_t *dag = rpl_get_any_dag();
    if (dag)
    {
        LOG_INFO("Joined RPL DAG: ");
        LOG_INFO_6ADDR(&dag->dag_id);
        LOG_INFO_(" Rank: %u\n", dag->rank);
        if (dag->preferred_parent)
        {
            LOG_INFO("Preferred Parent: ");
            LOG_INFO_6ADDR(rpl_parent_get_ipaddr(dag->preferred_parent));
            LOG_INFO_("\n");
        }
        else
        {
            LOG_INFO("No preferred parent yet.\n");
        }
    }
    else
    {
        LOG_INFO("Not part of an RPL DAG yet.\n");
    }
    LOG_INFO("---------------------------\n");
}

RESOURCE(res_registration,
         "title=\"IBA Registration\";rt=\"Text\"",
         NULL, res_registration_handler, NULL, NULL);

RESOURCE(res_authentication,
         "title=\"IBA Authentication\";rt=\"Text\"",
         NULL, res_authentication_handler, NULL, NULL);

PROCESS(iba_node_process, "IBA Node");
AUTOSTART_PROCESSES(&iba_node_process);

/* MODIFIED: Create consistent IRs using PIDs */
static void create_consistent_interaction_records_dynamic(uint8_t *initiator_pid, uint8_t *responder_pid)
{
    LOG_INFO("Creating consistent interaction records for authentication\n");
    ir_count = 0;

    // Use a deterministic base timestamp derived from PIDs to ensure consistency
    uint32_t pid_hash = 0;
    for (int i = 0; i < 16; i++)
    {
        pid_hash ^= (initiator_pid[i] << (i % 4)) ^ (responder_pid[i] << ((i + 2) % 4));
    }

    // Create a deterministic base timestamp
    uint32_t base_timestamp = 1000 + (pid_hash % 1000); // Fixed base with PID variation

    for (int i = 0; i < 5; i++)
    {
        interaction_record_t record;
        memset(&record, 0, sizeof(interaction_record_t));

        // Deterministic timestamp
        record.timestamp = base_timestamp + i * 60; // Use + instead of - to avoid wraparound

        // CRITICAL: Always use initiator as source, responder as dest
        memcpy(record.source_pid, initiator_pid, 16);
        memcpy(record.dest_pid, responder_pid, 16);

        // Deterministic values based on index
        record.object = 100 + i;
        record.operation = (i % 3) + 1;

        // Deterministic metadata
        uint8_t meta_val = (10 + i) % 256;
        memset(record.metadata, meta_val, 8);

        add_interaction_record(record);
    }

    LOG_INFO("Created %d interaction records with base timestamp %lu\n", ir_count, (unsigned long)base_timestamp);
}

/* MODIFIED: Setup peer endpoint dynamically */
static void setup_peer_endpoint_dynamic(void)
{
    if (!is_initiator) // Only initiator needs to set up a remote peer endpoint
        return;

    uint16_t target_node_id = my_peer_node_id;
    char peer_uri_str[128];
    uip_ipaddr_t temp_peer_ip; // Temporary IP address

    uint8_t iid_field1 = 0x02;
    uint8_t iid_field2 = (uint8_t)target_node_id; // Assuming target_node_id < 256

    uip_ip6addr_u8(&temp_peer_ip,
                   0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Prefix fd00::
                   iid_field1, iid_field2, 0x00, iid_field2,
                   0x00, iid_field2, 0x00, iid_field2);
    // If you know your prefix from the BR is different (e.g. from tunslip6), adjust it.

    // Copy this constructed global IP to the peer_ep
    uip_ipaddr_copy(&peer_ep.ipaddr, &temp_peer_ip);

    char ip_str_buf[UIPLIB_IPV6_MAX_STR_LEN];
    uiplib_ipaddr_snprint(ip_str_buf, sizeof(ip_str_buf), &peer_ep.ipaddr);
    snprintf(peer_uri_str, sizeof(peer_uri_str), "coap://[%s]", ip_str_buf);

    // The CoAP endpoint port also needs to be set explicitly if not done by parse
    peer_ep.port = UIP_HTONS(COAP_DEFAULT_PORT);
    peer_ep.secure = 0; // Assuming non-secure CoAP

    LOG_INFO("Targeting peer Node %u using constructed global IP: %s port %d\n",
             target_node_id, peer_uri_str, uip_ntohs(peer_ep.port));

    // The coap_endpoint_parse is less critical if you construct the uip_ipaddr_t directly
    // and set the port. However, it's good practice for URI parsing.
    // For safety, you could still parse if you want to ensure the string format is okay,
    // but the direct uip_ipaddr_copy and port setting are key.
    // coap_endpoint_parse(peer_uri_str, strlen(peer_uri_str), &peer_ep); // This might overwrite port if not careful

    // If coap_endpoint_parse was used and might have reset port:
    if (peer_ep.port == 0)
    { // Or if it wasn't set to the correct network byte order
        peer_ep.port = UIP_HTONS(COAP_DEFAULT_PORT);
    }
}

static void generate_temporary_id(uint8_t *pid_arg)
{ // Renamed parameter
    random_init(get_timestamp() + node_id);
    for (int i = 0; i < 16; i++)
    {
        pid_arg[i] = random_rand() & 0xFF;
    }
}

static void hash_data(const uint8_t *data, size_t data_len, uint8_t *output)
{
    // LOG_INFO("Hashing %u bytes of data\n", (unsigned)data_len);
    // dump_hex(data, data_len > 32 ? 32 : data_len, "Hash input (first bytes)");
    sha256(data, data_len, output);
    // dump_hex(output, 32, "Hash output");
}

static void add_interaction_record(interaction_record_t record)
{
    if (ir_count < MAX_IR_ENTRIES)
    {
        ir_database[ir_count++] = record;
    }
    else
    {
        for (int i = 0; i < MAX_IR_ENTRIES - 1; i++)
        {
            ir_database[i] = ir_database[i + 1];
        }
        ir_database[MAX_IR_ENTRIES - 1] = record;
    }
    // LOG_INFO("Added new interaction record at index %d. Total: %d\n", ir_count -1 , ir_count);
    // dump_ir_dynamic(&record, "New record");
}

static interaction_record_t get_ir_by_index(int idx)
{
    if (idx >= 0 && idx < ir_count)
    {
        // LOG_INFO("Retrieved IR at index %d\n", idx);
        // dump_ir_dynamic(&ir_database[idx], "Retrieved IR");
        return ir_database[idx];
    }
    LOG_ERR("IR index %d is out of range (max=%d)!\n", idx, ir_count - 1);
    interaction_record_t empty;
    memset(&empty, 0, sizeof(interaction_record_t));
    return empty;
}

static uint32_t get_timestamp(void)
{
    return clock_seconds();
}

static void prepare_registration_request(void)
{
    LOG_INFO("Preparing registration request...\n");
    static uint8_t registration_payload_buffer[16];

    generate_temporary_id(registration_payload_buffer);    // This will be PIDs
    memcpy(reg_info.pid, registration_payload_buffer, 16); // Store my PIDs
    dump_hex(reg_info.pid, 16, "My PIDs for registration");

    coap_init_message(coap_req, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(coap_req, REGISTRATION_URI);
    coap_set_payload(coap_req, reg_info.pid, 16); // Send PIDs

    auth_state = AUTH_REGISTRATION_SENT;
}

static void prepare_authentication_step1(void)
{
    LOG_INFO("===== PREPARING AUTHENTICATION STEP 1 =====\n");
    dump_hex(reg_info.pid, 16, "Using my PID (PIDs or PIDd_new)"); // This is PID_s for initiator after reg, or PID_d_new from previous auth
    dump_hex(reg_info.secret, 16, "Using stored Secret (f)");

    uint32_t t1 = get_timestamp();
    if (ir_count == 0)
    {
        LOG_ERR("No IRs for auth!\n");
        auth_state = AUTH_IDLE;
        should_restart_auth = 0;
        return;
    }
    random_init(t1 + node_id);
    stored_c0 = random_rand() % ir_count;
    // LOG_INFO("Using IR index c0=%lu (out of %d records)\n", (unsigned long)stored_c0, ir_count);
    LOG_INFO("Using IR index c0=%u (out of %d records)\n", stored_c0, ir_count);
    // dump_ir_dynamic(&ir_database[stored_c0], "IR(c0) selected");

    uint8_t hash_input[4 + 16]; // T1 || f
    uint8_t hash_output[32];
    uint32_t t1_net = UIP_HTONL(t1); // Store T1 in network byte order for hashing consistency if needed, though here it's local
    memcpy(hash_input, &t1_net, 4);  // Use t1 directly as it's a local calculation
    memcpy(hash_input + 4, reg_info.secret, 16);
    hash_data(hash_input, sizeof(hash_input), hash_output);
    uint32_t m1 = *((uint32_t *)hash_output) ^ stored_c0;

    static uint8_t step1_auth_payload_buffer[4 + 16 + 4]; // T1, PID_s, M1
    memset(step1_auth_payload_buffer, 0, sizeof(step1_auth_payload_buffer));
    uint32_t m1_network = UIP_HTONL(m1);
    memcpy(step1_auth_payload_buffer, &t1_net, 4);
    memcpy(step1_auth_payload_buffer + 4, reg_info.pid, 16); // Send my current PID (PIDs)
    memcpy(step1_auth_payload_buffer + 4 + 16, &m1_network, 4);

    dump_hex(step1_auth_payload_buffer, sizeof(step1_auth_payload_buffer), "Auth Step 1 payload (T1, PIDs, M1)");

    coap_init_message(coap_req, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(coap_req, AUTHENTICATION_URI);
    coap_set_payload(coap_req, step1_auth_payload_buffer, sizeof(step1_auth_payload_buffer));
    auth_state = AUTH_STEP_1_SENT;
    auth_retry_count++;
}

/* MODIFIED: Process step 2, note IR struct changes */
static void process_authentication_step2(void)
{
    LOG_INFO("===== PROCESSING AUTHENTICATION STEP 2 =====\n");
    if (step2_payload_len != 4 + 32 + WINDOW_SIZE * 4)
    {
        LOG_ERR("Invalid step 2 len: %d\n", step2_payload_len);
        auth_state = AUTH_IDLE;
        should_restart_auth = 1;
        return;
    }

    uint32_t t2_recv_net;
    memcpy(&t2_recv_net, step2_payload, 4);
    stored_t2 = UIP_NTOHL(t2_recv_net); // t2 is now stored_t2

    uint8_t m2_recv[32];
    memcpy(m2_recv, step2_payload + 4, 32);

    uint32_t m3_indices_net[WINDOW_SIZE];
    uint32_t m3_indices[WINDOW_SIZE];
    memcpy(m3_indices_net, step2_payload + 4 + 32, WINDOW_SIZE * 4);
    for (int i = 0; i < WINDOW_SIZE; i++)
        m3_indices[i] = UIP_NTOHL(m3_indices_net[i]);

    LOG_INFO("Processing Step 2 - T2_recv: %lu\n", (unsigned long)stored_t2);
    // dump_hex(m2_recv, 32, "Received M2");

    interaction_record_t ir_c0 = get_ir_by_index(stored_c0);
    if (ir_c0.timestamp == 0 && stored_c0 != 0)
    { /* Basic check if ir_c0 is valid if not index 0 and timestamp 0 */
        LOG_ERR("IR(c0) at index %lu seems invalid after get_ir_by_index.\n", (unsigned long)stored_c0);
        auth_state = AUTH_IDLE;
        should_restart_auth = 1;
        return;
    }

    uint8_t verify_m2_input[4 + 16 + sizeof(interaction_record_t)]; // T2 || f || IR(c0)
    uint8_t computed_m2[32];
    uint32_t t2_net = UIP_HTONL(stored_t2);
    memcpy(verify_m2_input, &t2_net, 4);
    memcpy(verify_m2_input + 4, reg_info.secret, 16);
    memcpy(verify_m2_input + 4 + 16, &ir_c0, sizeof(interaction_record_t));
    hash_data(verify_m2_input, sizeof(verify_m2_input), computed_m2);

    if (memcmp(computed_m2, m2_recv, 32) != 0)
    {
        LOG_ERR("M2 verification FAILED!\n");
        dump_hex(computed_m2, 32, "Computed M2");
        dump_hex(m2_recv, 32, "Received M2");
        auth_state = AUTH_IDLE;
        should_restart_auth = 1;
        return;
    }
    LOG_INFO("M2 verification OK.\n");

    uint8_t c_hash_input[4 + sizeof(interaction_record_t)]; // T2 || IR(c0)
    uint8_t c_hash_output[32];
    memcpy(c_hash_input, &t2_net, 4);
    memcpy(c_hash_input + 4, &ir_c0, sizeof(interaction_record_t));
    hash_data(c_hash_input, sizeof(c_hash_input), c_hash_output);

    for (int i = 0; i < WINDOW_SIZE; i++)
    {
        stored_c_indices[i] = m3_indices[i] ^ *((uint32_t *)c_hash_output);
        if (stored_c_indices[i] >= ir_count)
        {
            LOG_ERR("Invalid C index c_%d=%lu\n", i, (unsigned long)stored_c_indices[i]);
            auth_state = AUTH_IDLE;
            should_restart_auth = 1;
            return;
        }
        // LOG_INFO("Recovered c_%d: %lu\n", i + 1, (unsigned long)stored_c_indices[i]);
    }

    interaction_record_t ir_c_array[WINDOW_SIZE];
    for (int i = 0; i < WINDOW_SIZE; i++)
        ir_c_array[i] = get_ir_by_index(stored_c_indices[i]);

    uint8_t sk_input[sizeof(interaction_record_t) + WINDOW_SIZE * sizeof(interaction_record_t)]; // IR(c0) || IR(C)
    memcpy(sk_input, &ir_c0, sizeof(interaction_record_t));
    memcpy(sk_input + sizeof(interaction_record_t), ir_c_array, WINDOW_SIZE * sizeof(interaction_record_t));
    hash_data(sk_input, sizeof(sk_input), session_key);
    LOG_INFO("Session Key SK computed.\n");
    // dump_hex(session_key, 32, "SK");

    // Update PID_s_new = h(PID_s || IR(c0)) (Markdown)
    // For initiator, current reg_info.pid is PIDs. This becomes PIDs_new.
    // For responder, current reg_info.pid is PIDd. This becomes PIDd_new.
    // The PID that is updated is always "my" PID.
    // uint8_t pid_update_input[16 + sizeof(interaction_record_t)]; // Current_PID || IR(c0)
    // uint8_t next_pid_hash[32];
    // memcpy(pid_update_input, reg_info.pid, 16);
    // memcpy(pid_update_input + 16, &ir_c0, sizeof(interaction_record_t));
    // hash_data(pid_update_input, sizeof(pid_update_input), next_pid_hash);
    // // dump_hex(reg_info.pid, 16, "Old self PID");
    // memcpy(reg_info.pid, next_pid_hash, 16); // Update my PID
    // // dump_hex(reg_info.pid, 16, "New self PID (next session)");

    auth_state = AUTH_STEP_2_RECEIVED;
}

/* MODIFIED: Prepare step 3, note IR struct changes */
static void prepare_authentication_step3(void)
{
    LOG_INFO("===== PREPARING AUTHENTICATION STEP 3 =====\n");
    uint32_t t3 = get_timestamp();
    // LOG_INFO("T3: %lu\n", (unsigned long)t3);

    interaction_record_t ir_c0 = get_ir_by_index(stored_c0);
    // dump_ir_dynamic(&ir_c0, "IR(c0) for M4");

    uint8_t m4_input[4 + sizeof(interaction_record_t) + 32]; // T3 || IR(c0) || SK
    uint8_t m4_computed[32];
    uint32_t t3_net = UIP_HTONL(t3);
    memcpy(m4_input, &t3_net, 4);
    memcpy(m4_input + 4, &ir_c0, sizeof(interaction_record_t));
    memcpy(m4_input + 4 + sizeof(interaction_record_t), session_key, 32);
    hash_data(m4_input, sizeof(m4_input), m4_computed);
    // dump_hex(m4_computed, 32, "Computed M4");

    memset(step3_payload_buffer, 0, sizeof(step3_payload_buffer)); // T3, M4
    memcpy(step3_payload_buffer, &t3_net, 4);
    memcpy(step3_payload_buffer + 4, m4_computed, 32);

    coap_init_message(coap_req, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(coap_req, AUTHENTICATION_URI); // Send to same auth URI
    coap_set_payload(coap_req, step3_payload_buffer, sizeof(step3_payload_buffer));
    auth_state = AUTH_STEP_3_SENT;
}

static void client_registration_handler(coap_message_t *response)
{
    if (!response)
    {
        LOG_ERR("Registration request timed out\n");
        auth_state = AUTH_IDLE;
        return;
    }

    const uint8_t *payload;
    int len = coap_get_payload(response, &payload);

    LOG_INFO("Registration response received, len=%d from ", len);
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    // Check for success codes
    if (response->code != CREATED_2_01 && response->code != CHANGED_2_04)
    {
        LOG_ERR("Registration failed with CoAP code %d.%02d\n",
                response->code >> 5, response->code & 0x1F);
        auth_state = AUTH_IDLE;
        return;
    }

    if (len != 32)
    {
        LOG_ERR("Invalid registration response payload length: %d (expected 32)\n", len);
        auth_state = AUTH_IDLE;
        return;
    }

    // Extract responder's information: {PIDd, f}
    uint8_t received_responder_pid[16]; // PIDd from responder
    uint8_t received_secret[16];        // shared secret f

    memset(received_responder_pid, 0, 16);
    memset(received_secret, 0, 16);

    memcpy(received_responder_pid, payload, 16); // Extract PIDd
    memcpy(received_secret, payload + 16, 16);   // Extract f

    LOG_INFO("Extracted registration response:\n");
    dump_hex(received_responder_pid, 16, "Received PIDd (responder)");
    dump_hex(received_secret, 16, "Received secret f");

    // Store the registration information
    memcpy(reg_info.peer_pid, received_responder_pid, 16); // Store responder's PID
    memcpy(reg_info.secret, received_secret, 16);          // Store shared secret

    // Store peer's global IP if this is the first time
    if (!reg_info.peer_ip_known)
    {
        uip_ipaddr_copy(&reg_info.peer_ipaddr, &UIP_IP_BUF->srcipaddr);
        reg_info.peer_ip_known = 1;
        LOG_INFO("Learned peer global IP: ");
        LOG_INFO_6ADDR(&reg_info.peer_ipaddr);
        LOG_INFO_("\n");
        // Update peer endpoint for subsequent messages
        setup_peer_endpoint_dynamic();
    }

    LOG_INFO("Registration successful with peer!\n");
    LOG_INFO("Current registration state:\n");
    dump_hex(reg_info.pid, 16, "My PIDs (initiator)");
    dump_hex(reg_info.peer_pid, 16, "Peer PIDd (responder)");
    dump_hex(reg_info.secret, 16, "Shared secret f");

    // FIXED: Create consistent interaction records with correct PID ordering
    // Parameters: initiator_pid (my PID), responder_pid (peer PID)
    create_consistent_interaction_records_dynamic(reg_info.pid, reg_info.peer_pid);

    LOG_INFO("Created interaction records for authentication\n");
    print_interaction_records();

    // Update state
    reg_info.is_registered_with_peer = 1;
    auth_state = AUTH_REGISTRATION_DONE;
    auth_retry_count = 0;

    LOG_INFO("Initiator registration complete. Ready for authentication.\n");
}

static void client_authentication_step2_handler(coap_message_t *response)
{
    if (!response)
    {
        LOG_ERR("Auth step 1 timeout\n");
        if (auth_measurement_active)
        { // Check if measurement was active
            LOG_WARN("Auth Step 1/2 timeout. Stopping measurements.\n");
            stop_and_print_auth_measurements("Initiator - AuthFailS1/2_Timeout");
        }
        if (initiator_measurement_active)
            initiator_measurement_active = 0;
        auth_state = AUTH_IDLE;
        should_restart_auth = 1;
        return;
    }
    const uint8_t *payload;
    int len = coap_get_payload(response, &payload);
    LOG_INFO("Auth step 2 response (T2,M2,M3) received, len=%d from ", len);
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");
    // dump_hex(payload, len, "Auth S2 payload");

    if (response->code != CONTENT_2_05)
    { // Check for success codes
        LOG_ERR("Auth S1 failed with CoAP code %d.%02d\n", response->code >> 5, response->code & 0x1F);
        if (initiator_measurement_active)
            initiator_measurement_active = 0;
        if (auth_measurement_active)
        {
            LOG_WARN("Auth Step 1/2 error response. Stopping measurements.\n");
            stop_and_print_auth_measurements("Initiator - AuthFailS1/2_Error");
        }
        auth_state = AUTH_IDLE;
        should_restart_auth = 1;
        return;
    }

    if (len == 4 + 32 + WINDOW_SIZE * 4)
    {
        memset(step2_payload, 0, sizeof(step2_payload));
        memcpy(step2_payload, payload, len);
        step2_payload_len = len;
        // Processing happens in main loop to keep handler short
    }
    else
    {
        LOG_ERR("Invalid auth S2 len: %d (expected %d)\n", len, 4 + 32 + WINDOW_SIZE * 4);
        if (initiator_measurement_active)
            initiator_measurement_active = 0;
        auth_state = AUTH_IDLE;
        should_restart_auth = 1;
    }
}

static void client_authentication_step3_handler(coap_message_t *response)
{
    if (!response)
    {
        LOG_ERR("Auth step 3 timeout\n");
        if (initiator_measurement_active)
            initiator_measurement_active = 0;
        auth_state = AUTH_IDLE;
        should_restart_auth = 1;
        return;
    }
    LOG_INFO("Auth step 3 CoAP response received from ");
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_(" Code: %u.%02u\n", response->code >> 5, response->code & 0x1F);

    if (response->code == CHANGED_2_04)
    {
        LOG_INFO("Authentication COMPLETED successfully!\n");

        // FIXED: NOW update PID after successful authentication
        interaction_record_t ir_c0 = get_ir_by_index(stored_c0);
        uint8_t pid_update_input[16 + sizeof(interaction_record_t)];
        uint8_t next_pid_hash[32];
        uint8_t old_pid[16];

        memcpy(old_pid, reg_info.pid, 16); // Save for logging

        memcpy(pid_update_input, reg_info.pid, 16);
        memcpy(pid_update_input + 16, &ir_c0, sizeof(interaction_record_t));
        hash_data(pid_update_input, sizeof(pid_update_input), next_pid_hash);
        memcpy(reg_info.pid, next_pid_hash, 16);

        LOG_INFO("PID updated for next session:\n");
        dump_hex(old_pid, 16, "Old PID");
        dump_hex(reg_info.pid, 16, "New PID");

        auth_state = AUTH_COMPLETE;
        auth_retry_count = 0;
        should_restart_auth = 0;
        dump_hex(session_key, 32, "Final Session Key (Initiator)");

        if (initiator_measurement_active)
        {
            // ... performance metrics ...
            initiator_measurement_active = 0;
        }

        if (auth_measurement_active)
        {                                                  // Check if measurement was active
            stop_and_print_auth_measurements("Initiator"); // <<< STOP HERE on success
        }
        has_completed_one_successful_auth = 1;
    }
    else
    {
        LOG_ERR("Auth step 3 FAILED. Responder err code %u.%02u.\n", response->code >> 5, response->code & 0x1F);
        if (initiator_measurement_active)
            initiator_measurement_active = 0;

        if (auth_measurement_active)
        {
            LOG_WARN("Auth Step 3 failed/timeout. Stopping measurements.\n");
            stop_and_print_auth_measurements("Initiator - AuthFailS3"); // <<< STOP HERE on failure
        }
        auth_state = AUTH_IDLE;
        should_restart_auth = 1;
    }
}

/* MODIFIED: Registration handler on Responder */
static void res_registration_handler(coap_message_t *request_msg, coap_message_t *response,
                                     uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    LOG_INFO("IBA Registration resource handler invoked by ");
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    const uint8_t *payload;
    int payload_len = coap_get_payload(request_msg, &payload);

    LOG_INFO("Registration request payload length: %d\n", payload_len);

    if (payload_len != 16)
    {
        LOG_ERR("Invalid registration payload length: %d (expected 16)\n", payload_len);
        coap_set_status_code(response, BAD_REQUEST_4_00);
        return;
    }

    // Extract initiator's PID (PIDs) from the request
    uint8_t received_initiator_pid[16];
    memset(received_initiator_pid, 0, 16);
    memcpy(received_initiator_pid, payload, 16);

    LOG_INFO("Received registration request from initiator\n");
    dump_hex(received_initiator_pid, 16, "Received PIDs from initiator");

    // Generate my PID (PIDd) - different from secret
    uint32_t current_time = get_timestamp();
    random_init(current_time + node_id * 7); // Seed for PID generation
    for (int i = 0; i < 16; i++)
    {
        reg_info.pid[i] = random_rand() & 0xFF;
    }

    // Generate shared secret f - DIFFERENT from PID
    random_init(current_time + node_id * 13 + 54321); // Different seed for secret
    for (int i = 0; i < 16; i++)
    {
        reg_info.secret[i] = random_rand() & 0xFF;
    }

    // Store initiator's PID as peer PID
    memcpy(reg_info.peer_pid, received_initiator_pid, 16);

    // Store peer's global IP address for future communication
    if (!reg_info.peer_ip_known)
    {
        uip_ipaddr_copy(&reg_info.peer_ipaddr, &UIP_IP_BUF->srcipaddr);
        reg_info.peer_ip_known = 1;
        LOG_INFO("Responder learned initiator global IP: ");
        LOG_INFO_6ADDR(&reg_info.peer_ipaddr);
        LOG_INFO_("\n");
    }

    LOG_INFO("Registration information generated:\n");
    dump_hex(reg_info.pid, 16, "My PIDd (responder)");
    dump_hex(reg_info.peer_pid, 16, "Stored PIDs (initiator)");
    dump_hex(reg_info.secret, 16, "Generated secret f");

    // Prepare response payload: {PIDd, f}
    uint8_t response_payload[32];
    memset(response_payload, 0, sizeof(response_payload));
    memcpy(response_payload, reg_info.pid, 16);         // Send my PID (PIDd)
    memcpy(response_payload + 16, reg_info.secret, 16); // Send shared secret f

    LOG_INFO("Prepared registration response:\n");
    dump_hex(response_payload, 32, "Response payload (PIDd + f)");

    // FIXED: Create consistent interaction records with correct PID ordering
    // Parameters: initiator_pid, responder_pid
    create_consistent_interaction_records_dynamic(received_initiator_pid, reg_info.pid);

    LOG_INFO("Created interaction records for future authentication\n");
    print_interaction_records();

    // Update registration state
    reg_info.is_registered_with_peer = 1;
    auth_state = AUTH_REGISTRATION_DONE;

    LOG_INFO("Registration processing complete. Ready for authentication.\n");

    // Send successful response
    coap_set_status_code(response, CREATED_2_01);
    int result = coap_set_payload(response, response_payload, sizeof(response_payload));
    LOG_INFO("CoAP set_payload result: %d (should be 32)\n", result);
}

/* MODIFIED: Authentication handler on Responder */
static void res_authentication_handler(coap_message_t *request_msg, coap_message_t *response,
                                       uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int payload_len = coap_get_payload(request_msg, &payload);
    uint32_t current_time = get_timestamp();
    LOG_INFO("IBA Auth resource handler. Len: %d. From: ", payload_len);
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");
    // dump_hex(payload, payload_len, "Auth request payload");

    // Step 1: Responder receives {T1, PIDs, M1} from Initiator
    if (payload_len == (4 + 16 + 4))
    {
        LOG_INFO("===== RESPONDER: PROCESSING AUTH STEP 1 (T1,PIDs,M1) =====\n");
        if (!responder_measurement_active)
        {                                     /* Start measurement */
            responder_measurement_active = 1; /*...*/
        }

        if (!auth_measurement_active)
        {                              // Start only if not already active
            start_auth_measurements(); // <<< START HERE
        }

        uint32_t t1_recv_net;
        uint8_t pids_recv[16];
        uint32_t m1_recv_net;

        memcpy(&t1_recv_net, payload, 4);
        memcpy(pids_recv, payload + 4, 16);
        memcpy(&m1_recv_net, payload + 4 + 16, 4);

        uint32_t t1_recv = UIP_NTOHL(t1_recv_net);
        uint32_t m1_recv = UIP_NTOHL(m1_recv_net);

        // dump_hex(pids_recv, 16, "Received PIDs_s");
        // dump_hex(reg_info.peer_pid, 16, "Expected PIDs_s (my peer_pid)");

        if ((t1_recv > current_time && (t1_recv - current_time) > TIMESTAMP_DELTA) ||
            (current_time > t1_recv && (current_time - t1_recv) > TIMESTAMP_DELTA))
        { // Also check t1_recv not in future
            LOG_ERR("Timestamp fail %lu vs %lu\n", (unsigned long)current_time, (unsigned long)t1_recv);

            if (auth_measurement_active)
            {
                stop_and_print_auth_measurements("Responder - AuthFailS1_Timestamp");
            }
            responder_has_serviced_one_auth = 1;
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }
        // Verify PIDs_recv against stored peer_pid (which is PIDs_s)
        if (memcmp(pids_recv, reg_info.peer_pid, 16) != 0)
        {
            LOG_ERR("PIDs_s mismatch!\n");
            dump_hex(pids_recv, 16, "Received PIDs");
            dump_hex(reg_info.peer_pid, 16, "Expected PIDs (from reg)");
            if (responder_measurement_active)
                responder_measurement_active = 0;
            if (auth_measurement_active)
            {
                stop_and_print_auth_measurements("Responder - AuthFailS1_PID");
            }
            coap_set_status_code(response, UNAUTHORIZED_4_01);
            return;
        }

        uint8_t c0_hash_input[4 + 16]; // T1 || f
        uint8_t c0_hash_output[32];
        memcpy(c0_hash_input, &t1_recv_net, 4); // Use network order T1 for hash
        memcpy(c0_hash_input + 4, reg_info.secret, 16);
        hash_data(c0_hash_input, sizeof(c0_hash_input), c0_hash_output);
        stored_c0 = m1_recv ^ *((uint32_t *)c0_hash_output); // This is c0

        if (stored_c0 >= ir_count)
        {
            LOG_ERR("Invalid c0 index %lu\n", (unsigned long)stored_c0);
            if (responder_measurement_active)
                responder_measurement_active = 0;
            if (auth_measurement_active)
            {
                stop_and_print_auth_measurements("Responder - AuthFailS1_C0Index");
            }
            coap_set_status_code(response, BAD_REQUEST_4_00);
            return;
        }
        LOG_INFO("Recovered c0: %lu\n", (unsigned long)stored_c0);
        interaction_record_t ir_c0 = get_ir_by_index(stored_c0);
        // dump_ir_dynamic(&ir_c0, "IR(c0) for S2 response");

        // Prepare Step 2 response: {T2, M2, M3}
        uint32_t t2 = get_timestamp();
        stored_t2 = t2; // Store T2 for responder (used in step 4 if needed, though markdown only shows Ns storing it)
        uint32_t t2_net = UIP_HTONL(t2);

        uint8_t m2_input[4 + 16 + sizeof(interaction_record_t)]; // T2 || f || IR(c0)
        uint8_t m2_computed[32];
        memcpy(m2_input, &t2_net, 4);
        memcpy(m2_input + 4, reg_info.secret, 16);
        memcpy(m2_input + 4 + 16, &ir_c0, sizeof(interaction_record_t));
        hash_data(m2_input, sizeof(m2_input), m2_computed);

        random_init(t2 + node_id);
        uint32_t m3_computed_net[WINDOW_SIZE];
        uint8_t m3_hash_input[4 + sizeof(interaction_record_t)]; // T2 || IR(c0)
        uint8_t m3_hash_output[32];
        memcpy(m3_hash_input, &t2_net, 4);
        memcpy(m3_hash_input + 4, &ir_c0, sizeof(interaction_record_t));
        hash_data(m3_hash_input, sizeof(m3_hash_input), m3_hash_output);

        for (int i = 0; i < WINDOW_SIZE; i++)
        {
            do
            {
                stored_c_indices[i] = random_rand() % ir_count;
            } while (stored_c_indices[i] == stored_c0 || (i > 0 && stored_c_indices[i] == stored_c_indices[i - 1])); // Ensure distinct C
            m3_computed_net[i] = UIP_HTONL(stored_c_indices[i] ^ *((uint32_t *)m3_hash_output));
            // LOG_INFO("Chose c_%d: %lu for M3\n", i+1, (unsigned long)stored_c_indices[i]);
        }

        static uint8_t s2_response_payload[4 + 32 + WINDOW_SIZE * 4];
        memcpy(s2_response_payload, &t2_net, 4);
        memcpy(s2_response_payload + 4, m2_computed, 32);
        memcpy(s2_response_payload + 4 + 32, m3_computed_net, WINDOW_SIZE * 4);
        // dump_hex(s2_response_payload, sizeof(s2_response_payload), "Auth S2 Response Payload (T2,M2,M3)");

        coap_set_status_code(response, CONTENT_2_05);
        coap_set_payload(response, s2_response_payload, sizeof(s2_response_payload));

        // Step 4: Responder receives {T3, M4} from Initiator
    }
    else if (payload_len == (4 + 32))
    {
        LOG_INFO("===== RESPONDER: PROCESSING AUTH STEP 3 (T3,M4) =====\n");
        uint32_t t3_recv_net;
        uint8_t m4_recv[32];
        memcpy(&t3_recv_net, payload, 4);
        memcpy(m4_recv, payload + 4, 32);
        uint32_t t3_recv = UIP_NTOHL(t3_recv_net);

        LOG_INFO("Step 3 timestamps: current=%lu, received=%lu, delta=%lu\n",
                 (unsigned long)current_time, (unsigned long)t3_recv,
                 (unsigned long)abs((int32_t)(current_time - t3_recv)));

        uint32_t time_diff;
        if (current_time >= t3_recv)
        {
            time_diff = current_time - t3_recv;
        }
        else
        {
            time_diff = t3_recv - current_time; // Handle case where t3 is in future
        }

        if (time_diff > TIMESTAMP_DELTA)
        {
            LOG_ERR("Timestamp validation failed: diff=%lu > delta=%d\n",
                    (unsigned long)time_diff, TIMESTAMP_DELTA);
            if (responder_measurement_active)
                responder_measurement_active = 0;
            if (auth_measurement_active)
            {
                stop_and_print_auth_measurements("Responder - AuthFailS3_Timestamp");
            }
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

        LOG_INFO("Timestamp validation passed: diff=%lu <= delta=%d\n",
                 (unsigned long)time_diff, TIMESTAMP_DELTA);

        interaction_record_t ir_c0 = get_ir_by_index(stored_c0);
        // dump_ir_dynamic(&ir_c0, "IR(c0) for S4 verify");
        interaction_record_t ir_c_array[WINDOW_SIZE];
        for (int i = 0; i < WINDOW_SIZE; i++)
            ir_c_array[i] = get_ir_by_index(stored_c_indices[i]);

        uint8_t sk_input[sizeof(interaction_record_t) + WINDOW_SIZE * sizeof(interaction_record_t)];
        memcpy(sk_input, &ir_c0, sizeof(interaction_record_t));
        memcpy(sk_input + sizeof(interaction_record_t), ir_c_array, WINDOW_SIZE * sizeof(interaction_record_t));
        hash_data(sk_input, sizeof(sk_input), session_key); // Compute SK
        // dump_hex(session_key, 32, "Responder computed SK");

        uint8_t verify_m4_input[4 + sizeof(interaction_record_t) + 32]; // T3 || IR(c0) || SK
        uint8_t computed_m4[32];
        memcpy(verify_m4_input, &t3_recv_net, 4);
        memcpy(verify_m4_input + 4, &ir_c0, sizeof(interaction_record_t));
        memcpy(verify_m4_input + 4 + sizeof(interaction_record_t), session_key, 32);
        hash_data(verify_m4_input, sizeof(verify_m4_input), computed_m4);

        if (memcmp(computed_m4, m4_recv, 32) != 0)
        {
            LOG_ERR("M4 verification FAILED!\n");
            // dump_hex(computed_m4, 32, "Computed M4");
            // dump_hex(m4_recv, 32, "Received M4");
            if (responder_measurement_active)
                responder_measurement_active = 0;
            if (auth_measurement_active)
            {
                stop_and_print_auth_measurements("Responder - AuthFailS3_M4");
            }
            coap_set_status_code(response, UNAUTHORIZED_4_01);
            return;
        }
        LOG_INFO("M4 verification OK. Authentication Success!\n");

        // Update PID_d_new = h(PID_d || IR(c0)) (Markdown says PIDs_new = h(PIDs || IR(c0)))
        // On responder, its reg_info.pid is PID_d. This becomes PID_d_new.
        uint8_t pid_update_input[16 + sizeof(interaction_record_t)];
        uint8_t next_pid_hash[32];
        memcpy(pid_update_input, reg_info.pid, 16); // My current PID (PIDd)
        memcpy(pid_update_input + 16, &ir_c0, sizeof(interaction_record_t));
        hash_data(pid_update_input, sizeof(pid_update_input), next_pid_hash);
        // dump_hex(reg_info.pid, 16, "Old self PID (PIDd)");
        memcpy(reg_info.pid, next_pid_hash, 16); // Update my PID
        // dump_hex(reg_info.pid, 16, "New self PID (PIDd_new for next session)");

        // The peer's PID also needs to be updated on the responder's side
        // PIDs_new = h(PIDs || IR(c0))
        // Here, reg_info.peer_pid holds PIDs
        memset(pid_update_input, 0, sizeof(pid_update_input));
        memcpy(pid_update_input, reg_info.peer_pid, 16); // Peer's PID (PIDs)
        memcpy(pid_update_input + 16, &ir_c0, sizeof(interaction_record_t));
        hash_data(pid_update_input, sizeof(pid_update_input), next_pid_hash);
        // dump_hex(reg_info.peer_pid, 16, "Old peer PID (PIDs)");
        memcpy(reg_info.peer_pid, next_pid_hash, 16); // Update peer's PID for next session's check
        // dump_hex(reg_info.peer_pid, 16, "New peer PID (PIDs_new for next session)");

        if (responder_measurement_active)
        { /* print metrics */
            responder_measurement_active = 0;
        }
        if (auth_measurement_active)
        {
            stop_and_print_auth_measurements("Responder"); // <<< STOP HERE on success
        }
        coap_set_status_code(response, CHANGED_2_04); // Success
        auth_state = AUTH_COMPLETE;                   // Responder is also complete
        responder_has_serviced_one_auth = 1;
    }
    else
    {
        LOG_ERR("Unknown auth payload len %d\n", payload_len);
        if (responder_measurement_active)
            responder_measurement_active = 0;
        coap_set_status_code(response, BAD_REQUEST_4_00);
    }
}

PROCESS_THREAD(iba_node_process, ev, data)
{
    PROCESS_BEGIN();
    start_full_iba_scheme_measurements();

    sprintf(node_name_str, "NODE%u", node_id);

    if (node_id >= 2 && node_id <= 55)
    { // Even nodes are initiators
        if (node_id % 2 == 0)
        {
            is_initiator = 1;
            my_peer_node_id = node_id + 1;
            // Ensure the peer is within the valid range for the last even node
            if (my_peer_node_id > 55)
            {
                LOG_WARN("Node ID %u is an initiator without a valid peer (expected %u > 55). Will be passive.\n", node_id, my_peer_node_id);
                PROCESS_EXIT();
            }
        }
        else
        { // Odd nodes are responders
            is_initiator = 0;
            my_peer_node_id = node_id - 1; // Responder's initiator peer
                                           // (No need to check peer range here as node_id - 1 will always be >= 1 for node_id >=2)
        }
    }
    else if (node_id == 1)
    { // Assuming node 1 is RPL root/border router
        LOG_INFO("Node 1 is RPL Root. IBA logic not active for this node.\n");
        PROCESS_EXIT();
    }
    else
    {
        LOG_WARN("Node ID %u not configured for IBA (expected 2-55). Will be passive.\n", node_id);
        PROCESS_EXIT();
    }

    // The LOG_INFO line after this block should remain the same:
    LOG_INFO("Starting IBA Node - ID: %u (%s), Role: %s, Peer ID: %u\n",
             node_id, node_name_str, is_initiator ? "Initiator" : "Responder", my_peer_node_id);

    memset(&reg_info, 0, sizeof(registration_info_t));
    // REMOVE set_static_ipv6_address();

    /* Initialize CoAP engine and activate resources */
    coap_engine_init(); // Important
    coap_activate_resource(&res_registration, REGISTRATION_URI);
    coap_activate_resource(&res_authentication, AUTHENTICATION_URI);

    etimer_set(&state_timer, CLOCK_SECOND * 38); // Longer initial delay for RPL to form
    etimer_set(&debug_timer, CLOCK_SECOND * 60);

    while (1)
    {
        PROCESS_YIELD();

        if (etimer_expired(&debug_timer))
        {
            print_network_status();
            // print_interaction_records(); // Can be noisy
            etimer_reset(&debug_timer);
        }

        if (etimer_expired(&state_timer))
        {
            if (!NETSTACK_ROUTING.node_is_reachable() && NETSTACK_ROUTING.get_root_ipaddr(NULL) == 0)
            {
                LOG_INFO("Waiting for RPL network to form...\n");
                print_network_status();
                etimer_set(&state_timer, CLOCK_SECOND * 10); // Retry connection check
                continue;
            }

            if (is_initiator)
            {
                if (has_completed_one_successful_auth)
                {
                    if (fs_iba_measurement_active)
                    {
                        stop_and_print_full_iba_scheme_measurements("Initiator One Auth Success");
                    }
                    etimer_set(&state_timer, CLOCK_SECOND * 3600); // Effectively sleep for an hour
                    LOG_INFO("Initiator Node %u (Peer %u): One successful auth completed. Idling.\n", node_id, my_peer_node_id);
                    continue; // Skip all other initiator logic
                }
                if (auth_state == AUTH_IDLE && !reg_info.is_registered_with_peer)
                {
                    LOG_INFO("Initiator: Starting registration...\n");
                    setup_peer_endpoint_dynamic(); // Setup LL target
                    prepare_registration_request();
                    COAP_BLOCKING_REQUEST(&peer_ep, coap_req, client_registration_handler);
                }
                else if ((auth_state == AUTH_IDLE && reg_info.is_registered_with_peer) ||
                         (should_restart_auth && auth_retry_count < MAX_TRIES))
                {
                    should_restart_auth = 0;
                    LOG_INFO("Initiator: Starting/retrying authentication (attempt %d/%d)...\n",
                             auth_retry_count + 1, MAX_TRIES);
                    if (!initiator_measurement_active)
                    {                                     /* start measurement */
                        initiator_measurement_active = 1; /*...*/
                    }
                    if (!auth_measurement_active)
                    { // Start only if not already active (e.g. for retries)
                        start_auth_measurements();
                    }
                    setup_peer_endpoint_dynamic(); // Ensure global IP is used if known
                    prepare_authentication_step1();
                    COAP_BLOCKING_REQUEST(&peer_ep, coap_req, client_authentication_step2_handler);
                }
                else if (auth_state == AUTH_REGISTRATION_DONE)
                { // After reg, start auth
                    LOG_INFO("Initiator: Registration done, starting authentication...\n");
                    if (!initiator_measurement_active)
                    {                                     /* start measurement */
                        initiator_measurement_active = 1; /*...*/
                    }

                    start_auth_measurements();
                    setup_peer_endpoint_dynamic();
                    prepare_authentication_step1();
                    COAP_BLOCKING_REQUEST(&peer_ep, coap_req, client_authentication_step2_handler);
                }
                else if (auth_state == AUTH_STEP_1_SENT && step2_payload_len > 0)
                {
                    process_authentication_step2(); // This updates auth_state to AUTH_STEP_2_RECEIVED
                    step2_payload_len = 0;
                    // Fall through to send S3 immediately or set short timer
                }
                if (auth_state == AUTH_STEP_2_RECEIVED)
                { // Separate if, as state changes above
                    LOG_INFO("Initiator: Sending authentication step 3...\n");
                    setup_peer_endpoint_dynamic();
                    prepare_authentication_step3();
                    COAP_BLOCKING_REQUEST(&peer_ep, coap_req, client_authentication_step3_handler);
                }
                else if (auth_state == AUTH_COMPLETE)
                {
                    LOG_INFO("Initiator: Authentication cycle complete. Waiting for next cycle.\n");
                    // Optionally reset for another full cycle after a delay
                    reg_info.is_registered_with_peer = 0; // Force re-registration for testing full cycle
                    auth_state = AUTH_IDLE;
                    etimer_set(&state_timer, CLOCK_SECOND * 40); // Long delay
                    // *45 to *5 chonga
                }
                else if (auth_retry_count >= MAX_TRIES)
                {
                    LOG_ERR("Max auth retries. Resetting IBA state.\n");
                    if (initiator_measurement_active)
                        initiator_measurement_active = 0;

                    if (fs_iba_measurement_active)
                    {
                        stop_and_print_full_iba_scheme_measurements("Initiator Max Auth Retries");
                    }

                    auth_state = AUTH_IDLE;
                    auth_retry_count = 0;
                    reg_info.is_registered_with_peer = 0; // Force re-registration
                    etimer_set(&state_timer, CLOCK_SECOND * 17);
                    //*20 to *2 chonga
                }
                else
                {
                    // Default timer reset if no specific action
                    // LOG_INFO("Initiator: Waiting in state %d. Next check in 5s.\n", auth_state);
                }
                etimer_set(&state_timer, CLOCK_SECOND * 4); // Default cycle time for initiator states
                //*7 to /2 chonga
            }
            else
            { // Responder
                if (responder_has_serviced_one_auth)
                {
                    if (fs_iba_measurement_active)
                    {
                        stop_and_print_full_iba_scheme_measurements("Responder One Auth Serviced");
                    }
                    etimer_set(&state_timer, CLOCK_SECOND * 3600);
                    LOG_INFO("Responder Node %u (Peer %u): One successful auth serviced. Idling.\n", node_id, my_peer_node_id); // Ensures specific logging
                    continue;
                }

                LOG_INFO("Responder (Node %u) ready. Auth state: %d. Registered: %u\n",
                         node_id, auth_state, reg_info.is_registered_with_peer);
                if (auth_state == AUTH_COMPLETE)
                {
                    // Optionally reset for next initiator contact
                    auth_state = AUTH_IDLE; // Ready for new session
                    // PIDs are already updated for next session.
                    LOG_INFO("Responder: Auth cycle complete. Ready for new session.\n");
                }
                etimer_set(&state_timer, CLOCK_SECOND * 22); // Responder waits longer
            }
        } // end if etimer_expired
    } // end while(1)
    PROCESS_END();
}
/*---------------------------------------------------------------------------*/