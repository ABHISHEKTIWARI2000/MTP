/* ------------------------------ CLIENT NODE ------------------------------ */
/* File: iba-static3.c */
/*
 * IBA: Interaction-Based Authentication for IoT devices
 * Implementation for Contiki-NG with static network configuration for 4 nodes
 */

#include "contiki.h"
#include "net/routing/routing.h"
#include "net/ipv6/simple-udp.h"
#include "net/ipv6/uip.h"
#include "net/ipv6/uip-ds6.h"
#include "sys/etimer.h"
#include "os/sys/log.h"
#include "coap-engine.h"
#include "coap-blocking-api.h"
#include "sys/node-id.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include "sys/energest.h"


/* Libraries for cryptographic operations */
#include "lib/random.h"
#include "sha256.h"

/* Log configuration */
#define LOG_MODULE "IBA-Client"
#define LOG_LEVEL LOG_LEVEL_INFO

/* CoAP resource paths */
#define REGISTRATION_URI "iba/register"
#define AUTHENTICATION_URI "iba/auth"
#define ACK_URI "iba/ack"

/* Static network configuration - 4 node setup */
#define NODE_1_ID 1
#define NODE_2_ID 2
#define NODE_3_ID 3
#define NODE_4_ID 4

/* Node 1 and 3 are initiators, Node 2 and 4 are responders */
#define IS_INITIATOR(id) ((id) == NODE_1_ID || (id) == NODE_3_ID)

/* Define which responder each initiator talks to */
#define GET_RESPONDER(id) ((id) == NODE_1_ID ? NODE_2_ID : NODE_4_ID)

/* Network endpoint configuration */
#define NODE_1_EP "coap://[fe80::201:1:1:1]"
#define NODE_2_EP "coap://[fe80::202:2:2:2]"
#define NODE_3_EP "coap://[fe80::203:3:3:3]"
#define NODE_4_EP "coap://[fe80::204:4:4:4]"

/* Configure IBA parameters */
#define MAX_IR_ENTRIES 10
#define AUTH_TIMEOUT 10
#define MAX_TRIES 3
#define WINDOW_SIZE 3      /* n in the IBA scheme */
#define TIMESTAMP_DELTA 30 /* ΔT in seconds - INCREASED to 30 seconds to handle delays */

/* Define NTOHL macro if it doesn't exist */
#ifndef UIP_NTOHL
#define UIP_NTOHL(x) (((x) << 24) | (((x) << 8) & 0x00ff0000) | \
                      (((x) >> 8) & 0x0000ff00) | ((x) >> 24))
#endif

/* Structure for Interaction Record */
typedef struct
{
    uint32_t timestamp;  /* T */
    uint8_t source[16];  /* S - IPV6 address */
    uint8_t dest[16];    /* D - IPV6 address */
    uint16_t object;     /* F - Interaction object */
    uint8_t operation;   /* O - Operation type */
    uint8_t metadata[8]; /* M - Additional metadata */
} interaction_record_t;

/* Device registration information */
typedef struct
{
    uint8_t pid[16];    /* Temporary identity */
    uint8_t secret[16]; /* Secret f */
    uint8_t is_registered;
} registration_info_t;

/* Authentication states as integer */
#define AUTH_IDLE 0
#define AUTH_REGISTRATION_SENT 1
#define AUTH_REGISTRATION_DONE 2
#define AUTH_STEP_1_SENT 3
#define AUTH_STEP_2_RECEIVED 4
#define AUTH_STEP_3_SENT 5
#define AUTH_COMPLETE 6

/* Global variables */
static struct etimer state_timer;
static struct etimer debug_timer;
static interaction_record_t ir_database[MAX_IR_ENTRIES];
static int ir_count = 0;
static registration_info_t reg_info;
static uint8_t session_key[32];
static coap_endpoint_t peer_ep;
static char node_name[16];
static char peer_name[16];
static char peer_uri[64];
static uint8_t is_initiator = 0;
static uint8_t auth_state = AUTH_IDLE;
static uint8_t auth_retry_count = 0;    /* Track authentication retries */
static uint8_t should_restart_auth = 0; /* Flag to restart auth without re-registering */

/* Authentication state variables */
static uint32_t stored_c0;                              /* Stored c0 index from step 1 */
static uint32_t stored_t2;                              /* Stored t2 from step 2 */
static uint32_t stored_c_indices[WINDOW_SIZE];          /* Stored c indices from step 2 */
static uint8_t step2_payload[4 + 32 + WINDOW_SIZE * 4]; /* Stored step 2 payload */
static int step2_payload_len = 0;
static coap_message_t request[1]; /* Global request message */
static uint8_t step3_payload_buffer[sizeof(uint32_t) + 32];

/* Prototypes */
static void generate_temporary_id(uint8_t *pid);
static void hash_data(const uint8_t *data, size_t data_len, uint8_t *output);
static void add_interaction_record(interaction_record_t record);
static interaction_record_t get_ir_by_index(int idx);
static uint32_t get_timestamp(void);
static void set_static_ipv6_address(void);
static void setup_peer_endpoint(void);
static void prepare_registration_request(void);
static void prepare_authentication_step1(void);
static void prepare_authentication_step3(void);
static void process_authentication_step2(void);
static void create_consistent_interaction_records(uint8_t *initiator_pid, uint8_t *responder_pid);

/* Debug helper functions */
static void print_interaction_records(void);
static void print_network_status(void);
static void dump_ir(interaction_record_t *ir, const char *label);

/* Global variables for measurements */
static clock_time_t auth_start_wall_time;
static rtimer_clock_t energest_start_cpu, energest_start_transmit, energest_start_listen;

// Flags to ensure measurements are started/stopped correctly for each role per session
static uint8_t initiator_measurement_active = 0;
static uint8_t responder_measurement_active = 0;

/* Resource Handlers */
static void res_registration_handler(coap_message_t *request, coap_message_t *response,
                                     uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void res_authentication_handler(coap_message_t *request, coap_message_t *response,
                                       uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void res_authentication_ack_handler(coap_message_t *request, coap_message_t *response,
                                           uint8_t *buffer, uint16_t preferred_size, int32_t *offset);

/* Response handlers for the process thread */
static void client_registration_handler(coap_message_t *response);
static void client_authentication_step2_handler(coap_message_t *response);
static void client_authentication_step3_handler(coap_message_t *response);

static void print_performance_metrics(const char *role_label, clock_time_t wall_duration_ticks,
                                      rtimer_clock_t cpu_time_ticks,
                                      rtimer_clock_t tx_time_ticks,
                                      rtimer_clock_t rx_time_ticks)
{
    unsigned long wall_duration_ms = (unsigned long)wall_duration_ticks * 1000 / CLOCK_SECOND;
    // RTIMER_SECOND is the number of rtimer ticks per real-time second.
    unsigned long cpu_active_ms = (unsigned long)cpu_time_ticks * 1000 / RTIMER_SECOND;
    // unsigned long radio_tx_ms = (unsigned long)tx_time_ticks * 1000 / RTIMER_SECOND;
    // unsigned long radio_rx_ms = (unsigned long)rx_time_ticks * 1000 / RTIMER_SECOND;

    LOG_INFO("-----------------------------------------------------\n");
    LOG_INFO("IBA Performance Metrics for: %s\n", role_label);
    LOG_INFO("-----------------------------------------------------\n");
    LOG_INFO("Total Authentication Wall-Clock Time: %lu ms\n", wall_duration_ms);
    LOG_INFO("CPU Active Time: %lu ms\n", cpu_active_ms);
    // LOG_INFO("Radio Transmit Time: %lu ms\n", radio_tx_ms);
    // LOG_INFO("Radio Listen (RX) Time: %lu ms\n", radio_rx_ms);
    LOG_INFO("-----------------------------------------------------\n");

    // To calculate actual energy, you'd multiply ms by power (mW) for each state:
    // Example: float energy_cpu_mJ = (cpu_active_ms / 1000.0f) * YOUR_CPU_POWER_MW;
    //          float total_energy_mJ = energy_cpu_mJ + energy_tx_mJ + energy_rx_mJ;
    // LOG_INFO("Estimated Total Energy (placeholder): %.2f mJ\n", total_energy_mJ);
}

/* Debug helper function - improved version */
static void dump_hex(const uint8_t *data, size_t len, const char *prefix)
{

    int i;
    char buffer[128];
    int pos = 0;

    LOG_INFO("%s: ", prefix);
    // LOG_INFO("\n ///ALL DATA: %s///", data);
    for (i = 0; i < len && pos < 120; i++)
    {
        pos += snprintf(buffer + pos, sizeof(buffer) - pos, "%02x", data[i]);
        if ((i + 1) % 16 == 0 && i < len - 1)
        { 
            LOG_INFO_("%s", buffer);
            LOG_INFO_("\n     ");
            pos = 0;
        }
    }

    if (pos > 0)
    {
        LOG_INFO_("%s", buffer);
    }
    LOG_INFO_("\n");
}

/* New function: Print detailed info about an interaction record */
static void dump_ir(interaction_record_t *ir, const char *label)
{
    LOG_INFO("%s: T=%lu, O=%u, OP=%u", label,
             (unsigned long)ir->timestamp, ir->object, ir->operation);
    dump_hex(ir->source, 16, " \n Source");
    dump_hex(ir->dest, 16, "  Dest");
    dump_hex(ir->metadata, 8, "  Metadata");
}

/* Print state of interaction records */
static void print_interaction_records(void)
{
    LOG_INFO("------ INTERACTION RECORDS ------\n");
    for (int i = 0; i < ir_count; i++)
    {
        LOG_INFO("Record %d: timestamp=%lu\n", i, (unsigned long)ir_database[i].timestamp);
        dump_hex(ir_database[i].source, 16, "  Source");
        dump_hex(ir_database[i].dest, 16, "  Dest");
        LOG_INFO("  Object=%u, Operation=%u\n", ir_database[i].object, ir_database[i].operation);
    }
    LOG_INFO("--------------------------------\n");
}

/* Print network status */
static void print_network_status(void)
{
    LOG_INFO("------ NETWORK STATUS ------\n");

    /* Print all IPv6 addresses */
    LOG_INFO("IPv6 Addresses:\n");
    for (int i = 0; i < UIP_DS6_ADDR_NB; i++)
    {
        if (uip_ds6_if.addr_list[i].isused)
        {
            LOG_INFO("- ");
            LOG_INFO_6ADDR(&uip_ds6_if.addr_list[i].ipaddr);
            LOG_INFO_(" (state: %u)\n", uip_ds6_if.addr_list[i].state);
        }
    }

    /* Print all routes */
    LOG_INFO("Routes:\n");
    uip_ds6_route_t *route;
    for (route = uip_ds6_route_head(); route != NULL; route = uip_ds6_route_next(route))
    {
        LOG_INFO("- Route to ");
        LOG_INFO_6ADDR(&route->ipaddr);
        LOG_INFO_(" via ");
        LOG_INFO_6ADDR(uip_ds6_route_nexthop(route));
        LOG_INFO_("\n");
    }

    /* Print neighbors */
    LOG_INFO("Neighbors:\n");
    uip_ds6_nbr_t *nbr;
    for (nbr = uip_ds6_nbr_head(); nbr != NULL; nbr = uip_ds6_nbr_next(nbr))
    {
        LOG_INFO("- Neighbor ");
        LOG_INFO_6ADDR(&nbr->ipaddr);
        LOG_INFO_(" (state: %u)\n", nbr->state);
    }

    LOG_INFO("---------------------------\n");
}

/* Resource declarations */
RESOURCE(res_registration,
         "title=\"IBA Registration\";rt=\"Text\"",
         NULL,                     /* GET */
         res_registration_handler, /* POST */
         NULL,                     /* PUT */
         NULL);                    /* DELETE */

RESOURCE(res_authentication,
         "title=\"IBA Authentication\";rt=\"Text\"",
         NULL,                       /* GET */
         res_authentication_handler, /* POST */
         NULL,                       /* PUT */
         NULL);                      /* DELETE */

RESOURCE(res_authentication_ack,
         "title=\"IBA Authentication ACK\";rt=\"Text\"",
         NULL,                           /* GET */
         res_authentication_ack_handler, /* POST */
         NULL,                           /* PUT */
         NULL);                          /* DELETE */

/* Main process */
PROCESS(iba_client_process, "IBA Client");
AUTOSTART_PROCESSES(&iba_client_process);

/* Create consistent interaction records for authentication */
static void create_consistent_interaction_records(uint8_t *initiator_pid, uint8_t *responder_pid)
{
    LOG_INFO("Creating consistent interaction records for authentication\n");

    // Reset interaction records to avoid conflicts
    ir_count = 0;

    // Use fixed timestamps and values for better consistency
    uint32_t base_timestamp = get_timestamp();

    for (int i = 0; i < 5; i++)
    {
        interaction_record_t record;
        memset(&record, 0, sizeof(interaction_record_t)); // Clear the whole record

        record.timestamp = base_timestamp - i * 60;

        // CRITICAL: Always use initiator as source and responder as destination
        memset(record.source, 0, 16); // Clear buffers first
        memset(record.dest, 0, 16);
        memcpy(record.source, initiator_pid, 16);
        memcpy(record.dest, responder_pid, 16);

        record.object = i + 100;            // Use consistent values
        record.operation = (i % 3) + 1;     // Use consistent values
        memset(record.metadata, i + 10, 8); // Use consistent values

        add_interaction_record(record);
    }

    LOG_INFO("Created %d interaction records\n", ir_count);
}

/* Set up static IPv6 address for the node */
static void set_static_ipv6_address(void)
{
    uip_ipaddr_t ipaddr;

    /* Set a static global IPv6 address */
    uip_ip6addr(&ipaddr, 0xaaaa, 0, 0, 0, 0, 0, 0, node_id);

    /* Add the address to the node */
    uip_ds6_addr_add(&ipaddr, 0, ADDR_MANUAL);

    LOG_INFO("Static IPv6 address configured: ");
    LOG_INFO_6ADDR(&ipaddr);
    LOG_INFO_("\n");

    /* Let RPL handle routing */
    LOG_INFO("Address configured, relying on RPL for routing\n");
}

/* Setup peer endpoint based on node ID */
static void setup_peer_endpoint(void)
{
    if (!is_initiator)
        return;

    uint16_t peer_id = GET_RESPONDER(node_id);

    /* Clear previous settings */
    memset(peer_uri, 0, sizeof(peer_uri));

    /* Select the appropriate endpoint */
    switch (peer_id)
    {
    case NODE_1_ID:
        strcpy(peer_uri, NODE_1_EP);
        strcpy(peer_name, "NODE1");
        break;
    case NODE_2_ID:
        strcpy(peer_uri, NODE_2_EP);
        strcpy(peer_name, "NODE2");
        break;
    case NODE_3_ID:
        strcpy(peer_uri, NODE_3_EP);
        strcpy(peer_name, "NODE3");
        break;
    case NODE_4_ID:
        strcpy(peer_uri, NODE_4_EP);
        strcpy(peer_name, "NODE4");
        break;
    default:
        LOG_ERR("Invalid peer ID: %u\n", peer_id);
        return;
    }

    LOG_INFO("Client %s connecting to server %s\n", node_name, peer_name);
    LOG_INFO("CoAP endpoint: %s\n", peer_uri);

    /* Parse the endpoint */
    coap_endpoint_parse(peer_uri, strlen(peer_uri), &peer_ep);
    peer_ep.port = UIP_HTONS(5683); // Force correct port in network byte order

    LOG_INFO("Peer endpoint corrected with port %d (network byte order)\n", peer_ep.port);
}

/* Utility functions */
static void generate_temporary_id(uint8_t *pid)
{
    // Better seed using both timestamp and node_id for better randomness
    random_init(get_timestamp() + node_id);
    for (int i = 0; i < 16; i++)
    {
        pid[i] = random_rand() & 0xFF;
    }
}

static void hash_data(const uint8_t *data, size_t data_len, uint8_t *output)
{
    /* Use the SHA-256 implementation */
    LOG_INFO("Hashing %u bytes of data\n", (unsigned)data_len);
    dump_hex(data, data_len > 32 ? 32 : data_len, "Hash input (first bytes)");
    sha256(data, data_len, output);
    dump_hex(output, 32, "Hash output");
}

static void add_interaction_record(interaction_record_t record)
{
    if (ir_count < MAX_IR_ENTRIES)
    {
        ir_database[ir_count++] = record;
    }
    else
    {
        /* Shift records to make room */
        for (int i = 0; i < MAX_IR_ENTRIES - 1; i++)
        {
            ir_database[i] = ir_database[i + 1];
        }
        ir_database[MAX_IR_ENTRIES - 1] = record;
    }

    // Log for debugging
    LOG_INFO("Added new interaction record at index %d\n", ir_count - 1);
    dump_ir(&record, "New record");
}

static interaction_record_t get_ir_by_index(int idx)
{
    if (idx >= 0 && idx < ir_count)
    {
        LOG_INFO("Retrieved IR at index %d\n", idx);
        dump_ir(&ir_database[idx], "Retrieved IR");
        return ir_database[idx];
    }
    else
    {
        /* Return empty record if index is invalid */
        LOG_ERR("IR index %d is out of range (max=%d)!\n", idx, ir_count - 1);
        interaction_record_t empty;
        memset(&empty, 0, sizeof(interaction_record_t));
        return empty;
    }
}

static uint32_t get_timestamp(void)
{
    return clock_seconds();
}

/* Prepare registration request */
static void prepare_registration_request(void)
{
    // uint8_t pid[16];

    LOG_INFO("Preparing registration request...\n");

    static uint8_t registration_payload_buffer[16]; // Static buffer

    /* Generate temporary ID */
    // memset(pid, 0, 16); // Clear the buffer first
    // generate_temporary_id(pid);

    memset(registration_payload_buffer, 0, 16);
    generate_temporary_id(registration_payload_buffer);

    /* Store our own PID */
    // memcpy(reg_info.pid, pid, 16);

    memcpy(reg_info.pid, registration_payload_buffer, 16);

    // dump_hex(pid, 16, "Generated temporary ID");
    dump_hex(registration_payload_buffer, 16, "Generated temporary ID for registration_payload_buffer");


    /* Create registration request */
    coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(request, REGISTRATION_URI);

    /* Carefully set payload with exact length and ensure the entire pid is copied */
    // int result = coap_set_payload(request, pid, 16);
    int result = coap_set_payload(request, registration_payload_buffer, 16);
    LOG_INFO("CoAP set_payload result: %d (should be 16)", result);

    /* Update state */
    auth_state = AUTH_REGISTRATION_SENT;
}

/* Prepare authentication step 1 request */
static void prepare_authentication_step1(void)
{
    LOG_INFO("===== PREPARING AUTHENTICATION STEP 1 =====\n");

    /* Debug: check what PID we're using */
    dump_hex(reg_info.pid, 16, "Using stored PID for authentication");
    dump_hex(reg_info.secret, 16, "Using stored Secret for authentication");

    /* Step 1: Prepare {T1, PID_s, M1} */
    uint32_t t1 = get_timestamp();
    LOG_INFO("Current timestamp T1: %lu\n", (unsigned long)t1);

    /* Select random index c0 */
    if (ir_count == 0)
    {
        LOG_ERR("No interaction records available for authentication\n");
        auth_state = AUTH_IDLE;
        should_restart_auth = 0; // Don't auto-retry, need to fix records
        return;
    }

    // Better seed using both timestamp and node_id
    random_init(t1 + node_id);
    stored_c0 = random_rand() % ir_count;
    LOG_INFO("Using IR index c0=%lu (out of %d records)\n", (unsigned long)stored_c0, ir_count);

    // Print the interaction record at c0
    dump_ir(&ir_database[stored_c0], "IR(c0) selected for authentication");

    /* Compute M1 = h(T1||f) ⊕ c0 */
    uint8_t hash_input[20];
    uint8_t hash_output[32];

    // Clear buffers first
    memset(hash_input, 0, sizeof(hash_input));
    memset(hash_output, 0, sizeof(hash_output));

    memcpy(hash_input, &t1, 4);
    memcpy(hash_input + 4, reg_info.secret, 16);

    LOG_INFO("Computing hash for M1 calculation\n");
    dump_hex(hash_input, 20, "Hash input for M1");

    hash_data(hash_input, 20, hash_output);
    dump_hex(hash_output, 32, "Hash output for M1");

    uint32_t m1 = *((uint32_t *)hash_output) ^ stored_c0;
    LOG_INFO("M1 = %lu ⊕ %lu = %lu\n",
             (unsigned long)*((uint32_t *)hash_output),
             (unsigned long)stored_c0,
             (unsigned long)m1);



    /* Prepare message payload */
    // uint8_t auth_payload[24];                      /* 4 (timestamp) + 16 (PID) + 4 (M1) */
    // memset(auth_payload, 0, sizeof(auth_payload)); // Clear the buffer first

    static uint8_t step1_auth_payload_buffer[24];
    memset(step1_auth_payload_buffer, 0, sizeof(step1_auth_payload_buffer));


    // Use network byte order for integers to avoid endianness issues
    uint32_t t1_network = UIP_HTONL(t1);
    uint32_t m1_network = UIP_HTONL(m1);

    // Carefully assemble the payload
    // memcpy(auth_payload, &t1_network, 4);
    // memcpy(auth_payload + 4, reg_info.pid, 16);
    // memcpy(auth_payload + 20, &m1_network, 4);

    memcpy(step1_auth_payload_buffer, &t1_network, 4);
    memcpy(step1_auth_payload_buffer + 4, reg_info.pid, 16);
    memcpy(step1_auth_payload_buffer + 20, &m1_network, 4);


    // LOG_INFO("Authentication Step 1 payload with explicit lengths: T1(4) + PID(16) + M1(4) = %lu bytes", (unsigned long)sizeof(auth_payload));
    // dump_hex(auth_payload, sizeof(auth_payload), "Authentication Step 1 payload");
    LOG_INFO("Authentication Step 1 payload with explicit lengths: T1(4) + PID(16) + M1(4) = %lu bytes", (unsigned long)sizeof(step1_auth_payload_buffer));
    dump_hex(step1_auth_payload_buffer, sizeof(step1_auth_payload_buffer), "Authentication Step 1 payload");
    
    
    /* Create message with explicit length */
    // coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
    // coap_set_header_uri_path(request, AUTHENTICATION_URI);

    coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(request, AUTHENTICATION_URI);

    /* Make sure to set the exact payload length */
    // int result = coap_set_payload(request, auth_payload, sizeof(auth_payload));
    // LOG_INFO("CoAP set_payload result for step 1: %d (should be 24)", result);

    int result = coap_set_payload(request, step1_auth_payload_buffer, sizeof(step1_auth_payload_buffer));
    LOG_INFO("CoAP set_payload result for step 1: %d (should be 24)", result);

    /* Update state */
    auth_state = AUTH_STEP_1_SENT;
    auth_retry_count++; // Increment retry counter

    LOG_INFO("Authentication Step 1 prepared successfully\n");
}

/* Process authentication step 2 and prepare step 3 */
static void process_authentication_step2(void)
{
    LOG_INFO("===== PROCESSING AUTHENTICATION STEP 2 =====\n");

    if (step2_payload_len != 4 + 32 + WINDOW_SIZE * 4)
    {
        LOG_ERR("Invalid authentication step 2 response length: %d (expected %d)\n",
                step2_payload_len, 4 + 32 + WINDOW_SIZE * 4);
        auth_state = AUTH_IDLE;
        should_restart_auth = 1; // Retry auth without re-registering
        return;
    }

    /* Process step 2 response */
    uint32_t t2;
    uint8_t m2[32];
    uint32_t m3_indices[WINDOW_SIZE];

    memcpy(&t2, step2_payload, 4);
    // Convert from network byte order
    t2 = UIP_NTOHL(t2);

    memcpy(m2, step2_payload + 4, 32);
    for (int i = 0; i < WINDOW_SIZE; i++)
    {
        memcpy(&m3_indices[i], step2_payload + 4 + 32 + i * 4, 4);
        // Convert from network byte order
        m3_indices[i] = UIP_NTOHL(m3_indices[i]);
    }

    LOG_INFO("Processing Step 2 data - T2: %lu\n", (unsigned long)t2);
    stored_t2 = t2;

    dump_hex(m2, 32, "Received M2");
    for (int i = 0; i < WINDOW_SIZE; i++)
    {
        LOG_INFO("Received M3[%d]: %lu\n", i, (unsigned long)m3_indices[i]);
    }

    /* Verify M2 */
    uint8_t verify_input[sizeof(uint32_t) + 16 + sizeof(interaction_record_t)];
    uint8_t verify_hash[32];

    // Clear buffers first
    memset(verify_input, 0, sizeof(verify_input));
    memset(verify_hash, 0, sizeof(verify_hash));

    /* Get the IR(c0) record */
    interaction_record_t ir_c0 = get_ir_by_index(stored_c0);

    /* Verify M2 = h(T2||f||IR(c0)) */
    memcpy(verify_input, &t2, sizeof(uint32_t));
    memcpy(verify_input + sizeof(uint32_t), reg_info.secret, 16);
    memcpy(verify_input + sizeof(uint32_t) + 16, &ir_c0, sizeof(interaction_record_t));

    LOG_INFO("Computing M2 verification hash\n");
    hash_data(verify_input, sizeof(verify_input), verify_hash);

    /* Compare computed hash with received M2 */
    if (memcmp(verify_hash, m2, 32) != 0)
    {
        LOG_ERR("Authentication failed: M2 verification failed\n");
        LOG_ERR("Verify input details:\n");
        LOG_ERR("T2: %lu\n", (unsigned long)t2);
        dump_hex(reg_info.secret, 16, "Secret f");
        dump_ir(&ir_c0, "IR(c0)");

        dump_hex(verify_hash, 32, "Computed M2");
        dump_hex(m2, 32, "Received M2");

        auth_state = AUTH_IDLE;
        should_restart_auth = 1; // Retry auth without re-registering
        return;
    }

    LOG_INFO("M2 verification successful, proceeding to step 3\n");

    /* Recover C indices from m3_indices */
    uint32_t c_indices[WINDOW_SIZE];
    uint8_t hash_input2[sizeof(uint32_t) + sizeof(interaction_record_t)];
    uint8_t hash_output2[32];

    // Clear buffers first
    memset(hash_input2, 0, sizeof(hash_input2));
    memset(hash_output2, 0, sizeof(hash_output2));

    /* Build hash input */
    memcpy(hash_input2, &t2, sizeof(uint32_t));
    memcpy(hash_input2 + sizeof(uint32_t), &ir_c0, sizeof(interaction_record_t));

    LOG_INFO("Computing hash for C indices recovery\n");
    hash_data(hash_input2, sizeof(hash_input2), hash_output2);

    /* Recover the C indices */
    for (int i = 0; i < WINDOW_SIZE; i++)
    {
        c_indices[i] = m3_indices[i] ^ *((uint32_t *)hash_output2);

        // Check if index is valid
        if (c_indices[i] >= ir_count)
        {
            LOG_ERR("Invalid recovered index c_%d = %lu (max=%d)\n",
                    i + 1, (unsigned long)c_indices[i], ir_count - 1);
            auth_state = AUTH_IDLE;
            should_restart_auth = 1;
            return;
        }

        LOG_INFO("Recovered c_%d index: %lu\n", i + 1, (unsigned long)c_indices[i]);
    }

    /* Store indices for later verification */
    memcpy(stored_c_indices, c_indices, sizeof(c_indices));

    /* Get the IR(C) records */
    interaction_record_t ir_c[WINDOW_SIZE];
    for (int i = 0; i < WINDOW_SIZE; i++)
    {
        ir_c[i] = get_ir_by_index(c_indices[i]);
        dump_ir(&ir_c[i], "IR(C) record");
    }

    /* Compute the session key SK = h(IR(c0) || IR(C)) */
    uint8_t sk_input[sizeof(interaction_record_t) + WINDOW_SIZE * sizeof(interaction_record_t)];

    // Clear buffer first
    memset(sk_input, 0, sizeof(sk_input));

    memcpy(sk_input, &ir_c0, sizeof(interaction_record_t));
    for (int i = 0; i < WINDOW_SIZE; i++)
    {
        memcpy(sk_input + sizeof(interaction_record_t) + i * sizeof(interaction_record_t),
               &ir_c[i], sizeof(interaction_record_t));
    }

    /* Hash to get session key */
    LOG_INFO("Computing session key\n");
    hash_data(sk_input, sizeof(sk_input), session_key);

    LOG_INFO("Computed session key\n");
    dump_hex(session_key, 32, "Session key");

    /* Update our temporary ID for next session */
    uint8_t hash_input3[16 + sizeof(interaction_record_t)];
    uint8_t new_pid[32];

    // Clear buffers first
    memset(hash_input3, 0, sizeof(hash_input3));
    memset(new_pid, 0, sizeof(new_pid));

    memcpy(hash_input3, reg_info.pid, 16);
    memcpy(hash_input3 + 16, &ir_c0, sizeof(interaction_record_t));

    LOG_INFO("Computing new PID for next session\n");
    hash_data(hash_input3, sizeof(hash_input3), new_pid);

    // Save the current PID for debugging
    uint8_t old_pid[16];
    memcpy(old_pid, reg_info.pid, 16);

    // Update the PID
    memcpy(reg_info.pid, new_pid, 16);

    LOG_INFO("PID updated for next session\n");
    dump_hex(old_pid, 16, "Old PID");
    dump_hex(reg_info.pid, 16, "New PID");

    /* Update state */
    auth_state = AUTH_STEP_2_RECEIVED;

    LOG_INFO("Authentication Step 2 processed successfully\n");
}

/* Prepare authentication step 3 */
static void prepare_authentication_step3(void)
{
    LOG_INFO("===== PREPARING AUTHENTICATION STEP 3 =====\n");

    /* Current timestamp */
    uint32_t t3 = get_timestamp();
    LOG_INFO("Current timestamp T3: %lu\n", (unsigned long)t3);

    /* Get the IR(c0) record */
    interaction_record_t ir_c0 = get_ir_by_index(stored_c0);
    dump_ir(&ir_c0, "IR(c0) for step 3");

    /* Compute M4 = h(T3 || IR(c0) || SK) */
    uint8_t m4_input[sizeof(uint32_t) + sizeof(interaction_record_t) + 32];
    uint8_t m4[32];

    // Clear buffers first
    memset(m4_input, 0, sizeof(m4_input));
    memset(m4, 0, sizeof(m4));

    memcpy(m4_input, &t3, sizeof(uint32_t));
    memcpy(m4_input + sizeof(uint32_t), &ir_c0, sizeof(interaction_record_t));
    memcpy(m4_input + sizeof(uint32_t) + sizeof(interaction_record_t), session_key, 32);

    LOG_INFO("Computing M4 hash\n");
    hash_data(m4_input, sizeof(m4_input), m4);

    LOG_INFO("Prepared M4 for step 3\n");
    dump_hex(m4, 32, "M4 value");

    /* Prepare the step 3 message {T3, M4} */

    memset(step3_payload_buffer, 0, sizeof(step3_payload_buffer));


    // uint8_t payload[sizeof(uint32_t) + 32]; /* T3 + M4 */
    // memset(payload, 0, sizeof(payload));    // Clear the buffer first

    // Convert to network byte order
    // uint32_t t3_network = UIP_HTONL(t3);
    // memcpy(payload, &t3_network, sizeof(uint32_t));
    // memcpy(payload + sizeof(uint32_t), m4, 32);

    uint32_t t3_network = UIP_HTONL(t3);
    memcpy(step3_payload_buffer, &t3_network, sizeof(uint32_t));
    memcpy(step3_payload_buffer + sizeof(uint32_t), m4, 32);

    // dump_hex(payload, sizeof(payload), "Authentication Step 3 payload");

    dump_hex(step3_payload_buffer, sizeof(step3_payload_buffer), "Authentication Step 3 payload");
    
    // coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
    // coap_set_header_uri_path(request, AUTHENTICATION_URI);

    coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(request, AUTHENTICATION_URI); // Correct URI


    // int result = coap_set_payload(request, payload, sizeof(payload));
    // LOG_INFO("CoAP set_payload result: %d (should be 36)", result);

    int result = coap_set_payload(request, step3_payload_buffer, sizeof(step3_payload_buffer)); // Use static buffer
    LOG_INFO("CoAP set_payload result: %d (should be 36)", result);

    /* Update state */
    auth_state = AUTH_STEP_3_SENT;

    LOG_INFO("Authentication Step 3 prepared successfully\n");
}

/* Response handlers */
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

    LOG_INFO("Registration response received, len=%d\n", len);
    dump_hex(payload, len, "Registration response payload");

    if (len == 32)
    {
        /* Extract PID and secret */
        // uint8_t received_pid[16];
        // uint8_t received_secret[16];

        uint8_t received_responder_pid[16];    // PIDd
        uint8_t received_secret[16];           // f
        uint8_t my_original_initiator_pid[16]; // To store PIDs


        /* Clear memory first */
        // memset(received_pid, 0, 16);
        // memset(received_secret, 0, 16);

        // /* Copy data */
        // memcpy(received_pid, payload, 16);
        // memcpy(received_secret, payload + 16, 16);

        memcpy(my_original_initiator_pid, reg_info.pid, 16);

        /* Extract PIDd and secret from response */
        memcpy(received_responder_pid, payload, 16);
        memcpy(received_secret, payload + 16, 16);

        /* Store registration info */
        // memset(reg_info.pid, 0, 16); // Clear the buffer first
        // memset(reg_info.secret, 0, 16);

        // memcpy(reg_info.pid, received_pid, 16);
        // memcpy(reg_info.secret, received_secret, 16);
        // reg_info.is_registered = 1;

        /* Store registration info */
        // Now, reg_info.pid will store PIDd (responder's PID) for use in auth step 1 message
        memcpy(reg_info.pid, received_responder_pid, 16);
        memcpy(reg_info.secret, received_secret, 16);
        reg_info.is_registered = 1;



        /* Create consistent interaction records */
        if (is_initiator)
        {
            // For initiator: My PID is initiator, received PID is responder
            // create_consistent_interaction_records(reg_info.pid, received_pid);
            create_consistent_interaction_records(my_original_initiator_pid, received_responder_pid);
        }
        // else
        // {
        //     // For responder: The received PID is initiator, my PID is responder
        //     // (This shouldn't happen in normal flow but included for completeness)
        //     create_consistent_interaction_records(received_pid, reg_info.pid);
        // }

        LOG_INFO("Registration successful!\n");
        // dump_hex(received_pid, 16, "Received PID");
        // dump_hex(received_secret, 16, "Received Secret");

        dump_hex(received_responder_pid, 16, "Received Responder PID (PIDd)");
        dump_hex(received_secret, 16, "Received Secret (f)");
        dump_hex(my_original_initiator_pid, 16, "My Original Initiator PID (PIDs)");

        /* Print interaction records for debugging */
        print_interaction_records();

        /* Update state */
        auth_state = AUTH_REGISTRATION_DONE;
        auth_retry_count = 0; // Reset auth retry counter
    }
    else
    {
        LOG_ERR("Invalid registration response payload length: %d\n", len);
        auth_state = AUTH_IDLE;
    }
}

static void client_authentication_step2_handler(coap_message_t *response)
{
    if (!response)
    {
        LOG_ERR("Authentication step 1 request timed out\n");
        if (initiator_measurement_active)
        {
            LOG_WARN("Initiator: Step 1 timeout. Aborting active measurement.\n");
            initiator_measurement_active = 0;
        }
        auth_state = AUTH_IDLE;
        should_restart_auth = 1; // Retry auth without re-registering
        return;
    }

    const uint8_t *payload;
    int len = coap_get_payload(response, &payload);

    LOG_INFO("Authentication step 2 response received, len=%d\n", len);

    if (len == 4 + 32 + WINDOW_SIZE * 4)
    {
        /* Store the payload for processing in the main thread */
        memset(step2_payload, 0, sizeof(step2_payload)); // Clear buffer first
        memcpy(step2_payload, payload, len);
        step2_payload_len = len;

        dump_hex(payload, len, "Full Step 2 payload");
        // LOG_INFO("Full step 2 Payload, %s\n", payload);
    }
    else
    {
        LOG_ERR("Invalid authentication step 2 response length: %d (expected %d)\n",
                len, 4 + 32 + WINDOW_SIZE * 4);

        if (initiator_measurement_active)
        {
            LOG_WARN("Initiator: Invalid Step 2 resp. Aborting active measurement.\n");
            initiator_measurement_active = 0;
        }


        auth_state = AUTH_IDLE;
        should_restart_auth = 1; // Retry auth without re-registering

        /* Debug the payload */
        if (len > 0)
        {
            dump_hex(payload, len > 32 ? 32 : len, "Partial response payload");
        }
    }
}

static void client_authentication_step3_handler(coap_message_t *response)
{
    if (!response)
    {
        LOG_ERR("Authentication step 3 request timed out\n");
        if (initiator_measurement_active)
        {
            LOG_WARN("Initiator: Step 3 timeout. Aborting active measurement.\n");
            initiator_measurement_active = 0;
        }
        auth_state = AUTH_IDLE;
        should_restart_auth = 1; // Retry auth without re-registering
        return;
    }

    // LOG_INFO("Authentication step 3 response received\n");
    // LOG_INFO("Authentication completed successfully!\n");
    // auth_state = AUTH_COMPLETE;
    // auth_retry_count = 0;    // Reset retry counter on success
    // should_restart_auth = 0; // Clear restart flag

    // /* Print the session key */
    // dump_hex(session_key, 32, "Final session key");

    LOG_INFO("Authentication step 3 CoAP response received. Code: %u.%02u\n",
             response->code >> 5, response->code & 0x1F);

    if (response->code == CHANGED_2_04)
    { // This is the success code the responder sends
        LOG_INFO("Authentication completed successfully!\n");
        auth_state = AUTH_COMPLETE;
        auth_retry_count = 0;
        should_restart_auth = 0;
        dump_hex(session_key, 32, "Final session key");

        if (initiator_measurement_active)
        {
            clock_time_t auth_end_wall_time = clock_time();
            energest_flush(); // Update before reading final values
            rtimer_clock_t final_cpu = energest_type_time(ENERGEST_TYPE_CPU);
            rtimer_clock_t final_transmit = energest_type_time(ENERGEST_TYPE_TRANSMIT);
            rtimer_clock_t final_listen = energest_type_time(ENERGEST_TYPE_LISTEN);

            print_performance_metrics("Initiator",
                                      auth_end_wall_time - auth_start_wall_time,
                                      final_cpu - energest_start_cpu,
                                      final_transmit - energest_start_transmit,
                                      final_listen - energest_start_listen);
            initiator_measurement_active = 0; // Reset flag after successful measurement
        }
    }
    else
    {
        LOG_ERR("Authentication step 3 FAILED. Responder sent error code %u.%02u.\n",
                response->code >> 5, response->code & 0x1F);

        if (initiator_measurement_active)
        {
            LOG_WARN("Initiator: Step 3 failed by responder. Aborting active measurement.\n");
            initiator_measurement_active = 0; // Reset flag on failure
        }


        const uint8_t *error_payload;
        int len = coap_get_payload(response, &error_payload);
        if (len > 0)
        {
            dump_hex(error_payload, len, "Error payload from responder");
        }
        auth_state = AUTH_IDLE;
        should_restart_auth = 1; // Or decide on a different retry strategy
    }
}

/* Resource handlers implementation */
static void res_registration_handler(coap_message_t *request, coap_message_t *response,
                                     uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    LOG_INFO("Registration handler called\n");
    LOG_INFO("Source address: ");
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    const uint8_t *payload;
    int payload_len = coap_get_payload(request, &payload);

    LOG_INFO("Registration request received, payload_len=%d\n", payload_len);
    dump_hex(payload, payload_len, "Registration request payload");

    /* Check if this is an initial registration request (just a PID) */
    if (payload_len == 16)
    {
        /* Extract the source PID from the request */
        uint8_t source_pid[16];
        memset(source_pid, 0, 16); // Clear the buffer first
        memcpy(source_pid, payload, 16);
        dump_hex(source_pid, 16, "Received source PID");

        /* Generate our temporary ID and secret */
        uint8_t dest_pid[16];
        uint8_t secret[16];

        memset(dest_pid, 0, 16); // Clear buffers first
        memset(secret, 0, 16);

        // Generate consistent IDs
        generate_temporary_id(dest_pid);

        // Generate consistent secret - use a hash of the PIDs
        uint8_t combined_pids[32];
        uint8_t hash_result[32];
        memcpy(combined_pids, source_pid, 16);
        memcpy(combined_pids + 16, dest_pid, 16);
        hash_data(combined_pids, 32, hash_result);
        memcpy(secret, hash_result, 16); // Only use first 16 bytes

        /* Prepare response with {PID_d, f} */
        uint8_t response_payload[32];
        memset(response_payload, 0, 32); // Clear buffer first
        memcpy(response_payload, dest_pid, 16);
        memcpy(response_payload + 16, secret, 16);

        /* Store registration info */
        memset(reg_info.pid, 0, 16); // Clear buffers first
        memset(reg_info.secret, 0, 16);
        memcpy(reg_info.pid, dest_pid, 16);
        memcpy(reg_info.secret, secret, 16);
        reg_info.is_registered = 1;

        /* Create consistent interaction records */
        // For responder: source_pid is initiator, dest_pid is responder
        create_consistent_interaction_records(source_pid, dest_pid);

        LOG_INFO("Registration successful, sending PID and secret\n");
        dump_hex(dest_pid, 16, "Generated PID");
        dump_hex(secret, 16, "Generated Secret");

        /* Debug: print interaction records */
        print_interaction_records();

        /* Set response code and payload */
        coap_set_status_code(response, CREATED_2_01);

        // Pass explicit payload length
        int result = coap_set_payload(response, response_payload, 32);
        LOG_INFO("CoAP set_payload result for registration response: %d (should be 32)", result);
    }
    else
    {
        /* Invalid registration request */
        coap_set_status_code(response, BAD_REQUEST_4_00);
    }
}

static void res_authentication_handler(coap_message_t *request, coap_message_t *response,
                                       uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int payload_len = coap_get_payload(request, &payload);
    uint32_t current_time = get_timestamp();

    LOG_INFO("Authentication request received, payload_len=%d\n", payload_len);
    dump_hex(payload, payload_len > 32 ? 32 : payload_len, "Received authentication payload");

    if (payload_len != 24 && payload_len != (4 + 32) && responder_measurement_active)
    {
        LOG_WARN("Responder: Unexpected payload in auth handler while measurement active. Resetting.\n");
        responder_measurement_active = 0;
    }

    /* Step 1: Source sends {T1, PID_s, M1} */
    if (payload_len == 24)
    { /* 4 (timestamp) + 16 (PID) + 4 (M1) */
        LOG_INFO("===== PROCESSING AUTHENTICATION STEP 1 =====\n");

        if (!responder_measurement_active)
        { // Start measurements for Step 1
            LOG_INFO("Responder: Starting performance measurements.\n");
            auth_start_wall_time = clock_time();
            energest_flush();
            energest_start_cpu = energest_type_time(ENERGEST_TYPE_CPU);
            energest_start_transmit = energest_type_time(ENERGEST_TYPE_TRANSMIT);
            energest_start_listen = energest_type_time(ENERGEST_TYPE_LISTEN);
            responder_measurement_active = 1;
        }


        uint32_t t1;
        uint8_t pid_s[16];
        uint32_t m1;

        /* Extract the payload components with careful buffer handling */
        memcpy(&t1, payload, 4);
        // Convert from network byte order
        t1 = UIP_NTOHL(t1);

        // Use temporary buffer to extract PID to avoid buffer overrun
        memset(pid_s, 0, 16);
        memcpy(pid_s, payload + 4, 16);

        memcpy(&m1, payload + 20, 4);
        // Convert from network byte order
        m1 = UIP_NTOHL(m1);

        LOG_INFO("Authentication Step 1 - T1: %lu\n", (unsigned long)t1);
        dump_hex(pid_s, 16, "Received PID_s");
        dump_hex(reg_info.pid, 16, "Expected PID in responder");
        LOG_INFO("Received M1: %lu\n", (unsigned long)m1);

        /* Check timestamp freshness */
        if (current_time - t1 > TIMESTAMP_DELTA )
        {
            LOG_INFO("Authentication failed: Timestamp expired, %lu - %lu = %lu > %d\n",
                     (unsigned long)current_time, (unsigned long)t1,
                     (unsigned long)(current_time - t1), TIMESTAMP_DELTA);

            if (responder_measurement_active)
            {
                LOG_WARN("Responder: Step 1 validation failed. Aborting active measurement.\n");
                responder_measurement_active = 0; // Reset on failure
            }
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

        /* Check if the PID matches our stored one - debug each byte */
        LOG_INFO("PID comparison (byte by byte):");
        int pid_match = 1;
        for (int i = 0; i < 16; i++)
        {
            if (pid_s[i] != reg_info.pid[i])
            {
                LOG_INFO("  Byte %d: %02x != %02x (mismatch)", i, pid_s[i], reg_info.pid[i]);
                pid_match = 0;
            }
            else
            {
                LOG_INFO("  Byte %d: %02x == %02x (match)", i, pid_s[i], reg_info.pid[i]);
            }
        }

        if (!pid_match)
        {
            LOG_INFO("Authentication failed: Unknown PID\n");
            dump_hex(pid_s, 16, "Received PID");
            dump_hex(reg_info.pid, 16, "Expected PID");
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }
        else
        {
            LOG_INFO("PID verification successful!");
        }

        /* Compute c0 = M1 ⊕ h(T1||f) */
        uint8_t hash_input[20];
        uint8_t hash_output[32];

        // Clear buffers first
        memset(hash_input, 0, sizeof(hash_input));
        memset(hash_output, 0, sizeof(hash_output));

        memcpy(hash_input, &t1, 4);
        memcpy(hash_input + 4, reg_info.secret, 16);

        LOG_INFO("Computing hash for c0 recovery\n");
        dump_hex(hash_input, 20, "Hash input");
        hash_data(hash_input, 20, hash_output);

        uint32_t c0 = m1 ^ *((uint32_t *)hash_output);
        LOG_INFO("Decoded c0 = %lu ⊕ %lu = %lu\n",
                 (unsigned long)m1,
                 (unsigned long)*((uint32_t *)hash_output),
                 (unsigned long)c0);

        if (c0 >= ir_count)
        {
            LOG_INFO("Authentication failed: Invalid IR index c0=%lu, ir_count=%d\n",
                     (unsigned long)c0, ir_count);
            if (responder_measurement_active)
            {
                LOG_WARN("Responder: Invalid c0 in Step 1. Aborting active measurement.\n");
                responder_measurement_active = 0; // Reset on failure
            }
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

        LOG_INFO("Decoded c0 index: %lu\n", (unsigned long)c0);
        dump_ir(&ir_database[c0], "IR(c0) record");

        /* Step 2: Generate response {T2, M2, M3} */
        uint32_t t2 = current_time;
        LOG_INFO("Current timestamp T2: %lu\n", (unsigned long)t2);

        /* Get the interaction record at index c0 */
        interaction_record_t ir_c0 = get_ir_by_index(c0);

        /* Compute M2 = h(T2||f||IR(c0)) */
        uint8_t m2_input[sizeof(uint32_t) + 16 + sizeof(interaction_record_t)];
        uint8_t m2[32];

        // Clear buffers first
        memset(m2_input, 0, sizeof(m2_input));
        memset(m2, 0, sizeof(m2));

        memcpy(m2_input, &t2, sizeof(uint32_t));
        memcpy(m2_input + sizeof(uint32_t), reg_info.secret, 16);
        memcpy(m2_input + sizeof(uint32_t) + 16, &ir_c0, sizeof(interaction_record_t));

        LOG_INFO("Computing M2 hash\n");
        hash_data(m2_input, sizeof(m2_input), m2);

        /* Generate window of size n and indices C = [c1, c2, ..., cn] */
        uint32_t c_indices[WINDOW_SIZE];
        uint32_t m3[WINDOW_SIZE];

        // Better seeding for random numbers
        random_init(t2 + node_id);

        for (int i = 0; i < WINDOW_SIZE; i++)
        {
            /* Select random indices different from c0 and each other */
            do
            {
                c_indices[i] = random_rand() % ir_count;
            } while (c_indices[i] == c0 || (i > 0 && c_indices[i] == c_indices[i - 1]));

            LOG_INFO("Selected IR index c_%d: %lu\n", i + 1, (unsigned long)c_indices[i]);
            dump_ir(&ir_database[c_indices[i]], "IR(c) record");

            /* Compute m_i = h(T2||IR(c0)) ⊕ c_i */
            uint8_t hash_input2[sizeof(uint32_t) + sizeof(interaction_record_t)];
            uint8_t hash_output2[32];

            // Clear buffers first
            memset(hash_input2, 0, sizeof(hash_input2));
            memset(hash_output2, 0, sizeof(hash_output2));

            memcpy(hash_input2, &t2, sizeof(uint32_t));
            memcpy(hash_input2 + sizeof(uint32_t), &ir_c0, sizeof(interaction_record_t));

            LOG_INFO("Computing hash for M3 calculation\n");
            hash_data(hash_input2, sizeof(hash_input2), hash_output2);

            m3[i] = c_indices[i] ^ *((uint32_t *)hash_output2);

            LOG_INFO("Selected c_%d index: %lu, encoded as M3[%d]: %lu\n",
                     i + 1, (unsigned long)c_indices[i], i, (unsigned long)m3[i]);
        }

        /* Prepare response payload {T2, M2, M3} */
        uint8_t response_payload[4 + 32 + WINDOW_SIZE * 4];
        memset(response_payload, 0, sizeof(response_payload)); // Clear buffer first

        // Use network byte order for integers
        uint32_t t2_network = UIP_HTONL(t2);
        memcpy(response_payload, &t2_network, 4);
        memcpy(response_payload + 4, m2, 32);

        for (int i = 0; i < WINDOW_SIZE; i++)
        {
            uint32_t m3_network = UIP_HTONL(m3[i]);
            memcpy(response_payload + 4 + 32 + i * 4, &m3_network, 4);
        }

        LOG_INFO("Authentication Step 2 response payload total length: %lu bytes", (unsigned long)sizeof(response_payload));
        dump_hex(response_payload, sizeof(response_payload), "Authentication Step 2 response payload");

        /* Set response code and payload */
        coap_set_status_code(response, CONTENT_2_05);

        // Pass explicit payload length
        int result = coap_set_payload(response, response_payload, sizeof(response_payload));
        LOG_INFO("CoAP set_payload result for response: %d (should be 48)", result);

        /* Store the c0 and c_indices for later verification */
        stored_c0 = c0;
        stored_t2 = t2;
        memcpy(stored_c_indices, c_indices, sizeof(c_indices));

        LOG_INFO("Authentication step 2 completed, sent {T2, M2, M3}\n");
    }
    /* Step 3: Source validates and computes session key, sends {T3, M4} */
    else if (payload_len == 4 + 32)
    { /* 4 (timestamp) + 32 (M4) */
        LOG_INFO("===== PROCESSING AUTHENTICATION STEP 3 =====\n");

        if (!responder_measurement_active)
        {
            // This case should ideally not happen if Step 1 was processed correctly
            // and flag was set. Log a warning.
            LOG_WARN("Responder: Received Step 3 but measurement was not active. Something is wrong.\n");
            // Optionally, start measurement here if you want to measure only Step 3 in this scenario.
            // For now, we assume measurement started at Step 1.
        }

        uint32_t t3;
        uint8_t m4[32];

        /* Extract the payload components */
        memcpy(&t3, payload, 4);
        // Convert from network byte order
        t3 = UIP_NTOHL(t3);

        memcpy(m4, payload + 4, 32);

        LOG_INFO("Authentication Step 3 - T3: %lu\n", (unsigned long)t3);
        dump_hex(m4, 32, "Received M4");

        /* Check timestamp freshness */
        if (current_time - t3 > TIMESTAMP_DELTA)
        {
            LOG_INFO("Authentication failed: Timestamp expired, %lu - %lu = %lu > %d\n",
                     (unsigned long)current_time, (unsigned long)t3,
                     (unsigned long)(current_time - t3), TIMESTAMP_DELTA);

            if (responder_measurement_active)
            {
                LOG_WARN("Responder: Step 3 timestamp expired. Aborting active measurement.\n");
                responder_measurement_active = 0; // Reset on failure
            }
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

        /* Get the IR(c0) record */
        interaction_record_t ir_c0 = get_ir_by_index(stored_c0);
        dump_ir(&ir_c0, "IR(c0) for step 3");

        /* Get the IR(C) records */
        interaction_record_t ir_c[WINDOW_SIZE];
        for (int i = 0; i < WINDOW_SIZE; i++)
        {
            ir_c[i] = get_ir_by_index(stored_c_indices[i]);
            dump_ir(&ir_c[i], "IR(C) record");
        }

        /* Compute the session key SK = h(IR(c0) || IR(C)) */
        uint8_t sk_input[sizeof(interaction_record_t) + WINDOW_SIZE * sizeof(interaction_record_t)];

        // Clear buffer first
        memset(sk_input, 0, sizeof(sk_input));

        memcpy(sk_input, &ir_c0, sizeof(interaction_record_t));
        for (int i = 0; i < WINDOW_SIZE; i++)
        {
            memcpy(sk_input + sizeof(interaction_record_t) + i * sizeof(interaction_record_t),
                   &ir_c[i], sizeof(interaction_record_t));
        }

        /* Hash to get session key */
        LOG_INFO("Computing session key\n");
        hash_data(sk_input, sizeof(sk_input), session_key);
        dump_hex(session_key, 32, "Session key");

        /* Verify M4 = h(T3 || IR(c0) || SK) */
        uint8_t m4_input[sizeof(uint32_t) + sizeof(interaction_record_t) + 32];
        uint8_t verify_m4[32];

        // Clear buffers first
        memset(m4_input, 0, sizeof(m4_input));
        memset(verify_m4, 0, sizeof(verify_m4));

        memcpy(m4_input, &t3, sizeof(uint32_t));
        memcpy(m4_input + sizeof(uint32_t), &ir_c0, sizeof(interaction_record_t));
        memcpy(m4_input + sizeof(uint32_t) + sizeof(interaction_record_t), session_key, 32);

        LOG_INFO("Computing M4 verification hash\n");
        hash_data(m4_input, sizeof(m4_input), verify_m4);

        /* Compare the computed M4 with the received one */
        if (memcmp(verify_m4, m4, 32) != 0)
        {
            LOG_INFO("Authentication failed: M4 verification failed\n");
            dump_hex(verify_m4, 32, "Computed M4");
            dump_hex(m4, 32, "Received M4");

            if (responder_measurement_active)
            {
                LOG_WARN("Responder: M4 verification failed. Aborting active measurement.\n");
                responder_measurement_active = 0; // Reset on failure
            }
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

        /* Update PID for next session */
        /* PID_s_new = h(PID_s||IR(c0)) */
        uint8_t hash_input3[16 + sizeof(interaction_record_t)];
        uint8_t new_pid[32];

        // Clear buffers first
        memset(hash_input3, 0, sizeof(hash_input3));
        memset(new_pid, 0, sizeof(new_pid));

        memcpy(hash_input3, reg_info.pid, 16);
        memcpy(hash_input3 + 16, &ir_c0, sizeof(interaction_record_t));

        LOG_INFO("Computing new PID for next session\n");
        hash_data(hash_input3, sizeof(hash_input3), new_pid);

        // Save the current PID for debugging
        uint8_t old_pid[16];
        memcpy(old_pid, reg_info.pid, 16);

        // Update the PID
        memcpy(reg_info.pid, new_pid, 16);

        LOG_INFO("Authentication successful! Session key established.\n");
        dump_hex(session_key, 32, "Session key");
        dump_hex(old_pid, 16, "Old PID");
        dump_hex(reg_info.pid, 16, "Updated PID for next session");

        if (responder_measurement_active)
        {
            clock_time_t auth_end_wall_time = clock_time();
            energest_flush();
            rtimer_clock_t final_cpu = energest_type_time(ENERGEST_TYPE_CPU);
            rtimer_clock_t final_transmit = energest_type_time(ENERGEST_TYPE_TRANSMIT);
            rtimer_clock_t final_listen = energest_type_time(ENERGEST_TYPE_LISTEN);

            print_performance_metrics("Responder",
                                      auth_end_wall_time - auth_start_wall_time,
                                      final_cpu - energest_start_cpu,
                                      final_transmit - energest_start_transmit,
                                      final_listen - energest_start_listen);
            responder_measurement_active = 0; // Reset flag after successful measurement
        }

        coap_set_status_code(response, CHANGED_2_04);
    }
    else
    {
        /* Invalid authentication message */
        LOG_INFO("Invalid authentication message, payload length: %d\n", payload_len);

        if (responder_measurement_active)
        {
            LOG_WARN("Responder: Invalid auth message. Aborting active measurement.\n");
            responder_measurement_active = 0; // Reset on unexpected message
        }
        coap_set_status_code(response, BAD_REQUEST_4_00);
    }
}

static void res_authentication_ack_handler(coap_message_t *request, coap_message_t *response,
                                           uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    LOG_INFO("Authentication ACK received\n");
    coap_set_status_code(response, CHANGED_2_04);
}


/* Main process */
PROCESS_THREAD(iba_client_process, ev, data)
{
    PROCESS_BEGIN();

    /* Initialize node information */
    is_initiator = IS_INITIATOR(node_id);

    /* Set node name */
    sprintf(node_name, "NODE%u", node_id);

    LOG_INFO("Starting IBA Client - Node ID: %u (%s), Role: %s\n",
             node_id, node_name, is_initiator ? "Initiator" : "Responder");

    /* Initialize registration info */
    memset(&reg_info, 0, sizeof(registration_info_t));

    /* Set static IP address */
    set_static_ipv6_address();

    /* Activate CoAP resources */
    coap_activate_resource(&res_registration, REGISTRATION_URI);
    coap_activate_resource(&res_authentication, AUTHENTICATION_URI);
    coap_activate_resource(&res_authentication_ack, ACK_URI);

    /* Print network status */
    print_network_status();

    /* Wait for network to stabilize */
    etimer_set(&state_timer, CLOCK_SECOND * 10);
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&state_timer));

    /* For initiator nodes, set up destination endpoint */
    if (is_initiator)
    {
        setup_peer_endpoint();
    }

    /* Set initial state timer and debug timer */
    etimer_set(&state_timer, CLOCK_SECOND * 5);
    etimer_set(&debug_timer, CLOCK_SECOND * 60);

    /* Main loop - state machine pattern without switch statement */
    while (1)
    {
        PROCESS_YIELD();

        if (etimer_expired(&debug_timer))
        {
            /* Print debug information periodically */
            print_network_status();
            print_interaction_records();
            etimer_reset(&debug_timer);
        }

        if (etimer_expired(&state_timer))
        {
            /* Handle different states without using switch */
            if (is_initiator)
            {

                if (auth_state == AUTH_IDLE && initiator_measurement_active && reg_info.is_registered)
                {
                    LOG_WARN("Initiator: Auth likely failed or timed out, resetting active measurement.\n");
                    initiator_measurement_active = 0;
                }

                if (auth_state == AUTH_IDLE && !reg_info.is_registered)
                {
                    /* Only register if not already registered */
                    LOG_INFO("Starting registration...\n");
                    prepare_registration_request();
                    COAP_BLOCKING_REQUEST(&peer_ep, request, client_registration_handler);
                    etimer_set(&state_timer, CLOCK_SECOND * 5);
                }
                else if ((auth_state == AUTH_IDLE && reg_info.is_registered) ||
                         (should_restart_auth && auth_retry_count < MAX_TRIES))
                {
                    /* Retry authentication if already registered or explicit restart requested */
                    should_restart_auth = 0; // Clear restart flag
                    LOG_INFO("Starting/retrying authentication (attempt %d/%d)...\n",
                             auth_retry_count + 1, MAX_TRIES);

                    if (!initiator_measurement_active)
                    { // Start measurements only once per full attempt
                        LOG_INFO("Initiator: Starting performance measurements for authentication.\n");
                        auth_start_wall_time = clock_time();
                        energest_flush(); // Update energest values before reading
                        energest_start_cpu = energest_type_time(ENERGEST_TYPE_CPU);
                        energest_start_transmit = energest_type_time(ENERGEST_TYPE_TRANSMIT);
                        energest_start_listen = energest_type_time(ENERGEST_TYPE_LISTEN);
                        initiator_measurement_active = 1;
                    }


                    prepare_authentication_step1();
                    COAP_BLOCKING_REQUEST(&peer_ep, request, client_authentication_step2_handler);
                    etimer_set(&state_timer, CLOCK_SECOND * 5);
                }
                else if (auth_state == AUTH_REGISTRATION_DONE)
                {
                    /* Start authentication process */
                    LOG_INFO("Starting authentication after registration...\n");
                    prepare_authentication_step1();
                    COAP_BLOCKING_REQUEST(&peer_ep, request, client_authentication_step2_handler);
                    etimer_set(&state_timer, CLOCK_SECOND * 5);
                }
                else if (auth_state == AUTH_STEP_1_SENT && step2_payload_len > 0)
                {
                    /* Process step 2 response */
                    process_authentication_step2();
                    step2_payload_len = 0; /* Reset to prevent reprocessing */
                    etimer_set(&state_timer, CLOCK_SECOND * 2);
                }
                else if (auth_state == AUTH_STEP_2_RECEIVED)
                {
                    /* Send authentication step 3 */
                    prepare_authentication_step3();
                    COAP_BLOCKING_REQUEST(&peer_ep, request, client_authentication_step3_handler);
                    etimer_set(&state_timer, CLOCK_SECOND * 5);
                }
                else if (auth_state == AUTH_COMPLETE)
                {
                    /* Authentication completed */
                    LOG_INFO("Authentication completed! Using session key for secure communication.\n");
                    /* Longer timer for the completed state */
                    etimer_set(&state_timer, CLOCK_SECOND * 60);
                }
                else if (auth_retry_count >= MAX_TRIES)
                {
                    /* If max retries reached, reset and start over */
                    LOG_ERR("Authentication failed after %d attempts, restarting...\n", MAX_TRIES);
                    if (initiator_measurement_active)
                    {
                        LOG_WARN("Initiator: Max retries. Aborting active measurement.\n");
                        initiator_measurement_active = 0; // Reset flag on failure
                    }
                    auth_state = AUTH_IDLE;
                    auth_retry_count = 0;
                    reg_info.is_registered = 0; // Force re-registration
                    etimer_set(&state_timer, CLOCK_SECOND * 10);
                }
                else
                {
                    /* Waiting state */
                    etimer_set(&state_timer, CLOCK_SECOND * 5);
                }
            }
            else
            {
                /* Responder just waits for requests */
                LOG_INFO("Node %u (%s) - Responder ready and waiting for requests.\n",
                         node_id, node_name);
                etimer_set(&state_timer, CLOCK_SECOND * 30);
            }

            /* Print status */
            LOG_INFO("Node %u (%s) Status: %s, Auth state: %d\n",
                     node_id, node_name,
                     reg_info.is_registered ? "Registered" : "Not registered",
                     auth_state);
        }
    }

    PROCESS_END();
}