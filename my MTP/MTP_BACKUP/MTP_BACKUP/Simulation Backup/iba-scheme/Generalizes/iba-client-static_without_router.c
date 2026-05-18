/* ------------------------------ CLIENT NODE ------------------------------ */
/* File: iba-client-static.c */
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
#define WINDOW_SIZE 3     /* n in the IBA scheme */
#define TIMESTAMP_DELTA 5 /* ΔT in seconds */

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

/* Authentication state variables */
static uint32_t stored_c0;                              /* Stored c0 index from step 1 */
static uint32_t stored_t2;                              /* Stored t2 from step 2 */
static uint32_t stored_c_indices[WINDOW_SIZE];          /* Stored c indices from step 2 */
static uint8_t step2_payload[4 + 32 + WINDOW_SIZE * 4]; /* Stored step 2 payload */
static int step2_payload_len = 0;
static coap_message_t request[1]; /* Global request message */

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

/* Debug helper function */
static void dump_hex(const uint8_t *data, size_t len, const char *prefix)
{
    LOG_INFO("%s: ", prefix);
    for (size_t i = 0; i < len; i++)
    {
        LOG_INFO_("%02x", data[i]);
        if ((i + 1) % 16 == 0 && i < len - 1)
        {
            LOG_INFO_("\n     ");
        }
    }
    LOG_INFO_("\n");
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
    random_init(get_timestamp());
    for (int i = 0; i < 16; i++)
    {
        pid[i] = random_rand() & 0xFF;
    }
}

static void hash_data(const uint8_t *data, size_t data_len, uint8_t *output)
{
    /* Use the SHA-256 implementation */
    sha256(data, data_len, output);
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
}

static interaction_record_t get_ir_by_index(int idx)
{
    if (idx >= 0 && idx < ir_count)
    {
        return ir_database[idx];
    }
    else
    {
        /* Return empty record if index is invalid */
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
    uint8_t pid[16];

    LOG_INFO("Preparing registration request...\n");

    /* Generate temporary ID */
    generate_temporary_id(pid);
    dump_hex(pid, 16, "Generated temporary ID");

    /* Create registration request */
    coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(request, REGISTRATION_URI);
    coap_set_payload(request, pid, 16);

    /* Update state */
    auth_state = AUTH_REGISTRATION_SENT;
}

/* Prepare authentication step 1 request */
static void prepare_authentication_step1(void)
{
    LOG_INFO("Preparing authentication step 1 request...\n");

    LOG_INFO("Using stored PID for authentication:");
    dump_hex(reg_info.pid, 16, "PID being sent");

    /* Step 1: Prepare {T1, PID_s, M1} */
    uint32_t t1 = get_timestamp();

    /* Select random index c0 */
    stored_c0 = random_rand() % ir_count;
    LOG_INFO("Using IR index c0=%lu\n", (unsigned long)stored_c0);

    /* Compute M1 = h(T1||f) ⊕ c0 */
    uint8_t hash_input[20];
    uint8_t hash_output[32];
    memcpy(hash_input, &t1, 4);
    memcpy(hash_input + 4, reg_info.secret, 16);
    hash_data(hash_input, 20, hash_output);

    uint32_t m1 = *((uint32_t *)hash_output) ^ stored_c0;

    /* Prepare message payload */
    uint8_t auth_payload[24]; /* 4 (timestamp) + 16 (PID) + 4 (M1) */
    memcpy(auth_payload, &t1, 4);
    memcpy(auth_payload + 4, reg_info.pid, 16);
    memcpy(auth_payload + 20, &m1, 4);

    /* Create message */
    coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(request, AUTHENTICATION_URI);
    coap_set_payload(request, auth_payload, sizeof(auth_payload));

    /* Update state */
    auth_state = AUTH_STEP_1_SENT;
}

/* Process authentication step 2 and prepare step 3 */
static void process_authentication_step2(void)
{
    if (step2_payload_len != 4 + 32 + WINDOW_SIZE * 4)
    {
        LOG_ERR("Invalid authentication step 2 response length: %d\n", step2_payload_len);
        auth_state = AUTH_IDLE;
        return;
    }

    /* Process step 2 response */
    uint32_t t2;
    uint8_t m2[32];
    uint32_t m3_indices[WINDOW_SIZE];

    memcpy(&t2, step2_payload, 4);
    memcpy(m2, step2_payload + 4, 32);
    for (int i = 0; i < WINDOW_SIZE; i++)
    {
        memcpy(&m3_indices[i], step2_payload + 4 + 32 + i * 4, 4);
    }

    LOG_INFO("Processing Step 2 data - T2: %lu\n", (unsigned long)t2);
    stored_t2 = t2;

    /* Verify M2 */
    uint8_t verify_input[sizeof(uint32_t) + 16 + sizeof(interaction_record_t)];
    uint8_t verify_hash[32];

    /* Get the IR(c0) record */
    interaction_record_t ir_c0 = get_ir_by_index(stored_c0);

    /* Verify M2 = h(T2||f||IR(c0)) */
    memcpy(verify_input, &t2, sizeof(uint32_t));
    memcpy(verify_input + sizeof(uint32_t), reg_info.secret, 16);
    memcpy(verify_input + sizeof(uint32_t) + 16, &ir_c0, sizeof(interaction_record_t));

    hash_data(verify_input, sizeof(verify_input), verify_hash);

    /* Compare computed hash with received M2 */
    if (memcmp(verify_hash, m2, 32) != 0)
    {
        LOG_ERR("Authentication failed: M2 verification failed\n");
        auth_state = AUTH_IDLE;
        return;
    }

    LOG_INFO("M2 verification successful, proceeding to step 3\n");

    /* Recover C indices from m3_indices */
    uint32_t c_indices[WINDOW_SIZE];
    uint8_t hash_input2[sizeof(uint32_t) + sizeof(interaction_record_t)];
    uint8_t hash_output2[32];

    /* Build hash input */
    memcpy(hash_input2, &t2, sizeof(uint32_t));
    memcpy(hash_input2 + sizeof(uint32_t), &ir_c0, sizeof(interaction_record_t));
    hash_data(hash_input2, sizeof(hash_input2), hash_output2);

    /* Recover the C indices */
    for (int i = 0; i < WINDOW_SIZE; i++)
    {
        c_indices[i] = m3_indices[i] ^ *((uint32_t *)hash_output2);
        LOG_INFO("Recovered c_%d index: %lu\n", i + 1, (unsigned long)c_indices[i]);
    }

    /* Store indices for later verification */
    memcpy(stored_c_indices, c_indices, sizeof(c_indices));

    /* Get the IR(C) records */
    interaction_record_t ir_c[WINDOW_SIZE];
    for (int i = 0; i < WINDOW_SIZE; i++)
    {
        ir_c[i] = get_ir_by_index(c_indices[i]);
    }

    /* Compute the session key SK = h(IR(c0) || IR(C)) */
    uint8_t sk_input[sizeof(interaction_record_t) + WINDOW_SIZE * sizeof(interaction_record_t)];
    memcpy(sk_input, &ir_c0, sizeof(interaction_record_t));
    for (int i = 0; i < WINDOW_SIZE; i++)
    {
        memcpy(sk_input + sizeof(interaction_record_t) + i * sizeof(interaction_record_t),
               &ir_c[i], sizeof(interaction_record_t));
    }

    /* Hash to get session key */
    hash_data(sk_input, sizeof(sk_input), session_key);

    LOG_INFO("Computed session key\n");
    dump_hex(session_key, 32, "Session key");

    /* Update our temporary ID for next session */
    uint8_t hash_input3[16 + sizeof(interaction_record_t)];
    uint8_t new_pid[32];

    memcpy(hash_input3, reg_info.pid, 16);
    memcpy(hash_input3 + 16, &ir_c0, sizeof(interaction_record_t));

    hash_data(hash_input3, sizeof(hash_input3), new_pid);
    memcpy(reg_info.pid, new_pid, 16);

    LOG_INFO("PID updated for next session\n");
    dump_hex(reg_info.pid, 16, "New PID");

    /* Update state */
    auth_state = AUTH_STEP_2_RECEIVED;
}

/* Prepare authentication step 3 */
static void prepare_authentication_step3(void)
{
    /* Current timestamp */
    uint32_t t3 = get_timestamp();

    /* Get the IR(c0) record */
    interaction_record_t ir_c0 = get_ir_by_index(stored_c0);

    /* Compute M4 = h(T3 || IR(c0) || SK) */
    uint8_t m4_input[sizeof(uint32_t) + sizeof(interaction_record_t) + 32];
    uint8_t m4[32];

    memcpy(m4_input, &t3, sizeof(uint32_t));
    memcpy(m4_input + sizeof(uint32_t), &ir_c0, sizeof(interaction_record_t));
    memcpy(m4_input + sizeof(uint32_t) + sizeof(interaction_record_t), session_key, 32);

    hash_data(m4_input, sizeof(m4_input), m4);

    LOG_INFO("Prepared M4 for step 3\n");

    /* Prepare the step 3 message {T3, M4} */
    uint8_t payload[sizeof(uint32_t) + 32]; /* T3 + M4 */
    memcpy(payload, &t3, sizeof(uint32_t));
    memcpy(payload + sizeof(uint32_t), m4, 32);

    coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(request, AUTHENTICATION_URI);
    coap_set_payload(request, payload, sizeof(payload));

    /* Update state */
    auth_state = AUTH_STEP_3_SENT;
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

    if (len == 32)
    {
        /* Extract PID and secret */
        uint8_t received_pid[16];
        uint8_t received_secret[16];
        memcpy(received_pid, payload, 16);
        memcpy(received_secret, payload + 16, 16);

        /* Store registration info */
        memset(reg_info.pid, 0, 16); // Clear the buffer first
        memset(reg_info.secret, 0, 16);
        memcpy(reg_info.pid, received_pid, 16);
        memcpy(reg_info.secret, received_secret, 16);
        reg_info.is_registered = 1;

        /* Create some sample interaction records */
        for (int i = 0; i < 5; i++)
        {
            interaction_record_t record;
            record.timestamp = get_timestamp() - i * 60;

            /* Fix: Use exact copied PIDs for records, not memory overlays */
            memset(record.source, 0, 16); // Clear buffers first
            memset(record.dest, 0, 16);
            memcpy(record.source, reg_info.pid, 16);
            memcpy(record.dest, received_pid, 16);

            record.object = i;
            record.operation = i % 3;
            memset(record.metadata, i, 8);
            add_interaction_record(record);
        }

        LOG_INFO("Registration successful!\n");
        dump_hex(received_pid, 16, "Received PID");
        dump_hex(received_secret, 16, "Received Secret");

        /* Update state */
        auth_state = AUTH_REGISTRATION_DONE;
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
        auth_state = AUTH_IDLE;
        return;
    }

    const uint8_t *payload;
    int len = coap_get_payload(response, &payload);

    LOG_INFO("Authentication step 2 response received, len=%d\n", len);

    if (len == 4 + 32 + WINDOW_SIZE * 4)
    {
        /* Store the payload for processing in the main thread */
        memcpy(step2_payload, payload, len);
        step2_payload_len = len;
    }
    else
    {
        LOG_ERR("Invalid authentication step 2 response length: %d\n", len);
        auth_state = AUTH_IDLE;
    }
}

static void client_authentication_step3_handler(coap_message_t *response)
{
    if (!response)
    {
        LOG_ERR("Authentication step 3 request timed out\n");
        auth_state = AUTH_IDLE;
        return;
    }

    LOG_INFO("Authentication step 3 response received\n");
    LOG_INFO("Authentication completed successfully!\n");
    auth_state = AUTH_COMPLETE;

    /* Print the session key */
    dump_hex(session_key, 32, "Final session key");
}

/* Resource handlers implementation */
static void res_registration_handler(coap_message_t *request, coap_message_t *response,
                                     uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{

    LOG_INFO("Authentication Step 1 - T1: %lu\n", (unsigned long)t1);
    dump_hex(pid_s, 16, "Received PID_s");
    dump_hex(reg_info.pid, 16, "Expected PID in responder");

    LOG_INFO("Registration handler called\n");
    LOG_INFO("Source address: ");
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    const uint8_t *payload;
    int payload_len = coap_get_payload(request, &payload);

    LOG_INFO("Registration request received, payload_len=%d\n", payload_len);

    /* Check if this is an initial registration request (just a PID) */
    if (payload_len == 16)
    {
        /* Extract the source PID from the request */
        uint8_t source_pid[16];
        memcpy(source_pid, payload, 16);

        /* Generate our temporary ID and secret */
        uint8_t dest_pid[16];
        uint8_t secret[16];
        generate_temporary_id(dest_pid);

        random_init(get_timestamp());
        for (int i = 0; i < 16; i++)
        {
            secret[i] = random_rand() & 0xFF;
        }

        /* Prepare response with {PID_d, f} */
        uint8_t response_payload[32];
        memcpy(response_payload, dest_pid, 16);
        memcpy(response_payload + 16, secret, 16);

        /* Store registration info */
        memcpy(reg_info.pid, source_pid, 16);
        memcpy(reg_info.secret, secret, 16);
        reg_info.is_registered = 1;

        /* Simulate some interaction records for testing */
        for (int i = 0; i < 5; i++)
        {
            interaction_record_t record;
            record.timestamp = get_timestamp() - i * 60;
            /* Use the actual addresses in a real implementation */
            memcpy(record.source, dest_pid, 16);
            memcpy(record.dest, source_pid, 16);
            record.object = i;
            record.operation = i % 3;
            memset(record.metadata, i, 8);
            add_interaction_record(record);
        }

        LOG_INFO("Registration successful, sending PID and secret\n");
        dump_hex(dest_pid, 16, "Generated PID");
        dump_hex(secret, 16, "Generated Secret");

        /* Set response code and payload */
        coap_set_status_code(response, CREATED_2_01);
        coap_set_payload(response, response_payload, 32);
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

    /* Step 1: Source sends {T1, PID_s, M1} */
    if (payload_len == 24)
    { /* 4 (timestamp) + 16 (PID) + 4 (M1) */
        uint32_t t1;
        uint8_t pid_s[16];
        uint32_t m1;

        /* Extract the payload components */
        memcpy(&t1, payload, 4);
        memcpy(pid_s, payload + 4, 16);
        memcpy(&m1, payload + 20, 4);

        LOG_INFO("Authentication Step 1 - T1: %lu\n", (unsigned long)t1);
        dump_hex(pid_s, 16, "Received PID_s");

        /* Check timestamp freshness */
        if (current_time - t1 > TIMESTAMP_DELTA)
        {
            LOG_INFO("Authentication failed: Timestamp expired\n");
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

        /* Check if the PID matches our stored one */
        if (memcmp(pid_s, reg_info.pid, 16) != 0)
        {
            LOG_INFO("Authentication failed: Unknown PID\n");
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

        /* Compute c0 = M1 ⊕ h(T1||f) */
        uint8_t hash_input[20];
        uint8_t hash_output[32];
        memcpy(hash_input, &t1, 4);
        memcpy(hash_input + 4, reg_info.secret, 16);
        hash_data(hash_input, 20, hash_output);

        uint32_t c0 = m1 ^ *((uint32_t *)hash_output);
        if (c0 >= ir_count)
        {
            LOG_INFO("Authentication failed: Invalid IR index c0=%lu, ir_count=%d\n",
                     (unsigned long)c0, ir_count);
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

        LOG_INFO("Decoded c0 index: %lu\n", (unsigned long)c0);

        /* Step 2: Generate response {T2, M2, M3} */
        uint32_t t2 = current_time;

        /* Get the interaction record at index c0 */
        interaction_record_t ir_c0 = get_ir_by_index(c0);

        /* Compute M2 = h(T2||f||IR(c0)) */
        uint8_t m2_input[sizeof(uint32_t) + 16 + sizeof(interaction_record_t)];
        uint8_t m2[32];
        memcpy(m2_input, &t2, sizeof(uint32_t));
        memcpy(m2_input + sizeof(uint32_t), reg_info.secret, 16);
        memcpy(m2_input + sizeof(uint32_t) + 16, &ir_c0, sizeof(interaction_record_t));
        hash_data(m2_input, sizeof(m2_input), m2);

        /* Generate window of size n and indices C = [c1, c2, ..., cn] */
        uint32_t c_indices[WINDOW_SIZE];
        uint32_t m3[WINDOW_SIZE];

        for (int i = 0; i < WINDOW_SIZE; i++)
        {
            /* Select random indices different from c0 and each other */
            do
            {
                c_indices[i] = random_rand() % ir_count;
            } while (c_indices[i] == c0 || (i > 0 && c_indices[i] == c_indices[i - 1]));

            /* Compute m_i = h(T2||IR(c0)) ⊕ c_i */
            uint8_t hash_input2[sizeof(uint32_t) + sizeof(interaction_record_t)];
            uint8_t hash_output2[32];
            memcpy(hash_input2, &t2, sizeof(uint32_t));
            memcpy(hash_input2 + sizeof(uint32_t), &ir_c0, sizeof(interaction_record_t));
            hash_data(hash_input2, sizeof(hash_input2), hash_output2);

            m3[i] = c_indices[i] ^ *((uint32_t *)hash_output2);

            LOG_INFO("Selected c_%d index: %lu, encoded as M3[%d]: %lu\n",
                     i + 1, (unsigned long)c_indices[i], i, (unsigned long)m3[i]);
        }

        /* Prepare response payload {T2, M2, M3} */
        uint8_t response_payload[4 + 32 + WINDOW_SIZE * 4];
        memcpy(response_payload, &t2, 4);
        memcpy(response_payload + 4, m2, 32);
        for (int i = 0; i < WINDOW_SIZE; i++)
        {
            memcpy(response_payload + 4 + 32 + i * 4, &m3[i], 4);
        }

        /* Set response code and payload */
        coap_set_status_code(response, CONTENT_2_05);
        coap_set_payload(response, response_payload, sizeof(response_payload));

        /* Store the c0 and c_indices for later verification */
        stored_c0 = c0;
        stored_t2 = t2;
        memcpy(stored_c_indices, c_indices, sizeof(c_indices));

        LOG_INFO("Authentication step 2 completed, sent {T2, M2, M3}\n");
    }
    /* Step 3: Source validates and computes session key, sends {T3, M4} */
    else if (payload_len == 4 + 32)
    { /* 4 (timestamp) + 32 (M4) */
        uint32_t t3;
        uint8_t m4[32];

        /* Extract the payload components */
        memcpy(&t3, payload, 4);
        memcpy(m4, payload + 4, 32);

        LOG_INFO("Authentication Step 3 - T3: %lu\n", (unsigned long)t3);

        /* Check timestamp freshness */
        if (current_time - t3 > TIMESTAMP_DELTA)
        {
            LOG_INFO("Authentication failed: Timestamp expired\n");
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

        /* Get the IR(c0) record */
        interaction_record_t ir_c0 = get_ir_by_index(stored_c0);

        /* Get the IR(C) records */
        interaction_record_t ir_c[WINDOW_SIZE];
        for (int i = 0; i < WINDOW_SIZE; i++)
        {
            ir_c[i] = get_ir_by_index(stored_c_indices[i]);
        }

        /* Compute the session key SK = h(IR(c0) || IR(C)) */
        uint8_t sk_input[sizeof(interaction_record_t) + WINDOW_SIZE * sizeof(interaction_record_t)];
        memcpy(sk_input, &ir_c0, sizeof(interaction_record_t));
        for (int i = 0; i < WINDOW_SIZE; i++)
        {
            memcpy(sk_input + sizeof(interaction_record_t) + i * sizeof(interaction_record_t),
                   &ir_c[i], sizeof(interaction_record_t));
        }

        /* Hash to get session key */
        hash_data(sk_input, sizeof(sk_input), session_key);

        /* Verify M4 = h(T3 || IR(c0) || SK) */
        uint8_t m4_input[sizeof(uint32_t) + sizeof(interaction_record_t) + 32];
        uint8_t verify_m4[32];

        memcpy(m4_input, &t3, sizeof(uint32_t));
        memcpy(m4_input + sizeof(uint32_t), &ir_c0, sizeof(interaction_record_t));
        memcpy(m4_input + sizeof(uint32_t) + sizeof(interaction_record_t), session_key, 32);

        hash_data(m4_input, sizeof(m4_input), verify_m4);

        /* Compare the computed M4 with the received one */
        if (memcmp(verify_m4, m4, 32) != 0)
        {
            LOG_INFO("Authentication failed: M4 verification failed\n");
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

        /* Update PID for next session */
        /* PID_s_new = h(PID_s||IR(c0)) */
        uint8_t hash_input3[16 + sizeof(interaction_record_t)];
        uint8_t new_pid[32];

        memcpy(hash_input3, reg_info.pid, 16);
        memcpy(hash_input3 + 16, &ir_c0, sizeof(interaction_record_t));

        hash_data(hash_input3, sizeof(hash_input3), new_pid);
        memcpy(reg_info.pid, new_pid, 16);

        LOG_INFO("Authentication successful! Session key established.\n");
        dump_hex(session_key, 32, "Session key");
        dump_hex(reg_info.pid, 16, "Updated PID for next session");

        coap_set_status_code(response, CHANGED_2_04);
    }
    else
    {
        /* Invalid authentication message */
        LOG_INFO("Invalid authentication message, payload length: %d\n", payload_len);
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

    /* Wait for network to stabilize */
    etimer_set(&state_timer, CLOCK_SECOND * 10);
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&state_timer));

    /* For initiator nodes, set up destination endpoint */
    if (is_initiator)
    {
        setup_peer_endpoint();
    }

    /* Set initial state timer */
    etimer_set(&state_timer, CLOCK_SECOND * 5);

    /* Main loop - state machine pattern without switch statement */
    while (1)
    {
        PROCESS_YIELD();

        if (etimer_expired(&state_timer))
        {
            /* Handle different states without using switch */
            if (is_initiator)
            {
                if (auth_state == AUTH_IDLE)
                {
                    /* Start registration */
                    LOG_INFO("Starting registration...\n");
                    prepare_registration_request();
                    COAP_BLOCKING_REQUEST(&peer_ep, request, client_registration_handler);
                    etimer_set(&state_timer, CLOCK_SECOND * 5);
                }
                else if (auth_state == AUTH_REGISTRATION_DONE)
                {
                    /* Start authentication process */
                    LOG_INFO("Starting authentication...\n");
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