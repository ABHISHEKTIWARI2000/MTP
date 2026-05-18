/* ------------------------------ CLIENT NODE ------------------------------ */
/* File: iba-client.c */
/*
 * IBA: Interaction-Based Authentication for IoT devices
 * Implementation for Contiki-NG with static network configuration
 */

#include "contiki.h"
#include "net/routing/routing.h"
#include "net/ipv6/simple-udp.h"
#include "net/ipv6/uip.h"
#include "net/ipv6/uip-ds6.h"
#include "sys/etimer.h"
#include "os/sys/log.h"
#include "coap-engine.h"
#include "os/net/app-layer/coap/coap-blocking-api.h"
#include "coap-callback-api.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* Libraries for cryptographic operations */
#include "lib/random.h"
#include "lib/aes-128.h"
#include "sha256.h"

/* Log configuration */
#define LOG_MODULE "IBA Client"
#define LOG_LEVEL LOG_LEVEL_INFO

/* CoAP resource paths */
#define REGISTRATION_URI "iba/register"
#define AUTHENTICATION_URI "iba/auth"

/* Static network configuration */
#define BORDER_ROUTER_ID 1
#define NODE_CLIENT_1 2 /* Initiator */
#define NODE_SERVER_1 3 /* Responder */
#define NODE_CLIENT_2 4 /* Initiator */
#define NODE_SERVER_2 5 /* Responder */

/* Define role mapping - manually assign which nodes are initiators */
static const uint8_t INITIATOR_NODES[] = {NODE_CLIENT_1, NODE_CLIENT_2};
#define NUM_INITIATORS 2

/* Define which server each client talks to */
static const uint8_t CLIENT_SERVER_MAPPING[] = {
    NODE_CLIENT_1, NODE_SERVER_1,
    NODE_CLIENT_2, NODE_SERVER_2};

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

/* Global variables */
static struct etimer periodic_timer;
static interaction_record_t ir_database[MAX_IR_ENTRIES];
static int ir_count = 0;
static registration_info_t reg_info;
static uint8_t node_id;
static uint8_t session_key[32];
static coap_endpoint_t server_ep;
static uint8_t is_initiator = 0;

/* Authentication state variables */
static uint32_t stored_c0;                     /* Stored c0 index from step 1 */
static uint32_t stored_t2;                     /* Stored t2 from step 2 */
static uint32_t stored_c_indices[WINDOW_SIZE]; /* Stored c indices from step 2 */
static uint8_t auth_step = 0;                  /* Current authentication step (0-3) */

/* Prototypes */
static void generate_temporary_id(uint8_t *pid);
static void hash_data(const uint8_t *data, size_t data_len, uint8_t *output);
static void add_interaction_record(interaction_record_t record);
static interaction_record_t get_ir_by_index(int idx);
static uint32_t get_timestamp(void);
static void set_static_ipv6_address(void);
static void setup_destination_endpoint(void);
static void start_registration(void);
static void start_authentication(void);
static void complete_authentication(uint32_t t2, uint8_t *m2, uint32_t *m3_indices);
static uint8_t is_initiator_node(uint8_t id);

/* CoAP Resources */
static void res_registration_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void res_authentication_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset);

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

/* CoAP client callback */
static void client_callback(coap_callback_request_state_t *state);

/* Debug helper function */
static void dump_hex(const uint8_t *data, size_t len, const char *prefix)
{
    LOG_INFO("%s: ", prefix);
    for (size_t i = 0; i < len; i++)
    {
        LOG_INFO("%02x", data[i]);
        if ((i + 1) % 16 == 0 && i < len - 1)
        {
            LOG_INFO("\n     ");
        }
    }
    LOG_INFO("\n");
}

/* Main process */
PROCESS(iba_client_process, "IBA Client");
AUTOSTART_PROCESSES(&iba_client_process);

/* Check if a node ID is an initiator */
static uint8_t is_initiator_node(uint8_t id)
{
    for (int i = 0; i < NUM_INITIATORS; i++)
    {
        if (INITIATOR_NODES[i] == id)
        {

            return 1;
        }
    }
    return 0;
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

    /* Add after setting static IPv6 address */
    // uip_ds6_route_t *route;
    // uip_ipaddr_t prefix;
    // uip_ip6addr(&prefix, 0xaaaa, 0, 0, 0, 0, 0, 0, 0);
    // route = uip_ds6_route_add(&prefix, 64, &ipaddr);
    // if (route == NULL)
    // {
    //     LOG_INFO("Failed to add default route\n");
    // }
    // else
    // {
    //     LOG_INFO("Added default route through ");
    //     LOG_INFO_6ADDR(&ipaddr);
    //     LOG_INFO_("\n");
    // }

    /* Let RPL handle routing */
    LOG_INFO("Address configured, relying on RPL for routing\n");
}

/* Resource handlers implementation */
static void res_registration_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    LOG_INFO("Registration handler called, method: %d\n", request->code);
    LOG_INFO("Source address: ");
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    const uint8_t *payload;
    int payload_len = coap_get_payload(request, &payload);

    LOG_INFO("Registration request received, payload_len=%d\n", payload_len);

    LOG_INFO("Source info - token len: %d, code: %d\n",
             request->token_len, request->code);

    /* Check if this is an initial registration request (just a PID) */
    if (payload_len == 16)
    {
        /* Extract the source PID from the request */
        uint8_t source_pid[16];
        memcpy(source_pid, payload, 16);

        /* Check if this source is already registered */
        /* For simplicity, we'll always proceed with registration */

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

static void res_authentication_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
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

static void setup_destination_endpoint(void)
{
    if (!is_initiator)
        return;

    uint8_t server_id = 0;
    /* Find which server this client talks to */
    for (int i = 0; i < NUM_INITIATORS * 2; i += 2)
    {
        if (CLIENT_SERVER_MAPPING[i] == node_id)
        {
            server_id = CLIENT_SERVER_MAPPING[i + 1];
            break;
        }
    }

    if (server_id == 0)
    {
        LOG_INFO("Error: No server mapping found for client %u\n", node_id);
        return;
    }

    /* Create a simple static address based on node ID */
    char addr_str[64];
    sprintf(addr_str, "coap://[aaaa::%u]:5683", server_id);
    

    LOG_INFO("Client %u connecting to server %u\n", node_id, server_id);
    LOG_INFO("CoAP endpoint: %s\n", addr_str);

    /* Parse the endpoint */
    coap_endpoint_parse(addr_str, strlen(addr_str), &server_ep);

    /* Print the parsed endpoint details for debugging */
    LOG_INFO("Parsed endpoint - host: ");
    LOG_INFO_6ADDR(&server_ep.ipaddr);
    LOG_INFO_(", port: %u\n", server_ep.port);
}

/* CoAP client callback */
static void client_callback(coap_callback_request_state_t *state)
{
    if (!state)
    {
        LOG_INFO("No response state - request failed or timed out\n");
        return;
    }

    const uint8_t *payload;
    int len = 0;
    uint8_t response_code = 0;

    /* Get the response if available */
    if (state->state.response != NULL)
    {
        len = coap_get_payload(state->state.response, &payload);
        response_code = state->state.response->code;

        LOG_INFO("CoAP response received, code: %d.%02d, payload_len=%d\n",
                 response_code >> 5, response_code & 0x1F, len);
    }
    else
    {
        LOG_INFO("Request failed: status=%d\n",
                 state->state.status);
        return;
    }

    if (len <= 0)
    {
        LOG_INFO("Empty response payload\n");
        return;
    }

    /* Check if this is a registration response - should be 32 bytes (16 PID + 16 secret) */
    if (len == 32)
    {
        LOG_INFO("Registration response received\n");

        /* Extract PID and secret */
        uint8_t received_pid[16];
        uint8_t received_secret[16];
        memcpy(received_pid, payload, 16);
        memcpy(received_secret, payload + 16, 16);

        /* Store registration info */
        memcpy(reg_info.pid, received_pid, 16);
        memcpy(reg_info.secret, received_secret, 16);
        reg_info.is_registered = 1;

        LOG_INFO("Registration successful!\n");
        dump_hex(received_pid, 16, "Received PID");
        dump_hex(received_secret, 16, "Received Secret");

        /* Reset auth step */
        auth_step = 0;
    }
    /* Check if this is an authentication response - Step 2 */
    else if (len == 4 + 32 + WINDOW_SIZE * 4)
    {
        LOG_INFO("Authentication step 2 response received\n");

        /* Process the authentication response */
        uint32_t t2;
        uint8_t m2[32];
        uint32_t m3[WINDOW_SIZE];

        memcpy(&t2, payload, 4);
        memcpy(m2, payload + 4, 32);
        for (int i = 0; i < WINDOW_SIZE; i++)
        {
            memcpy(&m3[i], payload + 4 + 32 + i * 4, 4);
        }

        LOG_INFO("T2: %lu\n", (unsigned long)t2);
        dump_hex(m2, 32, "M2");

        /* Set the auth step */
        auth_step = 2;
        stored_t2 = t2;

        /* Complete the authentication process with step 3 */
        complete_authentication(t2, m2, m3);
    }
    /* Check if this is an authentication response - Step 4 (final) */
    else if (response_code == CHANGED_2_04)
    {
        LOG_INFO("Authentication completed successfully!\n");
        LOG_INFO("Session key established and ready for secure communication\n");

        /* Set auth as complete */
        auth_step = 0;
    }
    else
    {
        LOG_INFO("Unexpected payload size: %d\n", len);
        /* Dump the payload for debugging */
        dump_hex(payload, len > 32 ? 32 : len, "Unexpected payload");
    }
}

/* Initiate the IBA registration process */
static void start_registration(void)
{
    if (!is_initiator)
        return;

    static coap_callback_request_state_t state;
    coap_message_t message;

    LOG_INFO("Initiating registration...\n");

    /* Generate temporary ID */
    uint8_t pid[16];
    generate_temporary_id(pid);

    /* Store our temporary ID for later use */
    memcpy(reg_info.pid, pid, 16);

    LOG_INFO("Using temporary ID: ");
    for (int i = 0; i < 16; i++)
    {
        LOG_INFO("%02x", pid[i]);
    }
    LOG_INFO("\n");

    /* Prepare the registration message with PID_s */
    coap_init_message(&message, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(&message, REGISTRATION_URI);
    coap_set_payload(&message, pid, 16);

    /* Set message token manually */
    uint8_t token[8] = {0};
    size_t token_len = 4; /* Use a 4-byte token */

    /* Generate random token */
    for (int i = 0; i < token_len; i++)
    {
        token[i] = random_rand() & 0xFF;
    }

    /* Set the token in the message */
    coap_set_token(&message, token, token_len);

    /* Send the registration request */
    LOG_INFO("Sending registration request to destination...\n");
    coap_send_request(&state, &server_ep, &message, client_callback);
}

/* Initiate the IBA authentication process */
static void start_authentication(void)
{
    if (!is_initiator || !reg_info.is_registered)
    {
        return;
    }

    /* Reset authentication state */
    auth_step = 1;

    static coap_callback_request_state_t request_state;
    coap_message_t message;

    LOG_INFO("Initiating authentication (step 1)...\n");

    /* Step 1: Prepare {T1, PID_s, M1} */
    uint32_t t1 = get_timestamp();
    uint8_t *pid_s = reg_info.pid;

    /* Select random index c0 */
    stored_c0 = random_rand() % ir_count;

    LOG_INFO("Using c0 index: %lu\n", (unsigned long)stored_c0);

    /* Compute M1 = h(T1||f) ⊕ c0 */
    uint8_t hash_input[20];
    uint8_t hash_output[32];
    memcpy(hash_input, &t1, 4);
    memcpy(hash_input + 4, reg_info.secret, 16);
    hash_data(hash_input, 20, hash_output);

    uint32_t m1 = *((uint32_t *)hash_output) ^ stored_c0;

    /* Prepare the authentication message */
    uint8_t auth_payload[24]; /* 4 (timestamp) + 16 (PID) + 4 (M1) */
    memcpy(auth_payload, &t1, 4);
    memcpy(auth_payload + 4, pid_s, 16);
    memcpy(auth_payload + 20, &m1, 4);

    coap_init_message(&message, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(&message, AUTHENTICATION_URI);
    coap_set_payload(&message, auth_payload, sizeof(auth_payload));

    /* Set message token manually */
    uint8_t token[8] = {0};
    size_t token_len = 4; /* Use a 4-byte token */

    /* Generate random token */
    for (int i = 0; i < token_len; i++)
    {
        token[i] = random_rand() & 0xFF;
    }

    /* Set the token in the message */
    coap_set_token(&message, token, token_len);

    /* Send the authentication request */
    LOG_INFO("Sending authentication step 1 request...\n");
    coap_send_request(&request_state, &server_ep, &message, client_callback);
}

/* Complete the authentication process with step 3 */
static void complete_authentication(uint32_t t2, uint8_t *m2, uint32_t *m3_indices)
{
    if (auth_step != 2)
    {
        LOG_INFO("Cannot complete authentication: wrong state (%d)\n", auth_step);
        return;
    }

    /* Current timestamp */
    uint32_t t3 = get_timestamp();

    /* Verify M2 */
    uint8_t verify_input[sizeof(uint32_t) + 16 + sizeof(interaction_record_t)];
    uint8_t verify_hash[32];

    /* Get the IR(c0) record */
    interaction_record_t ir_c0 = get_ir_by_index(stored_c0);

    memcpy(verify_input, &t2, sizeof(uint32_t));
    memcpy(verify_input + sizeof(uint32_t), reg_info.secret, 16);
    memcpy(verify_input + sizeof(uint32_t) + 16, &ir_c0, sizeof(interaction_record_t));

    hash_data(verify_input, sizeof(verify_input), verify_hash);

    /* Compare computed hash with received M2 */
    if (memcmp(verify_hash, m2, 32) != 0)
    {
        LOG_INFO("Authentication failed: M2 verification failed\n");
        auth_step = 0;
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

    /* Compute M4 = h(T3 || IR(c0) || SK) */
    uint8_t m4_input[sizeof(uint32_t) + sizeof(interaction_record_t) + 32];
    uint8_t m4[32];

    memcpy(m4_input, &t3, sizeof(uint32_t));
    memcpy(m4_input + sizeof(uint32_t), &ir_c0, sizeof(interaction_record_t));
    memcpy(m4_input + sizeof(uint32_t) + sizeof(interaction_record_t), session_key, 32);

    hash_data(m4_input, sizeof(m4_input), m4);

    LOG_INFO("Computed session key and M4\n");
    dump_hex(session_key, 32, "Session key");

    /* Send the step 3 message {T3, M4} */
    static coap_callback_request_state_t request_state;
    coap_message_t message;

    uint8_t payload[sizeof(uint32_t) + 32]; /* T3 + M4 */
    memcpy(payload, &t3, sizeof(uint32_t));
    memcpy(payload + sizeof(uint32_t), m4, 32);

    coap_init_message(&message, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(&message, AUTHENTICATION_URI);
    coap_set_payload(&message, payload, sizeof(payload));

    /* Set message token manually */
    uint8_t token[8] = {0};
    size_t token_len = 4; /* Use a 4-byte token */

    /* Generate random token */
    for (int i = 0; i < token_len; i++)
    {
        token[i] = random_rand() & 0xFF;
    }

    /* Set the token in the message */
    coap_set_token(&message, token, token_len);

    /* Send the message */
    LOG_INFO("Sending authentication step 3 message...\n");
    coap_send_request(&request_state, &server_ep, &message, client_callback);

    /* Update our temporary ID for next session */
    uint8_t hash_input3[16 + sizeof(interaction_record_t)];
    uint8_t new_pid[32];

    memcpy(hash_input3, reg_info.pid, 16);
    memcpy(hash_input3 + 16, &ir_c0, sizeof(interaction_record_t));

    hash_data(hash_input3, sizeof(hash_input3), new_pid);
    memcpy(reg_info.pid, new_pid, 16);

    LOG_INFO("PID updated for next session\n");
    dump_hex(reg_info.pid, 16, "New PID");

    /* Set auth step to 3 - waiting for final confirmation */
    auth_step = 3;
}

static void test_basic_coap_communication(void)
{
    static coap_callback_request_state_t test_state;
    coap_message_t test_message;

    LOG_INFO("Sending basic CoAP test message...\n");

    coap_init_message(&test_message, COAP_TYPE_CON, COAP_GET, 0);
    coap_set_header_uri_path(&test_message, "test");

    uint8_t token[4] = {1, 2, 3, 4};
    coap_set_token(&test_message, token, 4);

    coap_send_request(&test_state, &server_ep, &test_message, client_callback);
}

static void res_test_handler(coap_message_t *request, coap_message_t *response,
                             uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    LOG_INFO("Test resource accessed!\n");
    coap_set_header_content_format(response, APPLICATION_JSON);
    coap_set_payload(response, "Hello", 5);
    coap_set_status_code(response, CONTENT_2_05);
}

RESOURCE(res_test,
         "title=\"Test Resource\";rt=\"Text\"",
         res_test_handler, /* GET */
         NULL,             /* POST */
         NULL,             /* PUT */
         NULL);            /* DELETE */

PROCESS_THREAD(iba_client_process, ev, data)
{
    static coap_endpoint_t ep;
    PROCESS_BEGIN();

    /* Initialize */
    LOG_INFO("Activating CoAP resources...\n");
    coap_activate_resource(&res_registration, REGISTRATION_URI);
    coap_activate_resource(&res_authentication, AUTHENTICATION_URI);
    coap_activate_resource(&res_test, "test");
    LOG_INFO("Registration resource activated at %s\n", REGISTRATION_URI);
    LOG_INFO("Authentication resource activated at %s\n", AUTHENTICATION_URI);
    LOG_INFO("CoAP resources activated\n");

    /* Add this after activating CoAP resources */
    coap_engine_init(); // Make sure the CoAP engine is initialized

#if BORDER_ROUTER
    NETSTACK_ROUTING.root_start();
#endif

    memset(&reg_info, 0, sizeof(registration_info_t));

    /* Get node ID from MAC address (last byte) */
    node_id = linkaddr_node_addr.u8[7];
    // LOG_INFO("Node Id: %d", node_id);
    /* Determine role based on predefined mappings */
    is_initiator = is_initiator_node(node_id);

    LOG_INFO("IBA Client started. Node ID: %u, Role: %s\n",
             node_id, is_initiator ? "Initiator" : "Responder");

    /* Set up static IP */
    set_static_ipv6_address();

    /* Let the network stabilize */
    LOG_INFO("Waiting for network to initialize...\n");
    etimer_set(&periodic_timer, CLOCK_SECOND * 15);
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&periodic_timer));

    test_basic_coap_communication();

    if (is_initiator)
    {
        /* For initiator nodes, set up destination and start registration */
        setup_destination_endpoint();
        etimer_set(&periodic_timer, CLOCK_SECOND * 2);
        PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&periodic_timer));

        start_registration();
    }

    if (!is_initiator)
    {
        /* For responders, ensure we're listening on the standard CoAP port */
        coap_endpoint_parse("coap://[::]:5683", strlen("coap://[::]:5683"), &ep);
        LOG_INFO("Responder listening on port %d\n", ep.port);
    }

    /* Main loop */
    while (1)
    {
        etimer_set(&periodic_timer, CLOCK_SECOND * 30);
        PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&periodic_timer));

        uip_ds6_nbr_t *nbr;
        LOG_INFO("IPv6 Neighbors:\n");
        for (nbr = uip_ds6_nbr_head(); nbr != NULL; nbr = uip_ds6_nbr_next(nbr))
        {
            LOG_INFO("Neighbor: ");
            LOG_INFO_6ADDR(&nbr->ipaddr);
            LOG_INFO_("\n");
        }

        /* If registered, periodically try to authenticate */
        if (is_initiator && reg_info.is_registered && auth_step == 0)
        {
            start_authentication();
        }

        /* Print current status */
        LOG_INFO("Node %u Status: %s, Auth step: %d\n",
                 node_id,
                 reg_info.is_registered ? "Registered" : "Not registered",
                 auth_step);
    }

    PROCESS_END();
}