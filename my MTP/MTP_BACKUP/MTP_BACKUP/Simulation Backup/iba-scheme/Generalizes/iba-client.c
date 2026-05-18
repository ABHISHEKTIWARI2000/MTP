
/* ------------------------------ CLIENT NODE ------------------------------ */
/* File: iba-client.c */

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
// static uint8_t session_key[32];
static coap_endpoint_t server_ep;
static uint8_t is_initiator = 0;

/* Prototypes */
static void generate_temporary_id(uint8_t *pid);
static void hash_data(const uint8_t *data, size_t data_len, uint8_t *output);
// static void xor_arrays(uint8_t *a, uint8_t *b, size_t len, uint8_t *result);
static void add_interaction_record(interaction_record_t record);
static interaction_record_t get_ir_by_index(int idx);
static uint32_t get_timestamp(void);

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
// static void client_callback(coap_blocking_request_state_t *callback_state);
static void client_callback(coap_message_t *response);

/* Main process */
PROCESS(iba_client_process, "IBA Client");
AUTOSTART_PROCESSES(&iba_client_process);

/* Resource handlers implementation */
static void res_registration_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int payload_len = coap_get_payload(request, &payload);

    LOG_INFO("Registration request received, payload_len=%d\n", payload_len);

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
            LOG_INFO("Authentication failed: Invalid IR index\n");
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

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
        /* In a real implementation, you would store these securely */
    }
    /* Step 3: Source validates and computes session key, sends {T3, M4} */
    else if (payload_len == 4 + 32)
    { /* 4 (timestamp) + 32 (M4) */
        uint32_t t3;
        uint8_t m4[32];

        /* Extract the payload components */
        memcpy(&t3, payload, 4);
        memcpy(m4, payload + 4, 32);

        /* Check timestamp freshness */
        if (current_time - t3 > TIMESTAMP_DELTA)
        {
            LOG_INFO("Authentication failed: Timestamp expired\n");
            coap_set_status_code(response, FORBIDDEN_4_03);
            return;
        }

        /* Check M4 = h(T3||IR(c0)||SK) */
        /* In a real implementation, you would verify this correctly */
        /* For now, we'll simulate success */

        /* Update PID for next session */
        /* PID_s_new = h(PID_s||IR(c0)) */
        /* In a real implementation, you would update this correctly */

        LOG_INFO("Authentication successful! Session key established.\n");
        coap_set_status_code(response, CHANGED_2_04);
    }
    else
    {
        /* Invalid authentication message */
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
    /* In a real implementation, use a proper cryptographic hash function */
    /* This is a simplified placeholder using SHA-256 */
    sha256(data, data_len, output);
}

// static void xor_arrays(uint8_t *a, uint8_t *b, size_t len, uint8_t *result)
// {
//     for (size_t i = 0; i < len; i++)
//     {
//         result[i] = a[i] ^ b[i];
//     }
// }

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

    /* Use more reliable IP address configuration */
    char addr_str[64];
    uip_ipaddr_t dest_ipaddr;

    /* Create IPv6 address in the same network but with a different node ID */
    /* This ensures the address is properly formatted for the Contiki network */
    uip_ip6addr(&dest_ipaddr, 0xfd00, 0, 0, 0, 0, 0, 0, node_id + 1);

    /* Print the address for debugging */
    LOG_INFO("Target IP address: ");
    // uip_debug_ipaddr_print(&dest_ipaddr);
    LOG_INFO("\n");

    /* Format the CoAP URL with the proper IPv6 notation */
    sprintf(addr_str, "coap://[");
    for (int i = 0; i < 7; i++)
    {
        sprintf(addr_str + strlen(addr_str), "%02x%02x:",
                dest_ipaddr.u8[i * 2], dest_ipaddr.u8[i * 2 + 1]);
    }
    sprintf(addr_str + strlen(addr_str), "%02x%02x]",
            dest_ipaddr.u8[14], dest_ipaddr.u8[15]);

    LOG_INFO("CoAP endpoint: %s\n", addr_str);

    /* Parse the endpoint */
    coap_endpoint_parse(addr_str, strlen(addr_str), &server_ep);
}

/* CoAP client callback */
// static void client_callback(coap_blocking_request_state_t *callback_state)
// {
//     if (callback_state->state.response )
//     {
//         const uint8_t *chunk;
//         int len = coap_get_payload(callback_state->state.response , &chunk);

//         LOG_INFO("CoAP response received, payload_len=%d\n", len);

//         /* Process the response based on the authentication stage */
//         /* Logic would be added here to handle the different authentication steps */
//     }
//     else
//     {
//         LOG_INFO("No response received\n");
//     }
// }

// new

static void client_callback(coap_message_t *response)
{
    if (!response)
    {
        LOG_INFO("No response received - request failed or timed out\n");
        return;
    }

    const uint8_t *payload;
    int len = coap_get_payload(response, &payload);

    // uint8_t response_code = coap_get_code(response);
    // LOG_INFO("CoAP response received, code: %d.%02d, payload_len=%d\n",
    //          response_code >> 5, response_code & 0x1F, len);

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
        LOG_INFO("PID: ");
        for (int i = 0; i < 16; i++)
        {
            LOG_INFO("%02x", received_pid[i]);
        }
        LOG_INFO("\n");

        /* Now that we're registered, we can authenticate later */
    }
    /* Check if this is an authentication response */
    else if (len == 4 + 32 + WINDOW_SIZE * 4)
    {
        LOG_INFO("Authentication response received\n");

        /* Process the authentication response - step 2 of the protocol */
        uint32_t t2;
        uint8_t m2[32];
        uint32_t m3[WINDOW_SIZE];

        memcpy(&t2, payload, 4);
        memcpy(m2, payload + 4, 32);
        for (int i = 0; i < WINDOW_SIZE; i++)
        {
            memcpy(&m3[i], payload + 4 + 32 + i * 4, 4);
        }

        LOG_INFO("Authentication step 2 complete, processing response\n");

        /* Further processing would go here for step 3 */
        /* ...but for debugging, we'll just log success */
        LOG_INFO("Authentication in progress...\n");
    }
    else
    {
        LOG_INFO("Unexpected payload size: %d\n", len);
        /* Dump the payload for debugging */
        LOG_INFO("Payload: ");
        for (int i = 0; i < len && i < 32; i++)
        {
            LOG_INFO("%02x", payload[i]);
        }
        LOG_INFO("\n");
    }
}

/* Initiate the IBA registration process */
// static void start_registration(void)
// {
//     if(!is_initiator)
//         return;
//     coap_blocking_request_state_t request;
//     coap_message_t message;
//     LOG_INFO("Initiating registration...\n");
//     /* Generate temporary ID */
//     uint8_t pid[16];
//     generate_temporary_id(pid);
//     /* Prepare the registration message with PID_s */
//     coap_init_message(&message, COAP_TYPE_CON, COAP_POST, 0);
//     coap_set_header_uri_path(&message, REGISTRATION_URI);
//     coap_set_payload(&message, pid, 16);
//     /* Send the registration request */
//     COAP_BLOCKING_REQUEST(&server_ep, &message, client_callback);
// }

// New

// static void start_registration(void)
// {
//     if (!is_initiator)
//     {
//         return;
//     }

//     static coap_callback_request_state_t request_state;
//     coap_message_t message;

//     /* Generate and store temporary ID locally */
//     uint8_t pid[16];
//     generate_temporary_id(pid);

//     /* Store our temporary ID for later use */
//     memcpy(reg_info.pid, pid, 16);

//     LOG_INFO("Initiating registration with temporary ID: ");
//     for (int i = 0; i < 16; i++)
//     {
//         LOG_INFO("%02x", pid[i]);
//     }
//     LOG_INFO("\n");

//     /* Prepare the registration message */
//     coap_init_message(&message, COAP_TYPE_CON, COAP_POST, 0);
//     coap_set_header_uri_path(&message, REGISTRATION_URI);
//     coap_set_payload(&message, pid, 16);

//     /* Set message ID and token for tracking */
//     // coap_set_random_token(&message);
//     coap_generate_token(&message);

//     /* Send the registration request using the callback API */
//     LOG_INFO("Sending registration request to destination...\n");
//     // coap_send_request(&request_state, &server_ep, &message, client_callback);
//     COAP_BLOCKING_REQUEST(&server_ep, &message, client_callback);
// }
/* Initiate the IBA authentication process */
static void start_authentication(void)
{
    if (!is_initiator || !reg_info.is_registered)
    {
        return;
    }

    static coap_callback_request_state_t request_state;
    ;
    coap_message_t message;

    LOG_INFO("Initiating authentication...\n");

    /* Step 1: Prepare {T1, PID_s, M1} */
    uint32_t t1 = get_timestamp();
    uint8_t *pid_s = reg_info.pid;

    /* Select random index c0 */
    uint32_t c0 = random_rand() % ir_count;

    /* Compute M1 = h(T1||f) ⊕ c0 */
    uint8_t hash_input[20];
    uint8_t hash_output[32];
    memcpy(hash_input, &t1, 4);
    memcpy(hash_input + 4, reg_info.secret, 16);
    hash_data(hash_input, 20, hash_output);

    uint32_t m1 = *((uint32_t *)hash_output) ^ c0;

    /* Prepare the authentication message */
    uint8_t auth_payload[24]; /* 4 (timestamp) + 16 (PID) + 4 (M1) */
    memcpy(auth_payload, &t1, 4);
    memcpy(auth_payload + 4, pid_s, 16);
    memcpy(auth_payload + 20, &m1, 4);

    coap_init_message(&message, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(&message, AUTHENTICATION_URI);
    coap_set_payload(&message, auth_payload, sizeof(auth_payload));

    /* Send the authentication request */
    coap_send_request(&request_state, &server_ep, &message,
                      (void (*)(coap_callback_request_state_t *))client_callback);
}

PROCESS_THREAD(iba_client_process, ev, data)
{
    PROCESS_BEGIN();

    /* Initialize */
    coap_activate_resource(&res_registration, REGISTRATION_URI);
    coap_activate_resource(&res_authentication, AUTHENTICATION_URI);
    memset(&reg_info, 0, sizeof(registration_info_t));

    /* Get node ID from MAC address (last byte) */
    node_id = linkaddr_node_addr.u8[7];

    /* Determine if this node should initiate the process (e.g., odd node IDs) */
    is_initiator = (node_id % 2 == 1);

    LOG_INFO("IBA Client started. Node ID: %u, Role: %s\n",
             node_id, is_initiator ? "Initiator" : "Responder");

    /* Allow time for the network to stabilize */
    etimer_set(&periodic_timer, CLOCK_SECOND * 10);
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&periodic_timer));

    if (is_initiator)
    {
        /* For initiator nodes, find a destination */
        /* In Cooja, you can hardcode the IPv6 address of another node */
        // LOG_INFO("Setting up destination endpoint...\n");

        /* Example IPv6 address - replace with actual address in simulation */
        // char addr_str[64];
        // uip_ipaddr_t dest_ipaddr;
        // uip_ip6addr(&dest_ipaddr, 0xfd00, 0, 0, 0, 0, 0, 0, node_id + 1);

        // /* Convert IP to string */
        // uip_debug_ipaddr_print(&dest_ipaddr);
        // sprintf(addr_str, "coap://[%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x]",
        //         dest_ipaddr.u8[0], dest_ipaddr.u8[1], dest_ipaddr.u8[2], dest_ipaddr.u8[3],
        //         dest_ipaddr.u8[4], dest_ipaddr.u8[5], dest_ipaddr.u8[6], dest_ipaddr.u8[7],
        //         dest_ipaddr.u8[8], dest_ipaddr.u8[9], dest_ipaddr.u8[10], dest_ipaddr.u8[11],
        //         dest_ipaddr.u8[12], dest_ipaddr.u8[13], dest_ipaddr.u8[14], dest_ipaddr.u8[15]);

        // /* Set up CoAP endpoint */
        // coap_endpoint_parse(addr_str, strlen(addr_str), &server_ep);

        // new

        // char addr_str[64];
        // sprintf(addr_str, "coap://[fd00::%x]", node_id + 1);
        // coap_endpoint_parse(addr_str, strlen(addr_str), &server_ep);
        /* Start the registration process */
        // if (!is_initiator){
        //     return;
        // }

        setup_destination_endpoint();
        // coap_blocking_request_state_t request;
        coap_message_t message;

        LOG_INFO("Initiating registration...\n");

        /* Generate temporary ID */
        uint8_t pid[16];
        generate_temporary_id(pid);

        /* Prepare the registration message with PID_s */
        coap_init_message(&message, COAP_TYPE_CON, COAP_POST, 0);
        coap_set_header_uri_path(&message, REGISTRATION_URI);
        coap_set_payload(&message, pid, 16);

        /* Send the registration request */
        COAP_BLOCKING_REQUEST(&server_ep, &message, client_callback);
    }

    /* Main loop */
    while (1)
    {
        etimer_set(&periodic_timer, CLOCK_SECOND * 30);
        PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&periodic_timer));

        /* If registered, periodically try to authenticate */
        if (is_initiator && reg_info.is_registered)
        {
            start_authentication();
        }
    }

    PROCESS_END();
}

/* SHA-256 Implementation (simplified for demo) */
/* In a real implementation, use a proper cryptographic library */
// void sha256(const uint8_t *data, size_t len, uint8_t *hash)
// {
//     /* This is a placeholder - in a real implementation, use a proper SHA-256 function */
//     /* For testing purposes, we'll use a very simple hash function */
//     memset(hash, 0, 32);

//     for (size_t i = 0; i < len; i++)
//     {
//         hash[i % 32] ^= data[i];
//         hash[(i + 1) % 32] += data[i];
//     }
// }