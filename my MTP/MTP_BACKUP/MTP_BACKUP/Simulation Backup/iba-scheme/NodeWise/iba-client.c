/*
 * IBA Authentication Client Implementation for Contiki-NG/Cooja with CoAP
 *
 * This file implements a client that can initiate and complete the IBA authentication
 * protocol with a server implementing the corresponding endpoint handlers.
 */

#include "contiki.h"
#include "net/routing/routing.h"
#include "net/ipv6/uip.h"
#include "net/ipv6/uip-ds6.h"
#include "net/ipv6/sicslowpan.h"
#include "net/mac/tsch/tsch.h"
#include "random.h"
#include "sys/ctimer.h"
#include "sys/etimer.h"
#include "sys/clock.h"

#include "coap-engine.h"
#include "coap-blocking-api.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Log configuration */
#include "sys/log.h"
#define LOG_MODULE "IBA-CLIENT"
#define LOG_LEVEL LOG_LEVEL_INFO

/* IBA Configuration */
#define HASH_SIZE 32        // SHA-256 produces 32 bytes output
#define ID_SIZE 32          // Size of temporary identities
#define INDEX_SIZE 16       // Size of index value
#define TIME_WINDOW_WIDTH 5 // Default width of time window
#define SESSION_TIMEOUT 10  // Session duration threshold in seconds

/* Network configuration */
#define SERVER_IP "fd00::1"
#define SERVER_PORT 5683
#define TOGGLE_INTERVAL 10
#define MAX_RETRANSMISSIONS 4

/* Client states */
typedef enum
{
    CLIENT_IDLE,
    CLIENT_REGISTERING,
    CLIENT_REG_COMPLETED,
    CLIENT_AUTH_STEP1,
    CLIENT_AUTH_STEP2,
    CLIENT_AUTH_STEP3,
    CLIENT_AUTH_STEP4,
    CLIENT_AUTH_COMPLETED
} client_state_t;

/* Global variables */
static client_state_t client_state = CLIENT_IDLE;
static struct etimer et;
static uint8_t own_temp_id[ID_SIZE];               // Own temporary identity
static uint8_t peer_temp_id[ID_SIZE];              // Server's temporary identity
static uint8_t last_interaction_object[HASH_SIZE]; // Last interaction object
static uint8_t session_key[HASH_SIZE];             // Session key
static uint8_t random_index_i0[INDEX_SIZE];        // Saved I0 index for authentication

/* CoAP context & request */
static coap_endpoint_t server_ep;
static coap_message_t request[1];

/* Utility functions */

// Simple SHA-256 hash function simulation
static void hash_function(uint8_t *input, size_t input_len, uint8_t *output)
{
    // This is a placeholder - in a real implementation, you would use a proper
    // SHA-256 implementation
    memset(output, 0, HASH_SIZE);
    for (size_t i = 0; i < input_len; i++)
    {
        output[i % HASH_SIZE] ^= input[i];
    }

    // Add some "randomness" to make it more hash-like
    for (int i = 0; i < HASH_SIZE; i++)
    {
        output[i] = (output[i] + i * 7 + 11) % 256;
    }
}

// XOR operation between two byte arrays
static void xor_operation(uint8_t *a, uint8_t *b, size_t len, uint8_t *result)
{
    for (size_t i = 0; i < len; i++)
    {
        result[i] = a[i] ^ b[i];
    }
}

// Generate random bytes
static void generate_random_bytes(uint8_t *buffer, size_t len)
{
    for (size_t i = 0; i < len; i++)
    {
        buffer[i] = random_rand() & 0xFF;
    }
}

// Generate temporary identity
static void generate_temp_id(uint8_t *id)
{
    generate_random_bytes(id, ID_SIZE);
}

// Update temporary identity after successful authentication
static void update_temp_id(uint8_t *id, uint8_t *index_record)
{
    uint8_t hash_input[ID_SIZE + HASH_SIZE];

    // Concatenate temp_id and record(I0)
    memcpy(hash_input, id, ID_SIZE);
    memcpy(hash_input + ID_SIZE, index_record, HASH_SIZE);

    // Calculate hash: TID'_S = h(TID_S || R(I0))
    hash_function(hash_input, ID_SIZE + HASH_SIZE, id);
}

/* CoAP Response Handlers */

// Handler for registration response
static void registration_response_handler(coap_message_t *response)
{
    const uint8_t *chunk;
    int len = coap_get_payload(response, &chunk);

    if (len == ID_SIZE)
    {
        memcpy(peer_temp_id, chunk, ID_SIZE);
        LOG_INFO("Registration completed. Received server's temporary ID\n");
        client_state = CLIENT_REG_COMPLETED;

        // Initialize interaction record with obtained server ID
        uint8_t init_data[HASH_SIZE];
        generate_random_bytes(init_data, HASH_SIZE);
        memcpy(last_interaction_object, init_data, HASH_SIZE);

        // Set timer to start authentication
        etimer_set(&et, CLOCK_SECOND * 5);
    }
    else
    {
        LOG_INFO("Registration failed: Invalid response\n");
        client_state = CLIENT_IDLE;
        etimer_set(&et, CLOCK_SECOND * 10); // Retry after delay
    }
}

// Handler for authentication step 1 response
static void auth_step1_response_handler(coap_message_t *response)
{
    if (response == NULL)
    {
        LOG_INFO("Timeout or error in step 1\n");
        client_state = CLIENT_REG_COMPLETED;
        etimer_set(&et, CLOCK_SECOND * 10);
        return;
    }

    const uint8_t *chunk;
    int len = coap_get_payload(response, &chunk);

    uint8_t expected_len = sizeof(uint32_t) + HASH_SIZE + (TIME_WINDOW_WIDTH * HASH_SIZE);

    if (len >= (sizeof(uint32_t) + HASH_SIZE))
    {
        // Extract T2, M2, M3 from response
        uint32_t timestamp_t2;
        uint8_t m2[HASH_SIZE];

        memcpy(&timestamp_t2, chunk, sizeof(uint32_t));
        memcpy(m2, chunk + sizeof(uint32_t), HASH_SIZE);

        // Check if timestamp is fresh
        uint32_t timestamp_t3 = (uint32_t)clock_seconds();
        if ((timestamp_t3 - timestamp_t2) <= SESSION_TIMEOUT)
        {

            // Verify M2 (simplified for demonstration)
            // In real implementation, we would verify: M2 = h(T2 || L || R(I0))

            // Extract and process J indices (simplified)
            uint8_t v = (len - sizeof(uint32_t) - HASH_SIZE) / HASH_SIZE;
            uint8_t m3[TIME_WINDOW_WIDTH][HASH_SIZE];
            uint8_t j_indices[TIME_WINDOW_WIDTH];

            for (int i = 0; i < v; i++)
            {
                memcpy(m3[i], chunk + sizeof(uint32_t) + HASH_SIZE + (i * HASH_SIZE), HASH_SIZE);

                // Extract J indices (simplified)
                // In real implementation: Ji = M3i ⊕ h(T2 || R(I0))
                j_indices[i] = m3[i][0]; // Very simplified for demo
            }

            // Generate session key (simplified)
            // K = h(R(I0) || R(J))
            uint8_t session_key_input[HASH_SIZE * 2];
            memcpy(session_key_input, "RECORD_I0", 9);            // Placeholder for R(I0)
            memcpy(session_key_input + HASH_SIZE, "RECORD_J", 8); // Placeholder for R(J)

            hash_function(session_key_input, HASH_SIZE * 2, session_key);

            // Proceed to authentication step 3
            client_state = CLIENT_AUTH_STEP2;
            etimer_set(&et, CLOCK_SECOND); // Small delay before next step
        }
        else
        {
            LOG_INFO("Authentication failed: Timestamp expired\n");
            client_state = CLIENT_REG_COMPLETED;
            etimer_set(&et, CLOCK_SECOND * 10);
        }
    }
    else
    {
        LOG_INFO("Authentication failed: Invalid response format\n");
        client_state = CLIENT_REG_COMPLETED;
        etimer_set(&et, CLOCK_SECOND * 10);
    }
}

// Handler for authentication step 3 response
static void auth_step3_response_handler(coap_message_t *response)
{
    if (response == NULL)
    {
        LOG_INFO("Timeout or error in step 3\n");
        client_state = CLIENT_REG_COMPLETED;
        etimer_set(&et, CLOCK_SECOND * 10);
        return;
    }

    uint8_t response_code = coap_get_code(response);

    if (response_code == CHANGED_2_04)
    {
        LOG_INFO("Authentication completed successfully. Session key established.\n");

        // Update own temporary identity for next authentication
        update_temp_id(own_temp_id, "RECORD_I0"); // Placeholder

        client_state = CLIENT_AUTH_COMPLETED;
        etimer_set(&et, CLOCK_SECOND * 30); // Periodically access resources
    }
    else
    {
        LOG_INFO("Authentication failed with code %d\n", response_code);
        client_state = CLIENT_REG_COMPLETED;
        etimer_set(&et, CLOCK_SECOND * 10);
    }
}

/* CoAP Client Functions */

// Initialize CoAP endpoint to server
static void init_server_endpoint(void)
{
    uip_ipaddr_t ipaddr;

    // Set server address
    uip_ip6addr(&ipaddr, 0xfd00, 0, 0, 0, 0, 0, 0, 1);

    // Initialize the endpoint
    coap_endpoint_parse(SERVER_IP, strlen(SERVER_IP), SERVER_PORT, &server_ep);
}

// Send registration request
static void send_registration_request(void)
{
    LOG_INFO("Sending registration request\n");

    generate_temp_id(own_temp_id);

    // Create CoAP request
    coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(request, "iba/register");
    coap_set_payload(request, own_temp_id, ID_SIZE);
    coap_set_header_content_format(request, APPLICATION_OCTET_STREAM);

    // Send the request
    LOG_INFO("Sending request to server\n");
    COAP_BLOCKING_REQUEST(&server_ep, request, registration_response_handler);

    client_state = CLIENT_REGISTERING;
}

// Send authentication step 1 message
static void send_auth_step1(void)
{
    LOG_INFO("Initiating authentication step 1\n");

    // Generate timestamp T1
    uint32_t timestamp_t1 = (uint32_t)clock_seconds();

    // Generate random index I0
    generate_random_bytes(random_index_i0, INDEX_SIZE);

    // Compute M1 = h(T1 || L) ⊕ I0
    uint8_t hash_input[sizeof(uint32_t) + HASH_SIZE];
    memcpy(hash_input, &timestamp_t1, sizeof(uint32_t));
    memcpy(hash_input + sizeof(uint32_t), last_interaction_object, HASH_SIZE);

    uint8_t hash_result[HASH_SIZE];
    hash_function(hash_input, sizeof(uint32_t) + HASH_SIZE, hash_result);

    uint8_t m1[HASH_SIZE];
    xor_operation(hash_result, random_index_i0, MIN(HASH_SIZE, INDEX_SIZE), m1);

    // Prepare auth message: {M1, TID_S, T1}
    uint8_t auth_message[HASH_SIZE + ID_SIZE + sizeof(uint32_t)];
    memcpy(auth_message, m1, HASH_SIZE);
    memcpy(auth_message + HASH_SIZE, own_temp_id, ID_SIZE);
    memcpy(auth_message + HASH_SIZE + ID_SIZE, &timestamp_t1, sizeof(uint32_t));

    // Create CoAP request
    coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(request, "iba/auth/step2");
    coap_set_payload(request, auth_message, HASH_SIZE + ID_SIZE + sizeof(uint32_t));
    coap_set_header_content_format(request, APPLICATION_OCTET_STREAM);

    // Send the request
    COAP_BLOCKING_REQUEST(&server_ep, request, auth_step1_response_handler);

    client_state = CLIENT_AUTH_STEP1;
}

// Send authentication step 3 message
static void send_auth_step3(void)
{
    LOG_INFO("Sending authentication step 3\n");

    // Generate timestamp T3
    uint32_t timestamp_t3 = (uint32_t)clock_seconds();

    // Compute M4 = h(T3 || R(I0) || K)
    uint8_t m4_input[sizeof(uint32_t) + HASH_SIZE + HASH_SIZE];
    memcpy(m4_input, &timestamp_t3, sizeof(uint32_t));
    memcpy(m4_input + sizeof(uint32_t), "RECORD_I0", 9); // Placeholder for R(I0)
    memcpy(m4_input + sizeof(uint32_t) + HASH_SIZE, session_key, HASH_SIZE);

    uint8_t m4[HASH_SIZE];
    hash_function(m4_input, sizeof(uint32_t) + HASH_SIZE + HASH_SIZE, m4);

    // Prepare message: {T3, M4}
    uint8_t auth_message[sizeof(uint32_t) + HASH_SIZE];
    memcpy(auth_message, &timestamp_t3, sizeof(uint32_t));
    memcpy(auth_message + sizeof(uint32_t), m4, HASH_SIZE);

    // Create CoAP request
    coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
    coap_set_header_uri_path(request, "iba/auth/step4");
    coap_set_payload(request, auth_message, sizeof(uint32_t) + HASH_SIZE);
    coap_set_header_content_format(request, APPLICATION_OCTET_STREAM);

    // Send the request
    COAP_BLOCKING_REQUEST(&server_ep, request, auth_step3_response_handler);

    client_state = CLIENT_AUTH_STEP3;
}

// Simulated resource access with established session key
static void access_protected_resource(void)
{
    LOG_INFO("Accessing protected resource with session key\n");
    // In a real implementation, we would use the session key to encrypt/decrypt
    // data when accessing protected resources

    // For demonstration, just print part of the session key
    LOG_INFO("Using session key starting with bytes: %02x%02x%02x%02x\n",
             session_key[0], session_key[1], session_key[2], session_key[3]);
}

/* Process */
PROCESS(iba_client_process, "IBA Authentication Client Process");
AUTOSTART_PROCESSES(&iba_client_process);

PROCESS_THREAD(iba_client_process, ev, data)
{
    PROCESS_BEGIN();

    /* Initialize random number generator */
    random_init(clock_time());

    /* Initialize state */
    client_state = CLIENT_IDLE;

    /* Initialize CoAP endpoint */
    init_server_endpoint();

    /* Set a timer to start registration */
    etimer_set(&et, CLOCK_SECOND * 5);

    LOG_INFO("IBA Authentication client initialized\n");

    /* Handle events */
    while (1)
    {
        PROCESS_WAIT_EVENT();

        if (ev == PROCESS_EVENT_TIMER && data == &et)
        {
            switch (client_state)
            {
            case CLIENT_IDLE:
                // Start registration process
                send_registration_request();
                break;

            case CLIENT_REG_COMPLETED:
                // Start authentication process
                send_auth_step1();
                break;

            case CLIENT_AUTH_STEP2:
                // Send authentication step 3
                send_auth_step3();
                break;

            case CLIENT_AUTH_COMPLETED:
                // Access protected resource using the established session key
                access_protected_resource();
                etimer_set(&et, CLOCK_SECOND * 30); // Periodically access resources
                break;

            default:
                // Wait and retry if in an intermediate state
                etimer_set(&et, CLOCK_SECOND * 5);
                break;
            }
        }
    }

    PROCESS_END();
}