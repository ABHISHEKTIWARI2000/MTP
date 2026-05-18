/*
 * IBA Authentication Implementation for Contiki-NG/Cooja with CoAP
 *
 * Based on the paper: "IBA: A secure and efficient device-to-device
 * interaction-based authentication scheme for Internet of Things"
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

#include <string.h>
#include <stdlib.h>

/* Log configuration */
#include "sys/log.h"
#define LOG_MODULE "IBA"
#define LOG_LEVEL LOG_LEVEL_INFO

/* Configuration parameters */
#define HASH_SIZE 32        // SHA-256 produces 32 bytes output
#define ID_SIZE 32          // Size of temporary identities
#define INDEX_SIZE 16       // Size of index value
#define MAX_INTERACTIONS 10 // Maximum number of interactions to store
#define TIME_WINDOW_WIDTH 5 // Default value for v (width of time window)
#define SESSION_TIMEOUT 10  // Session duration threshold in seconds

/* IBA authentication states */
typedef enum
{
    IBA_IDLE,
    IBA_REGISTERING,
    IBA_REG_COMPLETED,
    IBA_AUTH_STEP1,
    IBA_AUTH_STEP2,
    IBA_AUTH_STEP3,
    IBA_AUTH_STEP4,
    IBA_AUTH_COMPLETED
} iba_state_t;

/* Structure for an interaction record */
typedef struct
{
    clock_time_t timestamp;    // Time of interaction
    uint8_t entity_a[ID_SIZE]; // Entity A identifier
    uint8_t entity_b[ID_SIZE]; // Entity B identifier
    uint8_t object[HASH_SIZE]; // Object of interaction
    uint8_t operation;         // Operation type
    uint8_t misc[HASH_SIZE];   // Miscellaneous data
} interaction_record_t;

/* Global variables */
static iba_state_t iba_state = IBA_IDLE;
static uint8_t own_temp_id[ID_SIZE];                          // Own temporary identity
static uint8_t peer_temp_id[ID_SIZE];                         // Peer's temporary identity
static uint8_t session_key[HASH_SIZE];                        // Session key
static interaction_record_t interaction_db[MAX_INTERACTIONS]; // Interaction database
static uint8_t interaction_count = 0;
static uint8_t last_interaction_object[HASH_SIZE];
static struct etimer auth_timer;

/* Utility functions */

// Simple SHA-256 hash function simulation
static void hash_function(uint8_t *input, size_t input_len, uint8_t *output)
{
    // This is a placeholder - in a real implementation, you would use a proper
    // SHA-256 implementation like from ContikiSec or an external library

    // For simulation, we'll just do a simple operation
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

// Get an interaction record by index
static interaction_record_t *get_interaction(uint8_t index)
{
    if (index < interaction_count)
    {
        return &interaction_db[index];
    }
    return NULL;
}

// Add a new interaction record
static uint8_t add_interaction(interaction_record_t *record)
{
    if (interaction_count < MAX_INTERACTIONS)
    {
        memcpy(&interaction_db[interaction_count], record, sizeof(interaction_record_t));
        return interaction_count++;
    }
    // If database is full, replace the oldest record
    memmove(&interaction_db[0], &interaction_db[1], sizeof(interaction_record_t) * (MAX_INTERACTIONS - 1));
    memcpy(&interaction_db[MAX_INTERACTIONS - 1], record, sizeof(interaction_record_t));
    return MAX_INTERACTIONS - 1;
}

/* IBA Authentication Implementation */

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

/* CoAP Resource Handlers */

// Registration resource handler
static void registration_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer,
                                 uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *request_data;
    int request_len = coap_get_payload(request, &request_data);

    if (request->code == COAP_POST)
    {
        if (request_len == ID_SIZE)
        {
            // Store peer's temporary identity
            memcpy(peer_temp_id, request_data, ID_SIZE);

            // Generate our temporary identity if not already done
            if (iba_state == IBA_IDLE)
            {
                generate_temp_id(own_temp_id);
            }

            // Prepare response with our temporary ID
            coap_set_header_content_format(response, APPLICATION_OCTET_STREAM);
            coap_set_payload(response, own_temp_id, ID_SIZE);

            // Generate random number for initial interaction record
            uint8_t random_data[HASH_SIZE];
            generate_random_bytes(random_data, HASH_SIZE);

            // Add initial interactions to database
            interaction_record_t initial_record;
            initial_record.timestamp = clock_time();
            memcpy(initial_record.entity_a, own_temp_id, ID_SIZE);
            memcpy(initial_record.entity_b, peer_temp_id, ID_SIZE);
            memcpy(initial_record.object, random_data, HASH_SIZE);
            initial_record.operation = 1; // Example operation code for initialization
            memcpy(initial_record.misc, "INIT", 4);

            add_interaction(&initial_record);

            // Store the last interaction object
            memcpy(last_interaction_object, initial_record.object, HASH_SIZE);

            LOG_INFO("Registration completed with peer\n");
            iba_state = IBA_REG_COMPLETED;
        }
        else
        {
            coap_set_status_code(response, BAD_REQUEST_4_00);
        }
    }
    else
    {
        coap_set_status_code(response, METHOD_NOT_ALLOWED_4_05);
    }
}

// Authentication Step 1 resource handler (Source device initiates)
static void auth_step1_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer,
                               uint16_t preferred_size, int32_t *offset)
{
    if (iba_state == IBA_REG_COMPLETED || iba_state == IBA_AUTH_COMPLETED)
    {
        // Generate timestamp T1
        uint32_t timestamp_t1 = (uint32_t)clock_seconds();

        // Generate random index I0
        uint8_t index_i0[INDEX_SIZE];
        generate_random_bytes(index_i0, INDEX_SIZE);

        // Compute M1 = h(T1 || L) ⊕ I0
        uint8_t hash_input[sizeof(uint32_t) + HASH_SIZE];
        memcpy(hash_input, &timestamp_t1, sizeof(uint32_t));
        memcpy(hash_input + sizeof(uint32_t), last_interaction_object, HASH_SIZE);

        uint8_t hash_result[HASH_SIZE];
        hash_function(hash_input, sizeof(uint32_t) + HASH_SIZE, hash_result);

        uint8_t m1[HASH_SIZE];
        xor_operation(hash_result, index_i0, MIN(HASH_SIZE, INDEX_SIZE), m1);

        // Prepare auth message: {M1, TID_S, T1}
        uint8_t auth_message[HASH_SIZE + ID_SIZE + sizeof(uint32_t)];
        memcpy(auth_message, m1, HASH_SIZE);
        memcpy(auth_message + HASH_SIZE, own_temp_id, ID_SIZE);
        memcpy(auth_message + HASH_SIZE + ID_SIZE, &timestamp_t1, sizeof(uint32_t));

        // Send message via CoAP response
        coap_set_header_content_format(response, APPLICATION_OCTET_STREAM);
        coap_set_payload(response, auth_message, HASH_SIZE + ID_SIZE + sizeof(uint32_t));

        iba_state = IBA_AUTH_STEP1;
        // Start timer for authentication timeout
        etimer_set(&auth_timer, CLOCK_SECOND * SESSION_TIMEOUT);
    }
    else
    {
        coap_set_status_code(response, SERVICE_UNAVAILABLE_5_03);
        LOG_INFO("Authentication failed: Not in ready state\n");
    }
}

// Authentication Step 2 resource handler (Destination device responds)
static void auth_step2_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer,
                               uint16_t preferred_size, int32_t *offset)
{
    if (request->code == COAP_POST)
    {
        const uint8_t *request_data;
        int request_len = coap_get_payload(request, &request_data);

        if (request_len == (HASH_SIZE + ID_SIZE + sizeof(uint32_t)))
        {
            // Extract M1, TID_S, T1 from request
            uint8_t m1[HASH_SIZE];
            uint8_t received_tid[ID_SIZE];
            uint32_t timestamp_t1;

            memcpy(m1, request_data, HASH_SIZE);
            memcpy(received_tid, request_data + HASH_SIZE, ID_SIZE);
            memcpy(&timestamp_t1, request_data + HASH_SIZE + ID_SIZE, sizeof(uint32_t));

            // Generate timestamp T2
            uint32_t timestamp_t2 = (uint32_t)clock_seconds();

            // Check if TID_S is valid and timestamp is fresh
            if (memcmp(received_tid, peer_temp_id, ID_SIZE) == 0 &&
                (timestamp_t2 - timestamp_t1) <= SESSION_TIMEOUT)
            {

                // Compute I0 = M1 ⊕ h(T1 || L)
                uint8_t hash_input[sizeof(uint32_t) + HASH_SIZE];
                memcpy(hash_input, &timestamp_t1, sizeof(uint32_t));
                memcpy(hash_input + sizeof(uint32_t), last_interaction_object, HASH_SIZE);

                uint8_t hash_result[HASH_SIZE];
                hash_function(hash_input, sizeof(uint32_t) + HASH_SIZE, hash_result);

                uint8_t index_i0[HASH_SIZE];
                xor_operation(m1, hash_result, HASH_SIZE, index_i0);

                // Get interaction record at index I0
                interaction_record_t *record_i0 = get_interaction(index_i0[0] % interaction_count);
                uint8_t record_data[HASH_SIZE]; // Simulated record data
                if (record_i0)
                {
                    memcpy(record_data, record_i0->object, HASH_SIZE);
                }
                else
                {
                    // Handle error - no record found
                    coap_set_status_code(response, BAD_REQUEST_4_00);
                    return;
                }

                // Compute M2 = h(T2 || L || R(I0))
                uint8_t m2_input[sizeof(uint32_t) + HASH_SIZE + HASH_SIZE];
                memcpy(m2_input, &timestamp_t2, sizeof(uint32_t));
                memcpy(m2_input + sizeof(uint32_t), last_interaction_object, HASH_SIZE);
                memcpy(m2_input + sizeof(uint32_t) + HASH_SIZE, record_data, HASH_SIZE);

                uint8_t m2[HASH_SIZE];
                hash_function(m2_input, sizeof(uint32_t) + HASH_SIZE + HASH_SIZE, m2);

                // Choose time window width and generate random index list
                uint8_t v = TIME_WINDOW_WIDTH;
                uint8_t j_indices[TIME_WINDOW_WIDTH];
                for (int i = 0; i < v; i++)
                {
                    j_indices[i] = random_rand() % interaction_count;
                }

                // Compute M3i for each i in [1, v]
                uint8_t m3[TIME_WINDOW_WIDTH][HASH_SIZE];

                for (int i = 0; i < v; i++)
                {
                    // Compute h(T2 || R(I0))
                    uint8_t hash_input[sizeof(uint32_t) + HASH_SIZE];
                    memcpy(hash_input, &timestamp_t2, sizeof(uint32_t));
                    memcpy(hash_input + sizeof(uint32_t), record_data, HASH_SIZE);

                    uint8_t hash_result[HASH_SIZE];
                    hash_function(hash_input, sizeof(uint32_t) + HASH_SIZE, hash_result);

                    // Compute M3i = h(T2 || R(I0)) ⊕ Ji
                    uint8_t ji = j_indices[i];
                    xor_operation(hash_result, &ji, 1, m3[i]);
                }

                // Prepare response: {T2, M2, M3}
                uint8_t response_data[sizeof(uint32_t) + HASH_SIZE + (TIME_WINDOW_WIDTH * HASH_SIZE)];
                memcpy(response_data, &timestamp_t2, sizeof(uint32_t));
                memcpy(response_data + sizeof(uint32_t), m2, HASH_SIZE);

                for (int i = 0; i < v; i++)
                {
                    memcpy(response_data + sizeof(uint32_t) + HASH_SIZE + (i * HASH_SIZE), m3[i], HASH_SIZE);
                }

                coap_set_header_content_format(response, APPLICATION_OCTET_STREAM);
                coap_set_payload(response, response_data, sizeof(uint32_t) + HASH_SIZE + (v * HASH_SIZE));

                iba_state = IBA_AUTH_STEP2;
            }
            else
            {
                coap_set_status_code(response, UNAUTHORIZED_4_01);
                LOG_INFO("Authentication failed: Invalid ID or timestamp\n");
            }
        }
        else
        {
            coap_set_status_code(response, BAD_REQUEST_4_00);
        }
    }
    else
    {
        coap_set_status_code(response, METHOD_NOT_ALLOWED_4_05);
    }
}

// Authentication Step 3 resource handler (Source device verifies and generates session key)
static void auth_step3_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer,
                               uint16_t preferred_size, int32_t *offset)
{
    if (request->code == COAP_POST && iba_state == IBA_AUTH_STEP1)
    {
        const uint8_t *request_data;
        int request_len = coap_get_payload(request, &request_data);

        if (request_len >= (sizeof(uint32_t) + HASH_SIZE + HASH_SIZE))
        {
            // Extract T2, M2, M3 from request
            uint32_t timestamp_t2;
            uint8_t m2[HASH_SIZE];

            memcpy(&timestamp_t2, request_data, sizeof(uint32_t));
            memcpy(m2, request_data + sizeof(uint32_t), HASH_SIZE);

            // Check if timestamp is fresh
            uint32_t timestamp_t3 = (uint32_t)clock_seconds();
            if ((timestamp_t3 - timestamp_t2) <= SESSION_TIMEOUT)
            {

                // Verify M2 (simplification for demonstration)
                // In a real implementation, we would need to keep track of I0 from step 1
                // and verify M2 = h(T2 || L || R(I0))

                // For simplicity, we're skipping the actual extraction of J values
                // In a real implementation, we would need to:
                // 1. Keep track of I0 from step 1
                // 2. Calculate h(T2 || R(I0))
                // 3. XOR with each M3i to get Ji

                // Generate session key K = h(R(I0) || R(J))
                // This is a simplified version
                uint8_t session_key_input[HASH_SIZE * 2];
                memcpy(session_key_input, "RECORD_I0", 9);            // Placeholder
                memcpy(session_key_input + HASH_SIZE, "RECORD_J", 8); // Placeholder

                hash_function(session_key_input, HASH_SIZE * 2, session_key);

                // Compute M4 = h(T3 || R(I0) || K)
                uint8_t m4_input[sizeof(uint32_t) + HASH_SIZE + HASH_SIZE];
                memcpy(m4_input, &timestamp_t3, sizeof(uint32_t));
                memcpy(m4_input + sizeof(uint32_t), "RECORD_I0", 9); // Placeholder
                memcpy(m4_input + sizeof(uint32_t) + HASH_SIZE, session_key, HASH_SIZE);

                uint8_t m4[HASH_SIZE];
                hash_function(m4_input, sizeof(uint32_t) + HASH_SIZE + HASH_SIZE, m4);

                // Prepare response: {T3, M4}
                uint8_t response_data[sizeof(uint32_t) + HASH_SIZE];
                memcpy(response_data, &timestamp_t3, sizeof(uint32_t));
                memcpy(response_data + sizeof(uint32_t), m4, HASH_SIZE);

                coap_set_header_content_format(response, APPLICATION_OCTET_STREAM);
                coap_set_payload(response, response_data, sizeof(uint32_t) + HASH_SIZE);

                iba_state = IBA_AUTH_STEP3;
            }
            else
            {
                coap_set_status_code(response, UNAUTHORIZED_4_01);
                LOG_INFO("Authentication failed: Timestamp expired\n");
            }
        }
        else
        {
            coap_set_status_code(response, BAD_REQUEST_4_00);
        }
    }
    else
    {
        coap_set_status_code(response, METHOD_NOT_ALLOWED_4_05);
    }
}

// Authentication Step 4 resource handler (Destination device verifies and completes)
static void auth_step4_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer,
                               uint16_t preferred_size, int32_t *offset)
{
    if (request->code == COAP_POST && iba_state == IBA_AUTH_STEP2)
    {
        const uint8_t *request_data;
        int request_len = coap_get_payload(request, &request_data);

        if (request_len == (sizeof(uint32_t) + HASH_SIZE))
        {
            // Extract T3, M4 from request
            uint32_t timestamp_t3;
            uint8_t m4[HASH_SIZE];

            memcpy(&timestamp_t3, request_data, sizeof(uint32_t));
            memcpy(m4, request_data + sizeof(uint32_t), HASH_SIZE);

            // Check if timestamp is fresh
            uint32_t timestamp_t4 = (uint32_t)clock_seconds();
            if ((timestamp_t4 - timestamp_t3) <= SESSION_TIMEOUT)
            {

                // Compute session key (simplified)
                // In a real implementation, we would use the same approach as in step 3
                uint8_t computed_session_key[HASH_SIZE];
                memcpy(computed_session_key, session_key, HASH_SIZE); // Placeholder

                // Verify M4 (simplified)
                // In a real implementation, we would compute h(T3 || R(I0) || K) and compare with M4

                // Update peer's temporary identity
                // TID'_S = h(TID_S || R(I0))
                uint8_t record_i0[9] = "RECORD_I0";      // Convert to uint8_t array
                update_temp_id(peer_temp_id, record_i0); // Placeholder

                coap_set_status_code(response, CHANGED_2_04);
                LOG_INFO("Authentication successful, session key established\n");

                iba_state = IBA_AUTH_COMPLETED;
            }
            else
            {
                coap_set_status_code(response, UNAUTHORIZED_4_01);
                LOG_INFO("Authentication failed: Timestamp expired\n");
            }
        }
        else
        {
            coap_set_status_code(response, BAD_REQUEST_4_00);
        }
    }
    else
    {
        coap_set_status_code(response, METHOD_NOT_ALLOWED_4_05);
    }
}

/* Resource definition */
RESOURCE(iba_register,
         "title=\"IBA Registration\";rt=\"IBA\"",
         NULL,
         registration_handler,
         NULL,
         NULL);

RESOURCE(iba_auth_step1,
         "title=\"IBA Auth Step 1\";rt=\"IBA\"",
         auth_step1_handler,
         NULL,
         NULL,
         NULL);

RESOURCE(iba_auth_step2,
         "title=\"IBA Auth Step 2\";rt=\"IBA\"",
         NULL,
         auth_step2_handler,
         NULL,
         NULL);

RESOURCE(iba_auth_step3,
         "title=\"IBA Auth Step 3\";rt=\"IBA\"",
         NULL,
         auth_step3_handler,
         NULL,
         NULL);

RESOURCE(iba_auth_step4,
         "title=\"IBA Auth Step 4\";rt=\"IBA\"",
         NULL,
         auth_step4_handler,
         NULL,
         NULL);

PROCESS(iba_process, "IBA Authentication Process");
AUTOSTART_PROCESSES(&iba_process);

PROCESS_THREAD(iba_process, ev, data)
{
    PROCESS_BEGIN();

    /* Initialize random number generator */
    random_init(clock_time());

    /* Initialize state */
    iba_state = IBA_IDLE;

    /* Activate resources */
    coap_activate_resource(&iba_register, "iba/register");
    coap_activate_resource(&iba_auth_step1, "iba/auth/step1");
    coap_activate_resource(&iba_auth_step2, "iba/auth/step2");
    coap_activate_resource(&iba_auth_step3, "iba/auth/step3");
    coap_activate_resource(&iba_auth_step4, "iba/auth/step4");

    LOG_INFO("IBA Authentication module initialized\n");

    /* Handle events */
    while (1)
    {
        PROCESS_WAIT_EVENT();

        if (ev == PROCESS_EVENT_TIMER && data == &auth_timer)
        {
            if (iba_state == IBA_AUTH_STEP1 || iba_state == IBA_AUTH_STEP2 ||
                iba_state == IBA_AUTH_STEP3)
            {
                LOG_INFO("Authentication timeout occurred\n");
                iba_state = IBA_REG_COMPLETED; // Return to ready state
            }
        }
    }

    PROCESS_END();
}