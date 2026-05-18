/*
 * CoAP Client Implementation for Node Registration and Mutual Authentication
 */

 #include <stdio.h>
 #include <stdlib.h>
 #include <string.h>
 #include <time.h>
 #include <stdbool.h>
 #include "contiki.h"
 #include "contiki-net.h"
 #include "coap-engine.h"
 #include "coap-blocking-api.h"
 #include "sys/node-id.h"
 #include "lib/random.h"
 
 /* Log configuration */
 #include "coap-log.h"
 #define LOG_MODULE "Node-Client"
 #define LOG_LEVEL LOG_LEVEL_APP
 
 /* CA server endpoint */
 #define CA_EP "coap://[fe80::201:1:1:1]"
 
 /* Peer node endpoints (for mutual authentication) */
 #define NODE5_EP "coap://[fe80::205:5:5:5]"
 #define NODE6_EP "coap://[fe80::206:6:6:6]"
 
 /* Node IDs for mutual authentication */
 #define NODE5_ID 5
 #define NODE6_ID 6
 
 /* Constants */
 #define ID_SIZE 32         // Increased buffer size to prevent overflow
 #define NONCE_SIZE 16
 #define HASH_SIZE 16
 #define MAX_TIME_DELTA 60  // Maximum time difference for nonces (seconds)
 
 /* Node parameters */
 uint32_t secret_x;           // Node's secret
 uint32_t W_i;                // Witness received from CA
 uint32_t N;                  // Public modulus received from CA
 uint32_t Z_i;                // Calculated Z value for verification
 uint8_t registration_complete = 0;
 uint8_t verification_complete = 0;
 uint8_t mutual_auth_started = 0;
 uint8_t mutual_auth_complete = 0;
 uint8_t send_final_ack_flag = 0;
 uint8_t auth_response_received = 0;   // New flag to track auth response
 char node_ID[ID_SIZE];       // Changed to char array for better string handling
 char peer_ID[ID_SIZE];       // Changed to char array for better string handling
 
 /* Mutual authentication parameters */
 static uint8_t nonce_A[NONCE_SIZE];  // Our nonce
 static uint8_t nonce_B[NONCE_SIZE];  // Peer's nonce
 static uint8_t K_A[HASH_SIZE];       // Our key
 static uint8_t K_B_prime[HASH_SIZE]; // Calculated key from peer
 static uint8_t M_A[HASH_SIZE];       // Our message
 static uint8_t M_B[HASH_SIZE];       // Peer's message
 static uint8_t session_key[HASH_SIZE]; // Final session key
 
 /* External resources */
 extern coap_resource_t res_witness;
 
 /* Timers */
 static struct etimer registration_timer;
 static struct etimer auth_timer;
 
 /* Forward declaration of the process */
 PROCESS_NAME(node_client_process);
 
 /* Function for modular exponentiation */
 uint32_t mod_pow(uint32_t base, uint32_t exp, uint32_t mod) {
     uint32_t result = 1;
     base = base % mod;
     while (exp > 0) {
         if (exp % 2 == 1)
             result = (result * base) % mod;
         exp = exp >> 1;
         base = (base * base) % mod;
     }
     return result;
 }
 
 /* Simple hash function (in production use SHA-256) */
 static void hash_function(uint8_t *data, size_t data_len, uint8_t *hash) {
     // In real implementation, use a proper cryptographic hash function
     memset(hash, 0, HASH_SIZE); // Initialize hash to zeros
     
     for (size_t i = 0; i < HASH_SIZE; i++) {
         for (size_t j = i; j < data_len; j += HASH_SIZE) {
             hash[i] ^= data[j % data_len];
         }
     }
 }
 
 /* XOR two buffers */
 static void xor_buffers(uint8_t *a, uint8_t *b, size_t len, uint8_t *result) {
     for (size_t i = 0; i < len; i++) {
         result[i] = a[i] ^ b[i];
     }
 }
 
 /* Generate nonce with timestamp */
 static void generate_nonce(uint8_t *nonce) {
     // Fill most of the nonce with random data
     for (int i = 0; i < NONCE_SIZE - sizeof(time_t); i++) {
         nonce[i] = random_rand() & 0xFF;
     }
     
     // Add timestamp at the end
     time_t current_time = time(NULL);
     memcpy(&nonce[NONCE_SIZE - sizeof(time_t)], &current_time, sizeof(time_t));
 }
 
 /* Check nonce freshness */
 static bool check_nonce_freshness(uint8_t *nonce) {
     time_t nonce_time;
     time_t current_time = time(NULL);
     
     memcpy(&nonce_time, &nonce[NONCE_SIZE - sizeof(time_t)], sizeof(time_t));
     
     return (current_time - nonce_time <= MAX_TIME_DELTA);
 }
 
 /* Handler for verification response */
 void handle_verification_response(coap_message_t *response) {
     if (response == NULL) {
         printf("Verification request timed out\n");
         return;
     }
     
     const uint8_t *chunk;
     int len = coap_get_payload(response, &chunk);
     
     if (len > 0) {
         // Check if CA response is ACK
         if (strncmp((const char *)chunk, "ACK", 3) == 0) {
             printf("Verification successful: Received ACK from CA\n");
             verification_complete = 1;
             
             // If we're node 5 or 6, start mutual authentication after verification
             if (node_id == NODE5_ID || node_id == NODE6_ID) {
                 if (!mutual_auth_started) {
                     printf("Node %d initiating mutual authentication process\n", node_id);
                     etimer_set(&auth_timer, CLOCK_SECOND * 5);
                     mutual_auth_started = 1;
                 }
             }
         } else {
             printf("Verification failed: Received %s from CA\n", (const char *)chunk);
         }
     }
 }
 
 /* Handler for registration response */
 static void handle_registration_response(coap_message_t *response) {
     if (response == NULL) {
         printf("Registration request timed out\n");
         return;
     }
     
     const uint8_t *chunk;
     int len = coap_get_payload(response, &chunk);
     
     if (len > 0) {
         // Check if response is PENDING
         if (strncmp((const char *)chunk, "PENDING", 7) == 0) {
             printf("Registration pending: Waiting for all nodes to register\n");
             // Try again after a delay
             etimer_set(&registration_timer, CLOCK_SECOND * 10);
             return;
         }
         
         // Parse the response from CA (W_i, N)
         if (sscanf((const char *)chunk, "%u,%u", &W_i, &N) == 2) {
             printf("Received from CA: W_i = %u, N = %u\n", W_i, N);
             
             // Calculate Z_i = W_i^x_i mod N
             Z_i = mod_pow(W_i, secret_x, N);
             printf("Calculated Z_i = %u\n", Z_i);
             
             registration_complete = 1;
         }
     }
 }
 
 /* Handler for mutual authentication initial response (from Node B) */
 static void handle_auth_initial_response(coap_message_t *response) {
     printf(">>> Received response to auth request\n");
 
     if (response == NULL) {
         printf("Authentication request timed out\n");
         return;
     }
     
     const uint8_t *chunk;
     int len = coap_get_payload(response, &chunk);
     
     printf(">>> Response payload length: %d\n", len);
     
     if (len >= (HASH_SIZE + NONCE_SIZE)) {
         printf("Received authentication response from peer\n");
         
         // Extract M_B, nonce_B, and ID_B from the response
         memcpy(M_B, chunk, HASH_SIZE);
         memcpy(nonce_B, chunk + HASH_SIZE, NONCE_SIZE);
         
         // Safely copy the string ID with bounds checking
         if (len >= (HASH_SIZE + NONCE_SIZE + 1)) {
             strncpy(peer_ID, (const char *)(chunk + HASH_SIZE + NONCE_SIZE), ID_SIZE - 1);
             peer_ID[ID_SIZE - 1] = '\0'; // Ensure null-termination
             printf("Received peer ID: %s\n", peer_ID);
         } else {
             printf("Warning: Response contains no peer ID\n");
             // Use the previously set peer ID
         }
         
         // Print first few bytes of M_B and nonce_B for debugging
         printf(">>> First 4 bytes of M_B: %02x %02x %02x %02x\n", 
                M_B[0], M_B[1], M_B[2], M_B[3]);
         
         // Check nonce freshness
         if (!check_nonce_freshness(nonce_B)) {
             printf("Peer's nonce is not fresh, authentication failed\n");
             return;
         }
         
         // Calculate K_B' = M_B ⊕ Z_A
         xor_buffers(M_B, (uint8_t *)&Z_i, HASH_SIZE, K_B_prime);
         
         // Calculate K_A' = H(Z_A || ID_B || ID_A || nonce_B || nonce_A)
         uint8_t hash_data[sizeof(Z_i) + 2*ID_SIZE + 2*NONCE_SIZE];
         size_t offset = 0;
         
         memcpy(hash_data + offset, &Z_i, sizeof(Z_i));
         offset += sizeof(Z_i);
         memcpy(hash_data + offset, peer_ID, strlen(peer_ID));
         offset += strlen(peer_ID);
         memcpy(hash_data + offset, node_ID, strlen(node_ID));
         offset += strlen(node_ID);
         memcpy(hash_data + offset, nonce_B, NONCE_SIZE);
         offset += NONCE_SIZE;
         memcpy(hash_data + offset, nonce_A, NONCE_SIZE);
         offset += NONCE_SIZE;
         
         uint8_t K_A_prime[HASH_SIZE];
         hash_function(hash_data, offset, K_A_prime);
         
         // Verify K_B' equals K_A'
         if (memcmp(K_B_prime, K_A_prime, HASH_SIZE) == 0) {
             printf("Authentication successful with peer\n");
             
             // Store the session key
             memcpy(session_key, K_A_prime, HASH_SIZE);
             auth_response_received = 1;  // Set flag to indicate response was received
             send_final_ack_flag = 1;     // Need to send final ACK
             
             // Set timer to handle ACK in the main process immediately
             etimer_set(&auth_timer, CLOCK_SECOND / 2);
         } else {
             printf("Authentication failed: Key verification failed\n");
             printf(">>> K_B_prime vs K_A_prime first 4 bytes: [%02x %02x %02x %02x] vs [%02x %02x %02x %02x]\n",
                   K_B_prime[0], K_B_prime[1], K_B_prime[2], K_B_prime[3],
                   K_A_prime[0], K_A_prime[1], K_A_prime[2], K_A_prime[3]);
         }
     } else {
         printf("Error: Response payload too short (%d bytes)\n", len);
     }
 }
 
 /* Handler for final ACK response */
 static void handle_auth_ack_response(coap_message_t *response) {
     if (response == NULL) {
         printf("ACK request timed out\n");
         return;
     }
     
     printf("Authentication ACK confirmed with peer\n");
     mutual_auth_complete = 1;
 }
 
 /* Prepare authentication request data */
 static void prepare_auth_data(uint8_t *auth_payload, size_t payload_size) {
     if (auth_payload == NULL || payload_size < (HASH_SIZE + NONCE_SIZE + ID_SIZE)) {
         printf("Invalid buffer for auth data\n");
         return;
     }
     
     // Generate nonce
     generate_nonce(nonce_A);
     
     printf(">>> Generated nonce_A, first 4 bytes: %02x %02x %02x %02x\n", 
            nonce_A[0], nonce_A[1], nonce_A[2], nonce_A[3]);
     
     // Calculate K_A = H(Z_A || ID_A || ID_B || nonce_A)
     uint8_t hash_data[sizeof(Z_i) + 2*ID_SIZE + NONCE_SIZE];
     size_t offset = 0;
     
     memcpy(hash_data + offset, &Z_i, sizeof(Z_i));
     offset += sizeof(Z_i);
     memcpy(hash_data + offset, node_ID, strlen(node_ID));
     offset += strlen(node_ID);
     memcpy(hash_data + offset, peer_ID, strlen(peer_ID));
     offset += strlen(peer_ID);
     memcpy(hash_data + offset, nonce_A, NONCE_SIZE);
     offset += NONCE_SIZE;
     
     hash_function(hash_data, offset, K_A);
     
     // Calculate M_A = K_A ⊕ Z_A
     xor_buffers(K_A, (uint8_t *)&Z_i, HASH_SIZE, M_A);
     
     // Prepare auth request payload: M_A, nonce_A, ID_A
     memcpy(auth_payload, M_A, HASH_SIZE);
     memcpy(auth_payload + HASH_SIZE, nonce_A, NONCE_SIZE);
     
     // Copy node ID as string
     strncpy((char *)(auth_payload + HASH_SIZE + NONCE_SIZE), node_ID, ID_SIZE - 1);
     auth_payload[HASH_SIZE + NONCE_SIZE + ID_SIZE - 1] = '\0';
     
     printf(">>> Prepared auth data: M_A[0-3]: %02x %02x %02x %02x, ID: %s\n",
           M_A[0], M_A[1], M_A[2], M_A[3], node_ID);
 }
 
 /* Resource handler for auth request (receiving from Node A) */
 static void res_auth_request_handler(coap_message_t *request, coap_message_t *response, 
                                    uint8_t *buffer, uint16_t preferred_size, int32_t *offset) {
     const uint8_t *payload;
     int payload_len = coap_get_payload(request, &payload);
     
     if (payload_len >= (HASH_SIZE + NONCE_SIZE)) {
         printf("Received authentication request from peer\n");
         
         // Extract M_A, nonce_A, and ID_A from the request
         uint8_t recv_M_A[HASH_SIZE], recv_nonce_A[NONCE_SIZE];
         char id_A[ID_SIZE];
         
         memcpy(recv_M_A, payload, HASH_SIZE);
         memcpy(recv_nonce_A, payload + HASH_SIZE, NONCE_SIZE);
         
         // Safely copy the peer ID with bounds checking
         if (payload_len >= (HASH_SIZE + NONCE_SIZE + 1)) {
             strncpy(id_A, (const char *)(payload + HASH_SIZE + NONCE_SIZE), ID_SIZE - 1);
             id_A[ID_SIZE - 1] = '\0'; // Ensure null-termination
             printf("Received auth from peer ID: %s\n", id_A);
         } else {
             printf("Warning: Request contains no peer ID\n");
             strcpy(id_A, node_id == NODE5_ID ? "NODE6" : "NODE5");
         }
         
         memcpy(nonce_A, recv_nonce_A, NONCE_SIZE); // Store peer's nonce
         
         // Verify nonce freshness
         if (!check_nonce_freshness(recv_nonce_A)) {
             printf("Peer's nonce is not fresh, authentication failed\n");
             coap_set_status_code(response, BAD_REQUEST_4_00);
             return;
         }
         
         // Calculate K_A' = M_A ⊕ Z_B
         uint8_t K_A_prime[HASH_SIZE];
         xor_buffers(recv_M_A, (uint8_t *)&Z_i, HASH_SIZE, K_A_prime);
         
         // Calculate K_B = H(Z_B || ID_A || ID_B || nonce_A)
         uint8_t hash_data[sizeof(Z_i) + 2*ID_SIZE + NONCE_SIZE];
         size_t offset = 0;
         
         memcpy(hash_data + offset, &Z_i, sizeof(Z_i));
         offset += sizeof(Z_i);
         memcpy(hash_data + offset, id_A, strlen(id_A));
         offset += strlen(id_A);
         memcpy(hash_data + offset, node_ID, strlen(node_ID));
         offset += strlen(node_ID);
         memcpy(hash_data + offset, recv_nonce_A, NONCE_SIZE);
         offset += NONCE_SIZE;
         
         uint8_t K_B[HASH_SIZE];
         hash_function(hash_data, offset, K_B);
         
         // Verify K_A' equals K_B
         if (memcmp(K_A_prime, K_B, HASH_SIZE) != 0) {
             printf("Authentication failed: Key verification failed\n");
             coap_set_status_code(response, UNAUTHORIZED_4_01);
             return;
         }
         
         // Generate NonceB
         generate_nonce(nonce_B);
         
         // Calculate K_B' = H(Z_B || ID_B || ID_A || nonce_B || nonce_A)
         memset(hash_data, 0, sizeof(hash_data)); // Reset
         offset = 0;
         
         memcpy(hash_data + offset, &Z_i, sizeof(Z_i));
         offset += sizeof(Z_i);
         memcpy(hash_data + offset, node_ID, strlen(node_ID));
         offset += strlen(node_ID);
         memcpy(hash_data + offset, id_A, strlen(id_A));
         offset += strlen(id_A);
         memcpy(hash_data + offset, nonce_B, NONCE_SIZE);
         offset += NONCE_SIZE;
         memcpy(hash_data + offset, recv_nonce_A, NONCE_SIZE);
         offset += NONCE_SIZE;
         
         uint8_t local_K_B_prime[HASH_SIZE];
         hash_function(hash_data, offset, local_K_B_prime);
         
         // Store session key
         memcpy(session_key, local_K_B_prime, HASH_SIZE);
         memcpy(K_B_prime, local_K_B_prime, HASH_SIZE);
         
         // Calculate M_B = K_B' ⊕ Z_B
         uint8_t local_M_B[HASH_SIZE];
         xor_buffers(local_K_B_prime, (uint8_t *)&Z_i, HASH_SIZE, local_M_B);
         memcpy(M_B, local_M_B, HASH_SIZE);
         
         // Prepare response payload: M_B, nonce_B, ID_B
         uint8_t resp_payload[HASH_SIZE + NONCE_SIZE + ID_SIZE];
         memcpy(resp_payload, local_M_B, HASH_SIZE);
         memcpy(resp_payload + HASH_SIZE, nonce_B, NONCE_SIZE);
         
         // Copy node ID as string
         strncpy((char *)(resp_payload + HASH_SIZE + NONCE_SIZE), node_ID, ID_SIZE - 1);
         resp_payload[HASH_SIZE + NONCE_SIZE + ID_SIZE - 1] = '\0';
         
         // Send response
         coap_set_header_content_format(response, APPLICATION_OCTET_STREAM);
         
         // Use the actual length of the payload including the null terminator
         int resp_len = HASH_SIZE + NONCE_SIZE + strlen(node_ID) + 1;
         coap_set_payload(response, resp_payload, resp_len);
         
         printf("Authentication phase 1 successful, sending response with %d bytes\n", resp_len);
         printf(">>> Response M_B[0-3]: %02x %02x %02x %02x\n", 
                local_M_B[0], local_M_B[1], local_M_B[2], local_M_B[3]);
     } else {
         printf("Error: Request payload too short (%d bytes)\n", payload_len);
         coap_set_status_code(response, BAD_REQUEST_4_00);
     }
 }
 
 /* Resource handler for authentication acknowledgment */
 static void res_auth_ack_handler(coap_message_t *request, coap_message_t *response, 
                                uint8_t *buffer, uint16_t preferred_size, int32_t *offset) {
     printf("Received final ACK from peer\n");
     mutual_auth_complete = 1;
     
     coap_set_header_content_format(response, TEXT_PLAIN);
     coap_set_payload(response, (uint8_t *)"OK", 2);
 }
 
 /* Define resources */
 RESOURCE(res_auth_request,
          "title=\"Authentication Request\";rt=\"Text\"",
          NULL,
          res_auth_request_handler,
          NULL,
          NULL);
 
 RESOURCE(res_auth_ack,
          "title=\"Authentication ACK\";rt=\"Text\"",
          NULL,
          res_auth_ack_handler,
          NULL,
          NULL);
 
 /* Main process */
 PROCESS(node_client_process, "Node Client Process");
 AUTOSTART_PROCESSES(&node_client_process);
 
 PROCESS_THREAD(node_client_process, ev, data) {
     PROCESS_BEGIN();
     
     printf("Starting Node %d\n", node_id);
     
     // Generate random secret x_i between 1 and 100
     secret_x = random_rand() % 100 + 1;
     printf("Generated secret x = %u\n", secret_x);
     
     // Initialize node_ID and peer_ID to prevent buffer issues
     memset(node_ID, 0, ID_SIZE);
     memset(peer_ID, 0, ID_SIZE);
     
     // Set node ID string - Use safer string handling
     if (node_id == NODE5_ID) {
         strcpy(node_ID, "NODE5");
         strcpy(peer_ID, "NODE6");
     } else if (node_id == NODE6_ID) {
         strcpy(node_ID, "NODE6");
         strcpy(peer_ID, "NODE5");
     } else {
         snprintf(node_ID, ID_SIZE, "NODE%d", node_id);
     }
     
     printf("Node ID: %s, Peer ID: %s\n", node_ID, peer_ID);
     
     // Activate resources
     coap_activate_resource(&res_witness, "node/witness");
     coap_activate_resource(&res_auth_request, "auth/request");
     coap_activate_resource(&res_auth_ack, "auth/ack");
     
     static coap_message_t register_request[1];
     static coap_endpoint_t server_ep;
     static coap_message_t verify_request[1];
     static coap_message_t auth_request[1];
     static coap_message_t ack_request[1];
     static coap_endpoint_t peer_ep;
     char payload[32];
     uint8_t auth_payload[HASH_SIZE + NONCE_SIZE + ID_SIZE];
     char peer_uri[64];
     
     coap_endpoint_parse(CA_EP, strlen(CA_EP), &server_ep);
     
     // Set timer for registration
     etimer_set(&registration_timer, CLOCK_SECOND * (5 + node_id)); // Stagger the registrations
     
     while(1) {
         PROCESS_YIELD();
         
         // Handle timer expiration
         if (etimer_expired(&registration_timer)) {
             if (!registration_complete) {
                 // Send registration to CA
                 coap_init_message(register_request, COAP_TYPE_CON, COAP_GET, 0);
                 coap_set_header_uri_path(register_request, "ca/register");
                 
                 // Format the payload with node_id and secret_x
                 snprintf(payload, sizeof(payload), "%d,%u", node_id, secret_x);
                 coap_set_payload(register_request, (uint8_t *)payload, strlen(payload));
                 
                 printf("Sending registration to CA: %s\n", payload);
                 COAP_BLOCKING_REQUEST(&server_ep, register_request, handle_registration_response);
                 
                 // Reset timer to check again soon
                 etimer_set(&registration_timer, CLOCK_SECOND * 15);
             } 
             else if (!verification_complete) {
                 // If registered but not verified, send verification
                 coap_init_message(verify_request, COAP_TYPE_CON, COAP_GET, 0);
                 coap_set_header_uri_path(verify_request, "ca/verify");
                 
                 snprintf(payload, sizeof(payload), "%d,%u", node_id, Z_i);
                 coap_set_payload(verify_request, (uint8_t *)payload, strlen(payload));
                 
                 printf("Sending verification to CA: %s\n", payload);
                 COAP_BLOCKING_REQUEST(&server_ep, verify_request, handle_verification_response);
                 
                 etimer_set(&registration_timer, CLOCK_SECOND * 30);
             }
             else if (verification_complete && !mutual_auth_complete) {
                 // Registration and verification complete
                 printf("Node %d fully registered and verified\n", node_id);
                 
                 // If we're node 5, initiate mutual authentication with node 6
                 if (node_id == NODE5_ID && !mutual_auth_started) {
                     printf("Starting mutual authentication with Node 6\n");
                     mutual_auth_started = 1;
                     etimer_set(&auth_timer, CLOCK_SECOND * 5);
                 }
                 
                 etimer_set(&registration_timer, CLOCK_SECOND * 60);
             }
             else {
                 // All complete
                 printf("Node %d fully authenticated with session key established\n", node_id);
                 // Print session key first 4 bytes for verification
                 printf("Session key first 4 bytes: %02x %02x %02x %02x\n", 
                       session_key[0], session_key[1], session_key[2], session_key[3]);
                 etimer_set(&registration_timer, CLOCK_SECOND * 3600); // Check again in an hour
             }
         }
         
         // Handle authentication timer
         if (etimer_expired(&auth_timer)) {
             if (mutual_auth_started && !mutual_auth_complete && !auth_response_received) {
                 if (node_id == NODE5_ID) {
                     // Node 5 initiates authentication with Node 6
                     printf("Node 5 initiating auth with Node 6\n");
                     
                     // Clear buffer and prepare authentication request
                     memset(auth_payload, 0, sizeof(auth_payload));
                     prepare_auth_data(auth_payload, sizeof(auth_payload));
                     
                     // Set up peer endpoint for Node 6
                     memset(peer_uri, 0, sizeof(peer_uri));
                     strcpy(peer_uri, NODE6_EP);
                     printf("Connecting to peer at: %s\n", peer_uri);
                     
                     coap_endpoint_parse(peer_uri, strlen(peer_uri), &peer_ep);
                     
                     // Create and send auth request
                     coap_init_message(auth_request, COAP_TYPE_CON, COAP_POST, 0);
                     coap_set_header_uri_path(auth_request, "auth/request");
                     coap_set_header_content_format(auth_request, APPLICATION_OCTET_STREAM);
                     
                     // Calculate actual payload length
                     int payload_len = HASH_SIZE + NONCE_SIZE + strlen(node_ID) + 1;
                     coap_set_payload(auth_request, auth_payload, payload_len);
                     
                     printf("Sending authentication request to peer (%d bytes)\n", payload_len);
                     COAP_BLOCKING_REQUEST(&peer_ep, auth_request, handle_auth_initial_response);
                 }
                 etimer_set(&auth_timer, CLOCK_SECOND * 15);  // Reduced from 30 to 15 seconds
             }
             else if (send_final_ack_flag && auth_response_received) {
                 // Node 5 received response from Node 6, now send final ACK
                 send_final_ack_flag = 0;
                 
                 // Set up URI for peer node
                 memset(peer_uri, 0, sizeof(peer_uri));
                 if (node_id == NODE5_ID) {
                     strcpy(peer_uri, NODE6_EP);
                 } else {
                     strcpy(peer_uri, NODE5_EP);
                 }
                 
                 printf("Sending final ACK to: %s\n", peer_uri);
                 coap_endpoint_parse(peer_uri, strlen(peer_uri), &peer_ep);
                 
                 coap_init_message(ack_request, COAP_TYPE_CON, COAP_POST, 0);
                 coap_set_header_uri_path(ack_request, "auth/ack");
                 
                 printf("Sending final ACK to peer\n");
                 COAP_BLOCKING_REQUEST(&peer_ep, ack_request, handle_auth_ack_response);
                 mutual_auth_complete = 1;
                 printf("Node %d: Mutual authentication successfully completed!\n", node_id);
             }
         }
         
         // Handle message from resource handler (witness update received)
         if (ev == PROCESS_EVENT_MSG && registration_complete && !verification_complete) {
             // Witness updated, send verification
             coap_init_message(verify_request, COAP_TYPE_CON, COAP_GET, 0);
             coap_set_header_uri_path(verify_request, "ca/verify");
             
             snprintf(payload, sizeof(payload), "%d,%u", node_id, Z_i);
             coap_set_payload(verify_request, (uint8_t *)payload, strlen(payload));
             
             printf("Sending verification to CA after witness update: %s\n", payload);
             COAP_BLOCKING_REQUEST(&server_ep, verify_request, handle_verification_response);
         }
     }
     
     PROCESS_END();
 }
 