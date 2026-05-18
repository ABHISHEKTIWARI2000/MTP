/*
 * CoAP Client Implementation for Node Registration
 */

 #include <stdio.h>
 #include <stdlib.h>
 #include <string.h>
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
 
 /* Node parameters */
 uint32_t secret_x;  // Node's secret
 uint32_t W_i;       // Witness received from CA
 uint32_t N;         // Public modulus received from CA
 uint32_t Z_i;       // Calculated Z value for verification
 uint8_t registration_complete = 0;
 uint8_t verification_complete = 0;
 
 /* External resources */
 extern coap_resource_t res_witness;
 
 /* Timer for periodic registration attempts */
 static struct etimer registration_timer;
 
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
 

 
 /* Main process */
 PROCESS(node_client_process, "Node Client Process");
 AUTOSTART_PROCESSES(&node_client_process);
 
 PROCESS_THREAD(node_client_process, ev, data) {
     PROCESS_BEGIN();
     
     printf("Starting Node %d\n", node_id);
     
     // Generate random secret x_i between 1 and 100
     secret_x = random_rand() % 100 + 1;
     printf("Generated secret x = %u\n", secret_x);
     
     // Activate witness resource to receive updates from CA
     coap_activate_resource(&res_witness, "node/witness");
     
     static coap_message_t register_request[1];
     static coap_endpoint_t server_ep;
     char payload[32];
     static coap_message_t verify_request[1];
     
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
             else if (verification_complete) {
                 // Registration and verification complete
                 printf("Node %d fully registered and verified\n", node_id);
                 etimer_set(&registration_timer, CLOCK_SECOND * 3600); // Check again in an hour
             }
             else {
                 // If registered but not verified, send verification
                 coap_endpoint_parse(CA_EP, strlen(CA_EP), &server_ep);
                 coap_init_message(verify_request, COAP_TYPE_CON, COAP_GET, 0);
                 coap_set_header_uri_path(verify_request, "ca/verify");
                 
                 snprintf(payload, sizeof(payload), "%d,%u", node_id, Z_i);
                 coap_set_payload(verify_request, (uint8_t *)payload, strlen(payload));
                 
                 printf("Sending verification to CA: %s\n", payload);
                 COAP_BLOCKING_REQUEST(&server_ep, verify_request, handle_verification_response);
                 etimer_set(&registration_timer, CLOCK_SECOND * 30);
             }
         }
         
         // Handle message from resource handler (witness update received)
         if (ev == PROCESS_EVENT_MSG && registration_complete && !verification_complete) {
             // Witness updated, send verification
             coap_endpoint_parse(CA_EP, strlen(CA_EP), &server_ep);
             coap_init_message(verify_request, COAP_TYPE_CON, COAP_GET, 0);
             coap_set_header_uri_path(verify_request, "ca/verify");
             
             snprintf(payload, sizeof(payload), "%d,%u", node_id, Z_i);
             coap_set_payload(verify_request, (uint8_t *)payload, strlen(payload));
             
             printf("Sending verification to CA: %s\n", payload);
             COAP_BLOCKING_REQUEST(&server_ep, verify_request, handle_verification_response);
         }
     }
     
     PROCESS_END();
 }
 