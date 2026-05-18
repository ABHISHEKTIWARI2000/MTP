/*
 * Central Authority (CA) Server Implementation
 * Modified for static 5-node network
 */

 #include <stdio.h>
 #include <stdlib.h>
 #include <string.h>
 #include <stdbool.h>
 #include "contiki.h"
 #include "coap-engine.h"
 #include "sys/node-id.h"
 #include "coap-blocking-api.h"
 
 /* Log configuration */
 #include "sys/log.h"
 #define LOG_MODULE "CA-Server"
 #define LOG_LEVEL LOG_LEVEL_APP
 
 /* Resources */
 extern coap_resource_t res_register;
 extern coap_resource_t res_verify;
 
 /* Cryptographic parameters */
 #define EXPECTED_NODES 5    // Static network with 5 nodes
 #define MAX_NODES 10
 static uint32_t p = 17;     // Example prime numbers
 static uint32_t q = 23;
 static uint32_t N;          // N = p * q
 static uint32_t A = 7;      // Seed value
 
 /* Node information structure */
 typedef struct {
     uint8_t node_id;
     uint32_t secret;
     uint32_t witness;
     bool has_verified;
 } node_info_t;
 
 static node_info_t nodes[MAX_NODES];
 static uint8_t node_count = 0;
 static uint32_t Z = 0;      // Product key Z
 static bool all_nodes_registered = false;
 static coap_message_t update_request[1];
 static coap_endpoint_t node_ep;
 static char node_uri[64];
 static char payload[64];
 
 /* Forward declarations */
 static void calculate_all_witnesses(void);
 static void process_all_registrations(void);
 
 /* Function for modular exponentiation */
 static uint32_t mod_pow(uint32_t base, uint32_t exp, uint32_t mod) {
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
 
 /* Find node index by ID */
 static int find_node_idx(uint8_t node_id) {
     for (int i = 0; i < node_count; i++) {
         if (nodes[i].node_id == node_id) {
             return i;
         }
     }
     return -1;
 }
 
 /* Calculate global Z */
 static void calculate_Z() {
     uint32_t exponent = 1;
     for (int i = 0; i < node_count; i++) {
         exponent *= nodes[i].secret;
     }
     Z = mod_pow(A, exponent, N);
     printf("Calculated global Z = %u\n", Z);
 }
 
 /* Calculate all witnesses */
 static void calculate_all_witnesses(void) {
     for (int i = 0; i < node_count; i++) {
         uint32_t exponent = 1;
         for (int j = 0; j < node_count; j++) {
             if (i != j) {
                 exponent *= nodes[j].secret;
             }
         }
         nodes[i].witness = mod_pow(A, exponent, N);
         printf("Calculated witness for Node %d: W_%d = %u\n", 
                nodes[i].node_id, nodes[i].node_id, nodes[i].witness);
     }
 }
 
 /* Handler for witness update response */
 static void handle_witness_response(coap_message_t *response) {
     // Optional: handle response from nodes
 }
 
 /* Process all registrations after all nodes have sent their secrets */
 static void process_all_registrations(void) {
     if (!all_nodes_registered && node_count == EXPECTED_NODES) {
         printf("All %d nodes have registered. Processing registrations...\n", EXPECTED_NODES);
         
         // Calculate Z and all witnesses
         calculate_Z();
         calculate_all_witnesses();
         
         // Mark as complete
         all_nodes_registered = true;
         
         // Witnesses will be sent via the process thread
     }
 }
 
 /* Store node secret - EXPORTED FUNCTION */
 void store_node_secret(uint8_t node_id, uint32_t secret) {
     int node_idx = find_node_idx(node_id);
     
     if (node_idx == -1 && node_count < MAX_NODES) {
         // New node
         nodes[node_count].node_id = node_id;
         nodes[node_count].secret = secret;
         nodes[node_count].has_verified = false;
         node_count++;
         printf("Added new node %d, total: %d/%d\n", node_id, node_count, EXPECTED_NODES);
     } else if (node_idx >= 0) {
         // Update existing node
         nodes[node_idx].secret = secret;
         printf("Updated existing node %d\n", node_id);
     }
     
     // Check if all expected nodes have registered
     process_all_registrations();
 }
 
 /* Get the value of N - EXPORTED FUNCTION */
 uint32_t get_N() {
     return N;
 }
 
 /* Get the value of Z - EXPORTED FUNCTION */
 uint32_t get_Z() {
     return Z;
 }
 
 /* Check if all nodes have registered - EXPORTED FUNCTION */
 bool are_all_nodes_registered() {
     return all_nodes_registered;
 }
 
 /* Get witness for a specific node - EXPORTED FUNCTION */
 uint32_t get_witness(uint8_t node_id) {
     int node_idx = find_node_idx(node_id);
     if (node_idx >= 0) {
         return nodes[node_idx].witness;
     }
     return 0;
 }
 
 /* Main process */
 PROCESS(ca_server_process, "CA Server Process");
 AUTOSTART_PROCESSES(&ca_server_process);
 
 PROCESS_THREAD(ca_server_process, ev, data) {
     PROCESS_BEGIN();
     
     printf("Starting Central Authority (CA) Server\n");
     
     // Initialize cryptographic parameters
     N = p * q;
     printf("Initialized CA with p=%u, q=%u, N=%u, A=%u\n", p, q, N, A);
     printf("Waiting for %d nodes to register...\n", EXPECTED_NODES);
     
     // Activate resources
     coap_activate_resource(&res_register, "ca/register");
     coap_activate_resource(&res_verify, "ca/verify");
     
     printf("CA Server is listening\n");
     
     // Timer for sending witnesses
     static struct etimer witness_timer;
     static uint8_t current_node_idx = 0;
     static bool witnesses_sent = false;
     
     while(1) {
         PROCESS_WAIT_EVENT();
         
         // Check if we need to start sending witnesses
         if (all_nodes_registered && !witnesses_sent) {
             etimer_set(&witness_timer, CLOCK_SECOND);
             witnesses_sent = true;
         }
         
         // Send witness to one node at a time when timer expires
         if (ev == PROCESS_EVENT_TIMER && etimer_expired(&witness_timer) && witnesses_sent) {
             if (current_node_idx < node_count) {
                 uint8_t node_id = nodes[current_node_idx].node_id;
                 uint32_t witness = nodes[current_node_idx].witness;
                 
                 // Prepare witness message
                 snprintf(node_uri, sizeof(node_uri), "coap://[fe80::2%02x:2:2:2]", node_id);
                 coap_endpoint_parse(node_uri, strlen(node_uri), &node_ep);
                 
                 coap_init_message(update_request, COAP_TYPE_CON, COAP_GET, 0);
                 coap_set_header_uri_path(update_request, "node/witness");
                 
                 snprintf(payload, sizeof(payload), "%u,%u", witness, N);
                 coap_set_payload(update_request, (uint8_t *)payload, strlen(payload));
                 
                 printf("Sending witness to Node %d: W_%d = %u, N = %u\n", 
                        node_id, node_id, witness, N);
                 
                 // Send the CoAP request properly within the process context
                 COAP_BLOCKING_REQUEST(&node_ep, update_request, handle_witness_response);
                 
                 // Move to next node
                 current_node_idx++;
                 
                 // Set timer for next node
                 if (current_node_idx < node_count) {
                     etimer_set(&witness_timer, CLOCK_SECOND * 2);
                 }
             }
         }
     }
     
     PROCESS_END();
 }
 