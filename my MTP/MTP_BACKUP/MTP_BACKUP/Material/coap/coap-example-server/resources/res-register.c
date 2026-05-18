/*
 * Resource for node registration
 * Handles initial registration messages from nodes
 */

 #include "contiki.h"
 #include "coap-engine.h"
 #include <string.h>
 #include <stdio.h>
 #include <stdbool.h>
 
 /* External functions to be defined in the CA server */
 extern void store_node_secret(uint8_t node_id, uint32_t secret);
 extern uint32_t get_N(void);
 extern uint32_t get_witness(uint8_t node_id);
 extern bool are_all_nodes_registered(void);
 
 static void res_register_handler(coap_message_t *request, coap_message_t *response, 
                               uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
 
 RESOURCE(res_register,
          "title=\"Node Registration\";rt=\"Text\"",
          res_register_handler,
          NULL,
          NULL,
          NULL);
 
 static void
 res_register_handler(coap_message_t *request, coap_message_t *response, 
                   uint8_t *buffer, uint16_t preferred_size, int32_t *offset) {
     const uint8_t *payload;
     int payload_len = coap_get_payload(request, &payload);
     
     if (payload_len > 0) {
         uint8_t node_id;
         uint32_t secret;
         
         if (sscanf((const char *)payload, "%hhu,%u", &node_id, &secret) == 2) {
             printf("Received registration from Node %d with secret %u\n", node_id, secret);
             
             // Store node secret in CA database
             store_node_secret(node_id, secret);
             
             if (are_all_nodes_registered()) {
                 // If all nodes have registered, send witness and N
                 uint32_t witness = get_witness(node_id);
                 uint32_t N = get_N();
                 
                 // Prepare response with W_i and N
                 char response_str[64];
                 snprintf(response_str, sizeof(response_str), "%u,%u", witness, N);
                 
                 coap_set_header_content_format(response, TEXT_PLAIN);
                 coap_set_payload(response, (uint8_t *)response_str, strlen(response_str));
                 
                 printf("Sending witness %u and N %u to Node %d\n", witness, N, node_id);
             } else {
                 // If not all nodes have registered yet, send pending message
                 coap_set_header_content_format(response, TEXT_PLAIN);
                 coap_set_payload(response, (uint8_t *)"PENDING", 7);
                 
                 printf("Sent PENDING response to Node %d\n", node_id);
             }
         } else {
             coap_set_status_code(response, BAD_REQUEST_4_00);
         }
     } else {
         coap_set_status_code(response, BAD_REQUEST_4_00);
     }
 }
 