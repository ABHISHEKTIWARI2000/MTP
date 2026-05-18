/*
 * Resource for node verification
 * Handles verification messages from nodes
 */

 #include "contiki.h"
 #include "coap-engine.h"
 #include <string.h>
 #include <stdio.h>
 
 /* External functions to be defined in the CA server */
 extern uint32_t get_Z(void);
 
 static void res_verify_handler(coap_message_t *request, coap_message_t *response, 
                              uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
 
 RESOURCE(res_verify,
          "title=\"Node Verification\";rt=\"Text\"",
          res_verify_handler,
          NULL,
          NULL,
          NULL);
 
 static void
 res_verify_handler(coap_message_t *request, coap_message_t *response, 
                  uint8_t *buffer, uint16_t preferred_size, int32_t *offset) {
     const uint8_t *payload;
     int payload_len = coap_get_payload(request, &payload);
     
     if (payload_len > 0) {
         uint8_t node_id;
         uint32_t z_i;
         
         if (sscanf((const char *)payload, "%hhu,%u", &node_id, &z_i) == 2) {
             printf("Received verification from Node %d with Z_i = %u\n", node_id, z_i);
             
             // Check if Z_i equals Z
             uint32_t Z = get_Z();
             if (z_i == Z) {
                 printf("Verification successful for Node %d: Z_i = Z = %u\n", node_id, Z);
                 coap_set_header_content_format(response, TEXT_PLAIN);
                 coap_set_payload(response, (uint8_t *)"ACK", 3);
             } else {
                 printf("Verification failed for Node %d: Z_i = %u, Z = %u\n", node_id, z_i, Z);
                 coap_set_header_content_format(response, TEXT_PLAIN);
                 coap_set_payload(response, (uint8_t *)"NACK", 4);
             }
         } else {
             coap_set_status_code(response, BAD_REQUEST_4_00);
         }
     } else {
         coap_set_status_code(response, BAD_REQUEST_4_00);
     }
 }
 