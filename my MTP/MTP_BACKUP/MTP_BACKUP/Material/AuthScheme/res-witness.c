/*
 * Resource for witness updates
 * Handles witness messages from CA
 */

 #include "contiki.h"
 #include "coap-engine.h"
 #include <string.h>
 #include <stdio.h>
 #include "coap-blocking-api.h"
 
 /* External variables and functions */
 extern uint32_t secret_x;
 extern uint32_t W_i;
 extern uint32_t N;
 extern uint32_t Z_i;
 extern uint8_t registration_complete;
 extern uint32_t mod_pow(uint32_t base, uint32_t exp, uint32_t mod);
 extern void handle_verification_response(coap_message_t *response);
 
 /* CA server endpoint */
 #define CA_EP "coap://[fe80::201:1:1:1]"
 
 /* Resource handler for witness updates */
 static void res_witness_handler(coap_message_t *request, coap_message_t *response, 
                               uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
 
 /* Resource definition */
 RESOURCE(res_witness,
          "title=\"Node Witness\";rt=\"Text\"",
          res_witness_handler,
          NULL,
          NULL,
          NULL);
 
 static void
 res_witness_handler(coap_message_t *request, coap_message_t *response, 
                   uint8_t *buffer, uint16_t preferred_size, int32_t *offset) {
     const uint8_t *payload;
     int payload_len = coap_get_payload(request, &payload);
     
     if (payload_len > 0) {
         uint32_t received_W_i, received_N;
         
         if (sscanf((const char *)payload, "%u,%u", &received_W_i, &received_N) == 2) {
             printf("Received witness update: W_i = %u, N = %u\n", received_W_i, received_N);
             
             // Update our values
             W_i = received_W_i;
             N = received_N;
             
             // Calculate Z_i = W_i^x_i mod N
             Z_i = mod_pow(W_i, secret_x, N);
             printf("Calculated Z_i = %u\n", Z_i);
             
             registration_complete = 1;
             
             // Send success response to CA
             coap_set_header_content_format(response, TEXT_PLAIN);
             coap_set_payload(response, (uint8_t *)"OK", 2);
             
             // We need to initiate verification in the main process
             // Don't use COAP_BLOCKING_REQUEST here, just post an event to the main process
             process_post(PROCESS_BROADCAST, PROCESS_EVENT_MSG, NULL);
         } else {
             coap_set_status_code(response, BAD_REQUEST_4_00);
         }
     } else {
         coap_set_status_code(response, BAD_REQUEST_4_00);
     }
 }
 