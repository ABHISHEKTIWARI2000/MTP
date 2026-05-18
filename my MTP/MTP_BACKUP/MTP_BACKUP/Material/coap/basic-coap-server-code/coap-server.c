#include "contiki.h"
#include "coap-engine.h"
#include <stdio.h>

#define RESOURCE_URI "hello"  // The resource URI for this server

// Handler for the GET request
static void res_get_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer,
                            uint16_t preferred_size, int32_t *offset) {
  const char *payload = "Hello, World!";  // The message to send back
  COAP_SET_STATUS_CODE(response, COAP_STATUS_CODE_CONTENT);
  COAP_SET_CONTENT_TYPE(response, APPLICATION_JSON);
  coap_set_payload(response, (uint8_t *)payload, strlen(payload));  // Set the response payload
}

// Define the resource (the "hello" resource)
RESOURCE(res_hello,
         "title=\"Hello, World!\";rt=\"Text\"",
         res_get_handler, NULL, NULL, NULL);

PROCESS(coap_server_process, "CoAP Server Process");
AUTOSTART_PROCESSES(&coap_server_process);

PROCESS_THREAD(coap_server_process, ev, data) {
  PROCESS_BEGIN();

  // Activate the CoAP resource
  coap_activate_resource(&res_hello);

  printf("CoAP server is running, waiting for requests...\n");

  // Main loop
  while(1) {
    PROCESS_WAIT_EVENT();
  }

  PROCESS_END();
}

