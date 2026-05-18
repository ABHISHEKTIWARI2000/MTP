/* ------------------------------ SIMPLIFIED NODE COMMUNICATION ------------------------------ */
/* Simple CoAP communication for 4 nodes with most logic in main function */

#include "contiki.h"
#include "net/ipv6/uip.h"
#include "net/ipv6/uip-ds6.h"
#include "sys/etimer.h"
#include "os/sys/log.h"
#include "coap-engine.h"
#include "coap-blocking-api.h"
#include "sys/node-id.h"
#include <string.h>
#include <stdio.h>

/* Log configuration */
#define LOG_MODULE "CoAP-Node"
#define LOG_LEVEL LOG_LEVEL_INFO

/* CoAP resource path */
#define MESSAGE_URI "node/message"

/* Resource Handler */
static void res_message_handler(coap_message_t *request, coap_message_t *response,
                                uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int payload_len = coap_get_payload(request, &payload);

    if (payload_len > 0)
    {
        /* Make a null-terminated copy of the payload for printing */
        char message_copy[128];
        if (payload_len >= sizeof(message_copy))
            payload_len = sizeof(message_copy) - 1;
        memcpy(message_copy, payload, payload_len);
        message_copy[payload_len] = '\0';

        LOG_INFO("Message received: %s\n", message_copy);

        /* Set response code and a simple acknowledgment message */
        coap_set_status_code(response, CHANGED_2_04);
        char ack_message[64];
        snprintf(ack_message, sizeof(ack_message), "Node %u received your message", node_id);
        coap_set_payload(response, (uint8_t *)ack_message, strlen(ack_message));
    }
    else
    {
        coap_set_status_code(response, BAD_REQUEST_4_00);
    }
}

/* Response handler for sent messages */
static void client_message_handler(coap_message_t *response)
{
    if (!response)
    {
        LOG_ERR("Message timed out, no response received\n");
        return;
    }

    const uint8_t *payload;
    int len = coap_get_payload(response, &payload);

    if (len > 0)
    {
        char response_copy[128];
        if (len >= sizeof(response_copy))
            len = sizeof(response_copy) - 1;
        memcpy(response_copy, payload, len);
        response_copy[len] = '\0';

        LOG_INFO("Response received: %s\n", response_copy);
    }
}

/* Resource declaration */
RESOURCE(res_message,
         "title=\"Node Message\";rt=\"Text\"",
         NULL,                /* GET */
         res_message_handler, /* POST */
         NULL,                /* PUT */
         NULL);               /* DELETE */

/* Main process */
PROCESS(node_communication_process, "Node Communication Process");
AUTOSTART_PROCESSES(&node_communication_process);

PROCESS_THREAD(node_communication_process, ev, data)
{
    PROCESS_BEGIN();

    static struct etimer timer;
    static coap_endpoint_t endpoint;
    static coap_message_t request[1];
    static uint16_t message_counter = 0;
    static char message[64];
    static char node_name[16];
    static char endpoint_uri[45];
    static uint16_t target_node;

    /* Set node name */
    sprintf(node_name, "NODE%u", node_id);
    LOG_INFO("Starting Node %u (%s)\n", node_id, node_name);

    /* Set static IP address */
    uip_ipaddr_t ipaddr;
    uip_ip6addr(&ipaddr, 0xaaaa, 0, 0, 0, 0, 0, 0, node_id);
    uip_ds6_addr_add(&ipaddr, 0, ADDR_MANUAL);

    LOG_INFO("IP address: ");
    LOG_INFO_6ADDR(&ipaddr);
    LOG_INFO_("\n");

    /* Activate CoAP resource */
    coap_activate_resource(&res_message, MESSAGE_URI);

    /* Wait for network to stabilize */
    etimer_set(&timer, CLOCK_SECOND * 10);
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    LOG_INFO("Network ready, starting communication\n");

    /* Main communication loop */
    while (1)
    {
        /* Determine which node to send to (round-robin) */
        target_node = (node_id % 4) + 1;
        if (target_node == node_id)
        {
            target_node = (target_node % 4) + 1;
        }

        /* Format the endpoint URI */
        snprintf(endpoint_uri, sizeof(endpoint_uri), "coap://[fe80::20%u:%u:%u:%u]", target_node, target_node, target_node, target_node);

        /* Prepare message */
        snprintf(message, sizeof(message), "Hello from Node %u, message #%u",
                 node_id, message_counter++);

        LOG_INFO("Sending to Node %u: %s\n", target_node, message);

        /* Set up the endpoint and request */
        coap_endpoint_parse(endpoint_uri, strlen(endpoint_uri), &endpoint);
        endpoint.port = UIP_HTONS(5683); // Ensure correct port in network byte order

        coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
        coap_set_header_uri_path(request, MESSAGE_URI);
        coap_set_payload(request, (uint8_t *)message, strlen(message));

        /* Send the message */
        COAP_BLOCKING_REQUEST(&endpoint, request, client_message_handler);

        /* Wait before sending the next message */
        etimer_set(&timer, CLOCK_SECOND * (15 + (node_id * 2)));
        PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));
    }

    PROCESS_END();
}