#include "contiki.h"
#include "net/routing/routing.h"
#include "net/netstack.h"
#include "net/ipv6/simple-udp.h" // coap-engine uses UDP
#include "net/ipv6/uip-ds6.h"
#include "net/routing/rpl-lite/rpl.h"

/* CoAP specific includes */
#include "coap-engine.h"
#include "coap-blocking-api.h" // For coap_make_response_ Skoqvist suggestion

#include "sys/log.h"
#define LOG_MODULE "App-Server"
#define LOG_LEVEL LOG_LEVEL_INFO

// Forward declaration for the resource handler
static void res_hello_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset);

/* Define the CoAP resource */
RESOURCE(res_hello,
         "title=\"Hello World Resource\";rt=\"Text\"",
         res_hello_handler, // GET
         res_hello_handler, // POST (we'll use this for echo)
         NULL,              // PUT
         NULL);             // DELETE

PROCESS(coap_server_process, "CoAP Server");
AUTOSTART_PROCESSES(&coap_server_process);
/*---------------------------------------------------------------------------*/
static void
res_hello_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const char *url = NULL;
    int len = coap_get_header_uri_path(request, &url);
    const uint8_t *payload = NULL;
    int pay_len = 0;

    LOG_INFO("Received CoAP request for /%.*s from ", len, url);
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr); // Source IP of the CoAP request
    LOG_INFO_("\n");

    if (request->code == COAP_GET)
    {
        const char *msg = "Hello from CoAP Server!";
        coap_set_header_content_format(response, TEXT_PLAIN);
        coap_set_header_etag(response, (uint8_t *)&len, 1); // Dummy ETag
        coap_set_payload(response, (uint8_t *)msg, strlen(msg));
        LOG_INFO("Sending GET response: %s\n", msg);
    }
    else if (request->code == COAP_POST)
    {
        pay_len = coap_get_payload(request, &payload);
        if (pay_len > 0)
        {
            LOG_INFO("Received POST payload: '%.*s'\n", pay_len, (char *)payload);
            // Echo back the received payload
            coap_set_header_content_format(response, TEXT_PLAIN);
            coap_set_payload(response, payload, pay_len);
            response->code = CHANGED_2_04; // Or CREATED_2_01 if it makes more sense
            LOG_INFO("Echoing POST payload.\n");
        }
        else
        {
            response->code = BAD_REQUEST_4_00;
            LOG_WARN("Empty POST request.\n");
        }
    }
    else
    {
        response->code = METHOD_NOT_ALLOWED_4_05;
    }
}
/*---------------------------------------------------------------------------*/
PROCESS_THREAD(coap_server_process, ev, data)
{
    uip_ipaddr_t ipaddr;

    PROCESS_BEGIN();

    LOG_INFO("Starting CoAP Server\n");

    /* Initialize DAG root */
    NETSTACK_ROUTING.root_start();

#if UIP_CONF_IPV6_RPL
    rpl_dag_t *dag = rpl_get_any_dag();
    if (dag != NULL)
    {
        NETSTACK_ROUTING.get_root_ipaddr(&ipaddr);
        LOG_INFO("Node is RPL DAG Root. DODAGID: ");
        LOG_INFO_6ADDR(&ipaddr);
        LOG_INFO_("\n");
    }
    else
    {
        LOG_WARN("Could not get RPL DAG info after starting as root.\n");
    }
#endif

    /* Activate CoAP resources */
    coap_activate_resource(&res_hello, "test/hello"); // Resource available at coap://<server_ip>/test/hello

    LOG_INFO("CoAP server and resources initialized.\n");

    PROCESS_END();
}
/*---------------------------------------------------------------------------*/