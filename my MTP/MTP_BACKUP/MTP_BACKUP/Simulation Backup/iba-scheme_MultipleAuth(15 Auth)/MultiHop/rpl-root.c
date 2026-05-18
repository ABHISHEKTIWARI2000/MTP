#include "contiki.h"
#include "net/routing/routing.h"
#include "net/netstack.h"
#include "net/ipv6/simple-udp.h"
#include "net/ipv6/uip-ds6.h"
#include "net/routing/rpl-lite/rpl.h"

#include "coap-engine.h"

#include "sys/log.h"
#define LOG_MODULE "RPL-BR"
#define LOG_LEVEL LOG_LEVEL_INFO

// Optional: A simple CoAP resource for testing
static void res_ping_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset);

RESOURCE(res_ping,
         "title=\"Ping Resource\";rt=\"Text\"",
         res_ping_handler,
         NULL,
         NULL,
         NULL);

PROCESS(rpl_border_router_process, "RPL Border Router");
AUTOSTART_PROCESSES(&rpl_border_router_process);
/*---------------------------------------------------------------------------*/
static void
res_ping_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const char *msg = "Pong from BR!";
    coap_set_header_content_format(response, TEXT_PLAIN);
    coap_set_payload(response, (uint8_t *)msg, strlen(msg));
    LOG_INFO("Sent ping response to ");
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");
}
/*---------------------------------------------------------------------------*/
PROCESS_THREAD(rpl_border_router_process, ev, data)
{
    PROCESS_BEGIN();

    LOG_INFO("Starting RPL Border Router\n");

    /* Initialize DAG root */
    NETSTACK_ROUTING.root_start();

    /* Activate CoAP engine and resources */
    coap_engine_init(); // Important if not auto-done by resource activation
    coap_activate_resource(&res_ping, "br/ping");

    LOG_INFO("RPL Border Router initialized.\n");
    uip_ipaddr_t root_ip;
    if (NETSTACK_ROUTING.get_root_ipaddr(&root_ip))
    {
        LOG_INFO("Root IP: ");
        LOG_INFO_6ADDR(&root_ip);
        LOG_INFO_("\n");
    }

    PROCESS_END();
}
/*---------------------------------------------------------------------------*/