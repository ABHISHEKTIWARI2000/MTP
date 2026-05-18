#include "contiki.h"
#include "sys/node-id.h"
#include "net/routing/routing.h"
#include "net/ipv6/uip-ds6.h"
#include "os/sys/log.h"

#define LOG_MODULE "RPL-Test"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(rpl_test_process, "RPL Test Process");
AUTOSTART_PROCESSES(&rpl_test_process);

static void print_routes(void)
{
    LOG_INFO("--- Routes ---\n");
    uip_ds6_route_t *r;
    if (uip_ds6_route_head() == NULL)
    {
        LOG_INFO_("(No routes)\n");
    }
    for (r = uip_ds6_route_head(); r != NULL; r = uip_ds6_route_next(r))
    {
        LOG_INFO_("  -> ");
        LOG_INFO_6ADDR(&r->ipaddr);
        LOG_INFO_(" via ");
        LOG_INFO_6ADDR(uip_ds6_route_nexthop(r));
        LOG_INFO_("\n");
    }
    LOG_INFO("--------------\n");
}

PROCESS_THREAD(rpl_test_process, ev, data)
{
    static struct etimer periodic_timer;
    PROCESS_BEGIN();

    LOG_INFO("Node ID %u starting\n", node_id);

#if UIP_CONF_ROUTER
    LOG_INFO("UIP_CONF_ROUTER is 1\n");
#else
    LOG_WARN("UIP_CONF_ROUTER is 0 or undefined!\n");
#endif

    if (node_id == 1)
    {
        LOG_INFO("Node 1 becoming RPL root\n");
        NETSTACK_ROUTING.root_start();
    }

    etimer_set(&periodic_timer, CLOCK_SECOND * 20); // Print routes every 20 seconds

    while (1)
    {
        PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&periodic_timer));
        etimer_reset(&periodic_timer);
        print_routes();
    }
    PROCESS_END();
}