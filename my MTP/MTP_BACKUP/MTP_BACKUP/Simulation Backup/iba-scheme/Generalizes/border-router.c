/*
 * IBA CoAP Authentication Scheme for Contiki/Cooja
 */

/* ------------------------------ BORDER ROUTER ------------------------------ */
/* File: border-router.c */

#include "contiki.h"
#include "net/routing/routing.h"
#include "net/netstack.h"
#include "net/ipv6/simple-udp.h"

#include "sys/log.h"
#define LOG_MODULE "Border Router"
#define LOG_LEVEL LOG_LEVEL_INFO

/* Timer for periodic diagnostics */
static struct etimer diag_timer;

PROCESS(border_router_process, "Border Router");
AUTOSTART_PROCESSES(&border_router_process);

PROCESS_THREAD(border_router_process, ev, data)
{
    PROCESS_BEGIN();

    /* Start the RPL root */
    NETSTACK_ROUTING.root_start();
    LOG_INFO("Border router started, creating network with RPL\n");
    LOG_INFO("Bridge between SLIP and 802.15.4 established\n");
    LOG_INFO("Border router started\n");

    /* Set timer for diagnostics */
    etimer_set(&diag_timer, CLOCK_SECOND * 15);

    while (1)
    {
        PROCESS_WAIT_EVENT();

        if (etimer_expired(&diag_timer))
        {
            /* Print neighbors */
            uip_ds6_nbr_t *nbr;
            LOG_INFO("Border Router - IPv6 Neighbors:\n");
            for (nbr = uip_ds6_nbr_head(); nbr != NULL; nbr = uip_ds6_nbr_next(nbr))
            {
                LOG_INFO("Neighbor: ");
                LOG_INFO_6ADDR(&nbr->ipaddr);
                LOG_INFO_("\n");
            }

            /* Print routes */
            uip_ds6_route_t *r;
            LOG_INFO("RPL Routes:\n");
            for (r = uip_ds6_route_head(); r != NULL; r = uip_ds6_route_next(r))
            {
                LOG_INFO("Route: ");
                LOG_INFO_6ADDR(&r->ipaddr);
                LOG_INFO_("/%u (via ", r->length);
                LOG_INFO_6ADDR(uip_ds6_route_nexthop(r));
                LOG_INFO_(")\n");
            }

            etimer_reset(&diag_timer);
        }
    }

    PROCESS_END();
}