#include "contiki.h"
#include "net/routing/routing.h"
#include "random.h"
#include "net/netstack.h"
#include "net/ipv6/simple-udp.h"

#include <stdint.h>
#include <inttypes.h>

// RPL specific includes
#include "net/routing/rpl-lite/rpl.h" // Assuming RPL-Lite is used
// If RPL-Classic: #include "net/rpl/rpl.h" (and adjust function calls if needed)

#include "sys/log.h"
#define LOG_MODULE "App"
#define LOG_LEVEL LOG_LEVEL_INFO

#define WITH_SERVER_REPLY 1
#define UDP_CLIENT_PORT 8765
#define UDP_SERVER_PORT 5678

#define SEND_INTERVAL (10 * CLOCK_SECOND)
#define PRINT_ROUTE_INTERVAL (30 * CLOCK_SECOND) // How often to print route info

static struct simple_udp_connection udp_conn;
static uint32_t rx_count = 0;

/*---------------------------------------------------------------------------*/
PROCESS(udp_client_process, "UDP client");
AUTOSTART_PROCESSES(&udp_client_process);
/*---------------------------------------------------------------------------*/
static void
udp_rx_callback(struct simple_udp_connection *c,
                const uip_ipaddr_t *sender_addr,
                uint16_t sender_port,
                const uip_ipaddr_t *receiver_addr,
                uint16_t receiver_port,
                const uint8_t *data,
                uint16_t datalen)
{

  LOG_INFO("Received response '%.*s' from ", datalen, (char *)data);
  LOG_INFO_6ADDR(sender_addr);
#if LLSEC802154_CONF_ENABLED
  LOG_INFO_(" LLSEC LV:%d", uipbuf_get_attr(UIPBUF_ATTR_LLSEC_LEVEL));
#endif
  LOG_INFO_("\n");
  rx_count++;
}
/*---------------------------------------------------------------------------*/
static void
print_route_info(void)
{
#if UIP_CONF_IPV6_RPL
  rpl_dag_t *dag = rpl_get_any_dag(); /* Get the first DAG the node is part of */

  if (dag != NULL)
  {
    if (dag->preferred_parent != NULL)
    {
      const uip_ipaddr_t *parent_ipaddr = rpl_parent_get_ipaddr(dag->preferred_parent);

      if (parent_ipaddr != NULL)
      {
        LOG_INFO("Route: Parent ");
        LOG_INFO_6ADDR(parent_ipaddr);
        LOG_INFO_(", Rank %u, DODAGID ", dag->rank);
        LOG_INFO_6ADDR(&dag->dag_id); /* dag_id is the DODAGID */
        LOG_INFO_("\n");
      }
      else
      {
        LOG_INFO("Route: Joined DAG, but parent IP address not available.\n");
      }
    }
    else
    {
      LOG_INFO("Route: Part of DODAG ");
      LOG_INFO_6ADDR(&dag->dag_id);
      LOG_INFO_(", but no preferred parent yet (Rank: %u).\n", dag->rank);
      /* This state can happen if the node is the root, or has joined but not selected a parent */
    }
  }
  else
  {
    LOG_INFO("Route: Not part of an RPL DAG yet.\n");
  }
#else
  LOG_INFO("Route: RPL not enabled or info not available.\n");
#endif
}
/*---------------------------------------------------------------------------*/
PROCESS_THREAD(udp_client_process, ev, data)
{
  static struct etimer periodic_timer;
  static struct etimer route_print_timer; // Timer for printing route info
  static char str[32];
  uip_ipaddr_t dest_ipaddr;
  static uint32_t tx_count;
  static uint32_t missed_tx_count;

  PROCESS_BEGIN();

  /* Initialize UDP connection */
  simple_udp_register(&udp_conn, UDP_CLIENT_PORT, NULL,
                      UDP_SERVER_PORT, udp_rx_callback);

  etimer_set(&periodic_timer, random_rand() % SEND_INTERVAL);
  etimer_set(&route_print_timer, PRINT_ROUTE_INTERVAL); // Set timer for route printing

  while (1)
  {
    PROCESS_WAIT_EVENT(); // Wait for any event

    if (etimer_expired(&periodic_timer))
    {
      if (NETSTACK_ROUTING.node_is_reachable() &&
          NETSTACK_ROUTING.get_root_ipaddr(&dest_ipaddr))
      {

        /* Print statistics every 10th TX */
        if (tx_count % 10 == 0)
        {
          LOG_INFO("Tx/Rx/MissedTx: %" PRIu32 "/%" PRIu32 "/%" PRIu32 "\n",
                   tx_count, rx_count, missed_tx_count);
        }

        /* Send to DAG root */
        LOG_INFO("Sending request %" PRIu32 " to ", tx_count);
        LOG_INFO_6ADDR(&dest_ipaddr);
        LOG_INFO_("\n");
        snprintf(str, sizeof(str), "hello %" PRIu32 "", tx_count);
        simple_udp_sendto(&udp_conn, str, strlen(str), &dest_ipaddr);
        tx_count++;
      }
      else
      {
        LOG_INFO("Not reachable yet\n");
        if (tx_count > 0)
        {
          missed_tx_count++;
        }
      }
      /* Add some jitter */
      etimer_set(&periodic_timer, SEND_INTERVAL - CLOCK_SECOND + (random_rand() % (2 * CLOCK_SECOND)));
    }

    if (etimer_expired(&route_print_timer))
    {
      print_route_info();
      etimer_reset(&route_print_timer); // Reset for next interval
    }
  }

  PROCESS_END();
}
/*---------------------------------------------------------------------------*/