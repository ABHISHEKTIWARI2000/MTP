#include "contiki.h"
#include "net/routing/routing.h"
#include "net/netstack.h"
#include "net/ipv6/simple-udp.h"
#include "net/ipv6/uip-ds6.h"         // Needed for uip_ds6_get_global
#include "net/routing/rpl-lite/rpl.h" // For rpl_get_any_dag() or similar

#include "sys/log.h"
#define LOG_MODULE "App"
#define LOG_LEVEL LOG_LEVEL_INFO

#define WITH_SERVER_REPLY 1
#define UDP_CLIENT_PORT 8765
#define UDP_SERVER_PORT 5678

static struct simple_udp_connection udp_conn;

PROCESS(udp_server_process, "UDP server");
AUTOSTART_PROCESSES(&udp_server_process);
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
  LOG_INFO("Received request '%.*s' from ", datalen, (char *)data);
  LOG_INFO_6ADDR(sender_addr);
  LOG_INFO_("\n");
#if WITH_SERVER_REPLY
  /* send back the same string to the client as an echo reply */
  LOG_INFO("Sending response.\n");
  simple_udp_sendto(&udp_conn, data, datalen, sender_addr);
#endif /* WITH_SERVER_REPLY */
}
/*---------------------------------------------------------------------------*/
PROCESS_THREAD(udp_server_process, ev, data)
{
  uip_ipaddr_t ipaddr; // For storing our address

  PROCESS_BEGIN();

  /* Initialize DAG root */
  NETSTACK_ROUTING.root_start();

/* Get our global address to display (this will be the DODAGID) */
#if UIP_CONF_IPV6_RPL                 // Check if RPL is enabled
  rpl_dag_t *dag = rpl_get_any_dag(); // Get any DAG (should be the one we just created)
  if (dag != NULL)
  {
    // In Contiki-NG, root_ipaddr() from routing.h is usually more robust for the DODAGID
    NETSTACK_ROUTING.get_root_ipaddr(&ipaddr);
    LOG_INFO("Node is RPL DAG Root. DODAGID: ");
    LOG_INFO_6ADDR(&ipaddr);
    LOG_INFO_("\n");
  }
  else
  {
    LOG_WARN("Could not get RPL DAG info after starting as root.\n");
  }
#else
  // Fallback if RPL is not the routing protocol (less likely in this context)
  LOG_INFO("Node is Root (non-RPL or RPL info not available here).\n");
  // Try to get a global address anyway
  uip_ds6_addr_t *myaddr = uip_ds6_get_global(ADDR_PREFERRED);
  if (myaddr != NULL)
  {
    LOG_INFO("My Global IP: ");
    LOG_INFO_6ADDR(&myaddr->ipaddr);
    LOG_INFO_("\n");
  }
#endif

  /* Initialize UDP connection */
  simple_udp_register(&udp_conn, UDP_SERVER_PORT, NULL,
                      UDP_CLIENT_PORT, udp_rx_callback);

  PROCESS_END();
}
/*---------------------------------------------------------------------------*/