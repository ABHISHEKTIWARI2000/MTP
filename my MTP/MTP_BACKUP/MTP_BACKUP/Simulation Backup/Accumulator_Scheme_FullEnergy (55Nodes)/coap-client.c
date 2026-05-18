#include "contiki.h"
#include "net/routing/routing.h"
#include "random.h"
#include "net/netstack.h"
#include "net/ipv6/uip-ds6.h"
#include "net/routing/rpl-lite/rpl.h"
#include "node-id.h"  // For node_id
#include <inttypes.h> // For PRIu32
#include "net/ipv6/uiplib.h"


/* CoAP specific includes */
#include "coap-engine.h"
#include "coap-blocking-api.h"

#include "sys/log.h"
#define LOG_MODULE "App-Client"
#define LOG_LEVEL LOG_LEVEL_INFO

// #define SERVER_EP "coap://[%s]/test/hello"
#define SERVER_RESOURCE_URI "/test/hello" // Just the path
#define SEND_INTERVAL (10 * CLOCK_SECOND)
#define PRINT_ROUTE_INTERVAL (30 * CLOCK_SECOND)

static uip_ipaddr_t server_ipaddr;
static bool server_ip_discovered = false;
static coap_endpoint_t server_ep; // Keep it static global for simplicity here


/*---------------------------------------------------------------------------*/
PROCESS(coap_client_process, "CoAP Client");
AUTOSTART_PROCESSES(&coap_client_process);
/*---------------------------------------------------------------------------*/
static void
print_route_info(void)
{
#if UIP_CONF_IPV6_RPL
    rpl_dag_t *dag = rpl_get_any_dag();
    uip_ds6_addr_t *my_global_addr = uip_ds6_get_global(ADDR_PREFERRED);

    LOG_INFO_("Node ");
    if (my_global_addr != NULL)
    {
        LOG_INFO_6ADDR(&my_global_addr->ipaddr);
    }
    else
    {
        uip_ds6_addr_t *my_ll_addr = uip_ds6_get_link_local(ADDR_PREFERRED);
        if (my_ll_addr != NULL)
        {
            LOG_INFO_6ADDR(&my_ll_addr->ipaddr);
        }
        else
        {
            LOG_INFO_("ID:%u", node_id); // Fixed: node_id should now be declared via node-id.h
        }
    }
    LOG_INFO_(" - ");

    if (dag != NULL)
    {
        if (dag->preferred_parent != NULL)
        {
            const uip_ipaddr_t *parent_ipaddr = rpl_parent_get_ipaddr(dag->preferred_parent);
            if (parent_ipaddr != NULL)
            {
                LOG_INFO_("Route: Parent ");
                LOG_INFO_6ADDR(parent_ipaddr);
                LOG_INFO_(", Rank %u, DODAGID ", dag->rank);
                LOG_INFO_6ADDR(&dag->dag_id);
                LOG_INFO_("\n");
            }
            else
            {
                LOG_INFO_("Route: Joined DAG, but parent IP address not available.\n");
            }
        }
        else
        {
            LOG_INFO_("Route: Part of DODAG ");
            LOG_INFO_6ADDR(&dag->dag_id);
            LOG_INFO_(", but no preferred parent yet (Rank: %u).\n", dag->rank);
        }
    }
    else
    {
        LOG_INFO_("Route: Not part of an RPL DAG yet.\n");
    }
#else
    // Added node_id here as well for consistency if RPL is off
    LOG_INFO_("Node ID:%u - Route: RPL not enabled or info not available.\n", node_id);
#endif
}
/*---------------------------------------------------------------------------*/
void client_chunk_handler(coap_message_t *response)
{
    const uint8_t *chunk;
    if (response == NULL)
    {
        LOG_WARN("Request timed out\n");
        return;
    }
    LOG_INFO("Received CoAP response from ");
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_(" Code: %d\n", response->code);

    int len = coap_get_payload(response, &chunk);
    if (len > 0)
    {
        LOG_INFO("Payload: '%.*s'\n", len, (char *)chunk);
    }
    else
    {
        LOG_INFO("Empty payload.\n");
    }
}
/*---------------------------------------------------------------------------*/
PROCESS_THREAD(coap_client_process, ev, data)
{
    static struct etimer periodic_timer;
    static struct etimer route_print_timer;
    // static coap_endpoint_t server_ep;
    static coap_message_t request[1];
    static uint32_t request_num = 0;
    char payload_buf[32];

    PROCESS_BEGIN();

    LOG_INFO("Starting CoAP Client\n");

    etimer_set(&periodic_timer, random_rand() % SEND_INTERVAL);
    etimer_set(&route_print_timer, PRINT_ROUTE_INTERVAL);

    while (1)
    {
        PROCESS_WAIT_EVENT();

        if (ev == PROCESS_EVENT_TIMER && data == &periodic_timer)
        {
            if (!server_ip_discovered)
            {
                // if (NETSTACK_ROUTING.node_is_reachable() && NETSTACK_ROUTING.get_root_ipaddr(&server_ipaddr))
                // {
                //     LOG_INFO("Discovered Server IP: ");
                //     LOG_INFO_6ADDR(&server_ipaddr);
                //     LOG_INFO_("\n");
                //     // Prepare the endpoint string with the discovered IP
                //     char server_ep_str[64]; // Buffer for coap://[aaaa::1]:port/test/hello
                //     char ip_str_buf[UIPLIB_IPV6_MAX_STR_LEN];
                //     uiplib_ipaddr_snprint(ip_str_buf, sizeof(ip_str_buf), &server_ipaddr);
                //     snprintf(server_ep_str, sizeof(server_ep_str), "coap://[%s]/test/hello", ip_str_buf);

                //     if (coap_endpoint_parse(server_ep_str, strlen(server_ep_str), &server_ep) == 0)
                //     {
                //         // coap_endpoint_parse returns 0 on success
                //         server_ip_discovered = true;
                //     }
                //     else
                //     {
                //         LOG_ERR("Failed to parse server endpoint string: %s\n", server_ep_str);
                //         // Keep server_ip_discovered as false, will retry discovery
                //     }
                // }

                if (NETSTACK_ROUTING.node_is_reachable() && NETSTACK_ROUTING.get_root_ipaddr(&server_ipaddr))
                {
                    LOG_INFO("Discovered Server IP: ");
                    LOG_INFO_6ADDR(&server_ipaddr);
                    LOG_INFO_("\n");

                    // Initialize the coap_endpoint_t structure directly
                    // coap_endpoint_init(&server_ep, &server_ipaddr, UIP_HTONS(COAP_DEFAULT_PORT));

                    uip_ipaddr_copy(&server_ep.ipaddr, &server_ipaddr);
                    server_ep.port = UIP_HTONS(COAP_DEFAULT_PORT);
                    server_ep.secure = 0; // Not using DTLS

                    
                    // No need to parse a string here if we have the IP and port
                    // coap_endpoint_set_path(&server_ep, SERVER_RESOURCE_URI); // coap-blocking-api may not need this explicitly set on ep

                    server_ip_discovered = true;
                    LOG_INFO("Server endpoint configured directly.\n");
                }
                else
                {
                    LOG_INFO("Server not reachable yet or IP not discovered.\n");
                }
            }

            if (server_ip_discovered)
            {
                // Fixed: Use PRIu32 for uint32_t
                snprintf(payload_buf, sizeof(payload_buf), "Hello from client %" PRIu32, request_num);
                LOG_INFO("Sending CoAP POST to /test/hello: '%s'\n", payload_buf);

                coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
                // coap_set_header_uri_path(request, "/test/hello");
                coap_set_header_uri_path(request, SERVER_RESOURCE_URI);
                coap_set_payload(request, (uint8_t *)payload_buf, strlen(payload_buf));

                COAP_BLOCKING_REQUEST(&server_ep, request, client_chunk_handler);
                request_num++;
            }
            // Reset timer even if send failed, to avoid busy loop if server stays undiscovered
            etimer_set(&periodic_timer, SEND_INTERVAL - CLOCK_SECOND + (random_rand() % (2 * CLOCK_SECOND)));
        }

        if (ev == PROCESS_EVENT_TIMER && data == &route_print_timer)
        {
            print_route_info();
            etimer_reset(&route_print_timer);
        }
    }

    PROCESS_END();
}
/*---------------------------------------------------------------------------*/