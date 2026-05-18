// #include "contiki.h"
// #include "net/routing/routing.h"
// #include "net/netstack.h"
// #include "net/ipv6/uip-ds6.h"
// #include "net/routing/rpl-lite/rpl.h"
// #include "random.h"

// /* CoAP specific includes */
// #include "coap-engine.h"
// #include "coap-blocking-api.h"

// #include "sys/log.h"
// #define LOG_MODULE "CA-Node"
// #define LOG_LEVEL LOG_LEVEL_INFO

// /* Simplified RSA parameters for demonstration */
// #define RSA_P 11
// #define RSA_Q 17
// #define RSA_N (RSA_P * RSA_Q) // 187
// #define RSA_A 3
// #define PHI_N ((RSA_P - 1) * (RSA_Q - 1)) // 160

// // #define RSA_P 65521UL                     
// // #define RSA_Q 65519UL                     
// // #define RSA_N (RSA_P * RSA_Q)             // Will be a uint32_t
// // #define RSA_A 3UL                         // Or another suitable small prime
// // #define PHI_N ((RSA_P - 1) * (RSA_Q - 1)) // Will be uint32_t
// #define MAX_NODES 54

// /* Node registration data structure */
// typedef struct
// {
//     uint16_t node_id;
//     uint32_t secret_x;        // Xi
//     uint32_t witness_w;       // Wi
//     uint32_t computed_z;      // Zi from node
//     uip_ipaddr_t node_ipaddr; // Node's IP address
//     bool registered;
//     bool witness_sent;
//     bool verified;
// } node_data_t;

// /* CA state management */
// typedef enum
// {
//     CA_STATE_WAITING_REGISTRATION,
//     CA_STATE_COMPUTING_WITNESSES,
//     CA_STATE_SENDING_WITNESSES,
//     CA_STATE_WAITING_VERIFICATION,
//     CA_STATE_COMPLETE
// } ca_state_t;

// static node_data_t nodes[MAX_NODES];
// static uint8_t registered_count = 0;
// static uint8_t verified_count = 0;
// static uint32_t z_common = 0;
// static ca_state_t ca_state = CA_STATE_WAITING_REGISTRATION;
// static int witness_send_index = 0;

// /* Forward declarations */
// static void res_register_handler(coap_message_t *request, coap_message_t *response,
//                                  uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
// static void res_verify_handler(coap_message_t *request, coap_message_t *response,
//                                uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
// static void compute_witnesses(void);

// /* CoAP Resources */
// RESOURCE(res_register, "title=\"Node Registration\";rt=\"Auth\"",
//          NULL, res_register_handler, NULL, NULL);
// RESOURCE(res_verify, "title=\"Node Verification\";rt=\"Auth\"",
//          NULL, res_verify_handler, NULL, NULL);

// PROCESS(ca_process, "Central Authority Process");
// AUTOSTART_PROCESSES(&ca_process);

// /*---------------------------------------------------------------------------*/
// /* Simple modular exponentiation for demonstration */
// static uint32_t mod_exp(uint32_t base, uint32_t exp, uint32_t mod)
// {
//     uint32_t result = 1;
//     base = base % mod; // Good
//     while (exp > 0)
//     {
//         if (exp % 2 == 1)
//         {
//             // result = (result * base) % mod;
//             // Potentially safer with large `mod` values, though not an issue for mod=187:
//             result = ((uint64_t)result * base) % mod;
//         }
//         exp = exp >> 1;
//         // base = (base * base) % mod;
//         // Potentially safer:
//         base = ((uint64_t)base * base) % mod;
//     }
//     return result;
// }

// /*---------------------------------------------------------------------------*/
// /* Find node by ID */
// static int find_node_by_id(uint16_t node_id)
// {
//     for (int i = 0; i < registered_count; i++)
//     {
//         if (nodes[i].node_id == node_id)
//         {
//             return i;
//         }
//     }
//     return -1;
// }

// /*---------------------------------------------------------------------------*/
// /* Compute Z_common and witnesses after collecting all secrets */
// static void compute_witnesses(void)
// {
//     if (registered_count != MAX_NODES)
//         return;

//     LOG_INFO("CA: Computing witnesses for all %u nodes (using PHI_N = %lu)...\n", MAX_NODES, PHI_N);

//     /* Compute product of all secrets */
//     uint32_t product_all_exp = 1;
//     for (int i = 0; i < MAX_NODES; i++)
//     {
//         // Ensure intermediate products don't overflow uint32_t before modulo PHI_N
//         // For X_i around 100 and MAX_NODES=2, (uint32_t)product_all_exp * nodes[i].secret_x is fine.
//         // If X_i or MAX_NODES were larger, might need uint64_t for temp product.
//         product_all_exp = ((uint64_t)product_all_exp * nodes[i].secret_x) % PHI_N;
//         LOG_INFO("CA: Node %u secret: X_%u = %lu\n", nodes[i].node_id, i + 1, (unsigned long)nodes[i].secret_x);
//     }

//     LOG_INFO("CA: Product of all secrets (exponent for Z_common) = %lu (mod %lu)\n",
//              (unsigned long)product_all_exp, PHI_N);

//     /* Compute Z_common = A^(product_all) mod N */
//     z_common = mod_exp(RSA_A, product_all_exp, RSA_N);
//     LOG_INFO("CA: Computed Z_common = A^(%lu) mod %lu = %lu\n",
//              (unsigned long)product_all_exp, RSA_N, (unsigned long)z_common);

//     /* Compute witness for each node: Wi = A^(product_without_Xi) mod N */
//     for (int i = 0; i < MAX_NODES; i++)
//     {
//         uint32_t product_without_xi_exp = 1;
//         for (int j = 0; j < MAX_NODES; j++)
//         {
//             if (i != j)
//             {
//                 product_without_xi_exp = ((uint64_t)product_without_xi_exp * nodes[j].secret_x) % PHI_N; // ADDED
//             }
//         }
//         nodes[i].witness_w = mod_exp(RSA_A, product_without_xi_exp, RSA_N);
//         LOG_INFO("CA: Computed W_%u = A^(%lu) mod %lu = %lu for node %u\n",
//                  i + 1, (unsigned long)product_without_xi_exp, RSA_N, (unsigned long)nodes[i].witness_w, nodes[i].node_id);
//     }

//     LOG_INFO("CA: All witnesses computed successfully!\n");
//     ca_state = CA_STATE_SENDING_WITNESSES;
//     witness_send_index = 0; // Ensure witness_send_index is reset here
// }

// /*---------------------------------------------------------------------------*/
// /* Registration handler - receives Xi from nodes */
// static void res_register_handler(coap_message_t *request, coap_message_t *response,
//                                  uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
// {
//     const uint8_t *payload;
//     int len = coap_get_payload(request, &payload);

//     LOG_INFO("CA: Received registration request from ");
//     LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
//     LOG_INFO_("\n");

//     if (len < 6)
//     { // Minimum: node_id(2) + secret_x(4)
//         response->code = BAD_REQUEST_4_00;
//         LOG_WARN("CA: Invalid registration payload length\n");
//         return;
//     }

//     /* Parse payload: [node_id(2 bytes)][secret_x(4 bytes)] */
//     uint16_t node_id = (payload[0] << 8) | payload[1];
//     uint32_t secret_x = (payload[2] << 24) | (payload[3] << 16) | (payload[4] << 8) | payload[5];

//     LOG_INFO("CA: Node %u wants to register with secret X = %lu\n", node_id, (unsigned long)secret_x);

//     /* Check if node already registered */
//     if (find_node_by_id(node_id) >= 0)
//     {
//         LOG_WARN("CA: Node %u already registered\n", node_id);
//         response->code = BAD_REQUEST_4_00;
//         const char *msg = "ALREADY_REGISTERED";
//         coap_set_payload(response, (uint8_t *)msg, strlen(msg));
//         return;
//     }

//     /* Check if we have space for more nodes */
//     if (registered_count >= MAX_NODES)
//     {
//         response->code = SERVICE_UNAVAILABLE_5_03;
//         LOG_WARN("CA: Maximum nodes (%u) already registered\n", MAX_NODES);
//         const char *msg = "MAX_NODES_REACHED";
//         coap_set_payload(response, (uint8_t *)msg, strlen(msg));
//         return;
//     }

//     /* Store node data including IP address */
//     nodes[registered_count].node_id = node_id;
//     nodes[registered_count].secret_x = secret_x;
//     nodes[registered_count].registered = true;
//     nodes[registered_count].witness_sent = false;
//     nodes[registered_count].verified = false;
//     uip_ipaddr_copy(&nodes[registered_count].node_ipaddr, &UIP_IP_BUF->srcipaddr);
//     registered_count++;

//     LOG_INFO("CA: Node %u registered successfully (%u/%u)\n", node_id, registered_count, MAX_NODES);

//     /* Send acknowledgment */
//     response->code = CHANGED_2_04;
//     const char *ack_msg = "REGISTERED_WAITING_FOR_ALL";
//     coap_set_payload(response, (uint8_t *)ack_msg, strlen(ack_msg));

//     /* If all nodes registered, trigger witness computation */
//     if (registered_count == MAX_NODES)
//     {
//         LOG_INFO("CA: All %u nodes registered! Ready to compute witnesses...\n", MAX_NODES);
//         ca_state = CA_STATE_COMPUTING_WITNESSES;
//         process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
//     }
//     else
//     {
//         LOG_INFO("CA: Waiting for %u more nodes to register...\n", MAX_NODES - registered_count);
//     }
// }

// /*---------------------------------------------------------------------------*/
// /* Verification handler - receives Zi from nodes for verification */
// static void res_verify_handler(coap_message_t *request, coap_message_t *response,
//                                uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
// {
//     const uint8_t *payload;
//     int len = coap_get_payload(request, &payload);

//     LOG_INFO("CA: Received verification request from ");
//     LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
//     LOG_INFO_("\n");

//     if (len < 6)
//     { // Minimum: node_id(2) + computed_z(4)
//         response->code = BAD_REQUEST_4_00;
//         LOG_WARN("CA: Invalid verification payload length\n");
//         return;
//     }

//     /* Parse payload: [node_id(2 bytes)][computed_z(4 bytes)] */
//     uint16_t node_id = (payload[0] << 8) | payload[1];
//     uint32_t computed_z = (payload[2] << 24) | (payload[3] << 16) | (payload[4] << 8) | payload[5];

//     LOG_INFO("CA: Node %u sent Z = %lu for verification\n", node_id, (unsigned long)computed_z);
//     LOG_INFO("CA: Expected Z_common = %lu\n", (unsigned long)z_common);

//     /* Find node */
//     int node_index = find_node_by_id(node_id);
//     if (node_index < 0)
//     {
//         response->code = NOT_FOUND_4_04;
//         LOG_WARN("CA: Node %u not found in registration list\n", node_id);
//         return;
//     }

//     /* Store computed Z */
//     nodes[node_index].computed_z = computed_z;

//     /* Verify: Zi should equal Z_common */
//     if (computed_z == z_common)
//     {
//         nodes[node_index].verified = true;
//         verified_count++;
//         response->code = CHANGED_2_04;

//         const char *success_msg = "VERIFIED";
//         coap_set_payload(response, (uint8_t *)success_msg, strlen(success_msg));

//         LOG_INFO("CA: Node %u VERIFICATION SUCCESS (%u/%u verified)\n",
//                  node_id, verified_count, MAX_NODES);

//         if (verified_count == MAX_NODES)
//         {
//             ca_state = CA_STATE_COMPLETE;
//             LOG_INFO("CA: ALL NODES SUCCESSFULLY REGISTERED AND VERIFIED!\n");
//             LOG_INFO("CA: ========== REGISTRATION PHASE COMPLETE ==========\n");
//         }
//     }
//     else
//     {
//         response->code = UNAUTHORIZED_4_01;
//         const char *fail_msg = "VERIFICATION_FAILED";
//         coap_set_payload(response, (uint8_t *)fail_msg, strlen(fail_msg));

//         LOG_WARN("CA: Node %u VERIFICATION FAILED (got %lu, expected %lu)\n",
//                  node_id, (unsigned long)computed_z, (unsigned long)z_common);
//     }
// }

// /*---------------------------------------------------------------------------*/
// /* Response handler for witness distribution */
// void witness_response_handler(coap_message_t *response)
// {
//     if (response == NULL)
//     {
//         LOG_WARN("CA: Witness sending timed out for node %u\n", nodes[witness_send_index - 1].node_id);
//         return;
//     }

//     LOG_INFO("CA: Witness sending response: Code %d\n", response->code);

//     if (response->code == CHANGED_2_04)
//     {
//         const uint8_t *payload;
//         int len = coap_get_payload(response, &payload);
//         if (len > 0)
//         {
//             LOG_INFO("CA: Node %u acknowledged: %.*s\n", nodes[witness_send_index - 1].node_id, len, (char *)payload);
//         }
//         nodes[witness_send_index - 1].witness_sent = true;
//         LOG_INFO("CA: Witness successfully sent to node %u\n", nodes[witness_send_index - 1].node_id);
//     }
//     else
//     {
//         LOG_WARN("CA: Failed to send witness to node %u (code: %d)\n", nodes[witness_send_index - 1].node_id, response->code);
//     }
// }

// /*---------------------------------------------------------------------------*/
// PROCESS_THREAD(ca_process, ev, data)
// {
//     static struct etimer status_timer;
//     static coap_message_t request[1];
//     static coap_endpoint_t node_endpoint;
//     uip_ipaddr_t ipaddr;

//     PROCESS_BEGIN();

//     LOG_INFO("=== CENTRAL AUTHORITY (CA) STARTING ===\n");
//     LOG_INFO("RSA Parameters: N=%lu, A=%lu\n", RSA_N, RSA_A);
//     LOG_INFO("Maximum nodes supported: %u\n", MAX_NODES);
//     LOG_INFO("Waiting for nodes to register...\n");

//     /* Initialize as RPL DAG root */
//     NETSTACK_ROUTING.root_start();

//     /* Get and display root IP */
//     if (NETSTACK_ROUTING.get_root_ipaddr(&ipaddr))
//     {
//         LOG_INFO("CA: RPL DAG Root IP: ");
//         LOG_INFO_6ADDR(&ipaddr);
//         LOG_INFO_("\n");
//     }

//     /* Activate CoAP resources for authentication */
//     coap_activate_resource(&res_register, "auth/register");
//     coap_activate_resource(&res_verify, "auth/verify");

//     LOG_INFO("CA: Authentication services activated:\n");
//     LOG_INFO("  - Registration: coap://[CA_IP]/auth/register\n");
//     LOG_INFO("  - Verification: coap://[CA_IP]/auth/verify\n");
//     LOG_INFO("CA: Ready to accept node registrations!\n");

//     /* Set timer for periodic status updates */
//     etimer_set(&status_timer, 30 * CLOCK_SECOND);

//     while (1)
//     {
//         PROCESS_WAIT_EVENT();

//         /* Handle witness computation and sending */
//         if (ev == PROCESS_EVENT_CONTINUE)
//         {
//             if (ca_state == CA_STATE_COMPUTING_WITNESSES)
//             {
//                 LOG_INFO("CA: All secrets received, computing witnesses...\n");
//                 compute_witnesses();
//                 process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
//             }
//             else if (ca_state == CA_STATE_SENDING_WITNESSES && witness_send_index < registered_count)
//             {
//                 /* Send witness to next node */
//                 LOG_INFO("CA: Sending witness to node %u (%u/%u)...\n",
//                          nodes[witness_send_index].node_id, witness_send_index + 1, registered_count);

//                 /* Prepare witness payload: [node_id(2)][witness(4)][N(4)] */
//                 uint8_t witness_payload[10];
//                 witness_payload[0] = (nodes[witness_send_index].node_id >> 8) & 0xFF;
//                 witness_payload[1] = nodes[witness_send_index].node_id & 0xFF;
//                 witness_payload[2] = (nodes[witness_send_index].witness_w >> 24) & 0xFF;
//                 witness_payload[3] = (nodes[witness_send_index].witness_w >> 16) & 0xFF;
//                 witness_payload[4] = (nodes[witness_send_index].witness_w >> 8) & 0xFF;
//                 witness_payload[5] = nodes[witness_send_index].witness_w & 0xFF;
//                 witness_payload[6] = (RSA_N >> 24) & 0xFF;
//                 witness_payload[7] = (RSA_N >> 16) & 0xFF;
//                 witness_payload[8] = (RSA_N >> 8) & 0xFF;
//                 witness_payload[9] = RSA_N & 0xFF;

//                 /* Configure endpoint for this node */
//                 uip_ipaddr_copy(&node_endpoint.ipaddr, &nodes[witness_send_index].node_ipaddr);
//                 node_endpoint.port = UIP_HTONS(COAP_DEFAULT_PORT);
//                 node_endpoint.secure = 0;

//                 /* Send CoAP POST with witness */
//                 coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
//                 coap_set_header_uri_path(request, "auth/receive_witness");
//                 coap_set_payload(request, witness_payload, 10);

//                 LOG_INFO("CA: → Sending W_%u = %lu to node %u at ",
//                          witness_send_index + 1, (unsigned long)nodes[witness_send_index].witness_w, nodes[witness_send_index].node_id);
//                 LOG_INFO_6ADDR(&nodes[witness_send_index].node_ipaddr);
//                 LOG_INFO_("\n");

//                 witness_send_index++;
//                 COAP_BLOCKING_REQUEST(&node_endpoint, request, witness_response_handler);

//                 /* Continue with next node */
//                 if (witness_send_index < registered_count)
//                 {
//                     process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
//                 }
//                 else
//                 {
//                     ca_state = CA_STATE_WAITING_VERIFICATION;
//                     LOG_INFO("CA: All witnesses sent! Waiting for verification requests...\n");
//                 }
//             }
//         }

//         /* Periodic status updates */
//         if (ev == PROCESS_EVENT_TIMER && data == &status_timer)
//         {
//             LOG_INFO("CA Status: State=%d, Registered=%u/%u, Verified=%u/%u\n",
//                      ca_state, registered_count, MAX_NODES, verified_count, MAX_NODES);

//             switch (ca_state)
//             {
//             case CA_STATE_WAITING_REGISTRATION:
//                 LOG_INFO("CA: Waiting for %u more nodes to register\n", MAX_NODES - registered_count);
//                 break;
//             case CA_STATE_COMPUTING_WITNESSES:
//                 LOG_INFO("CA: Computing witnesses...\n");
//                 break;
//             case CA_STATE_SENDING_WITNESSES:
//                 LOG_INFO("CA: Sending witnesses (%u/%u sent)\n", witness_send_index, registered_count);
//                 break;
//             case CA_STATE_WAITING_VERIFICATION:
//                 LOG_INFO("CA: Waiting for verification from nodes\n");
//                 break;
//             case CA_STATE_COMPLETE:
//                 LOG_INFO("CA: Registration phase complete!\n");
//                 break;
//             }

//             etimer_reset(&status_timer);
//         }
//     }

//     PROCESS_END();
// }

#include "contiki.h"
#include "net/routing/routing.h"
#include "net/netstack.h"
#include "net/ipv6/uip-ds6.h"
#include "net/routing/rpl-lite/rpl.h"
#include "random.h"

/* CoAP specific includes */
#include "coap-engine.h"
#include "coap-blocking-api.h"

#include "sys/log.h"
#define LOG_MODULE "CA-Node"
#define LOG_LEVEL LOG_LEVEL_INFO

/* Simplified RSA parameters for demonstration */
#define RSA_P 11
#define RSA_Q 17
#define RSA_N (RSA_P * RSA_Q) // 187
#define RSA_A 3
#define PHI_N ((RSA_P - 1) * (RSA_Q - 1)) // 160
#define MAX_NODES 54

/* Node registration data structure */
typedef struct
{
    uint16_t node_id;
    uint32_t secret_x;        // Xi
    uint32_t witness_w;       // Wi
    uint32_t computed_z;      // Zi from node
    uip_ipaddr_t node_ipaddr; // Node's IP address
    bool registered;
    bool witness_sent;
    bool verified;
} node_data_t;

/* CA state management */
typedef enum
{
    CA_STATE_WAITING_REGISTRATION,
    CA_STATE_COMPUTING_WITNESSES,
    CA_STATE_SENDING_WITNESSES,
    CA_STATE_WAITING_VERIFICATION,
    CA_STATE_COMPLETE
} ca_state_t;

static node_data_t nodes[MAX_NODES];
static uint8_t registered_count = 0;
static uint8_t verified_count = 0;
static uint32_t z_common = 0;
static ca_state_t ca_state = CA_STATE_WAITING_REGISTRATION;
static int witness_send_index = 0;

/* Forward declarations */
static void res_register_handler(coap_message_t *request, coap_message_t *response,
                                 uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void res_verify_handler(coap_message_t *request, coap_message_t *response,
                               uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void compute_witnesses(void);

/* CoAP Resources */
RESOURCE(res_register, "title=\"Node Registration\";rt=\"Auth\"",
         NULL, res_register_handler, NULL, NULL);
RESOURCE(res_verify, "title=\"Node Verification\";rt=\"Auth\"",
         NULL, res_verify_handler, NULL, NULL);

PROCESS(ca_process, "Central Authority Process");
AUTOSTART_PROCESSES(&ca_process);

/*---------------------------------------------------------------------------*/
/* Simple modular exponentiation for demonstration */
static uint32_t mod_exp(uint32_t base, uint32_t exp, uint32_t mod)
{
    uint32_t result = 1;
    base = base % mod; // Good
    while (exp > 0)
    {
        if (exp % 2 == 1)
        {
            // result = (result * base) % mod;
            // Potentially safer with large `mod` values, though not an issue for mod=187:
            result = ((uint64_t)result * base) % mod;
        }
        exp = exp >> 1;
        // base = (base * base) % mod;
        // Potentially safer:
        base = ((uint64_t)base * base) % mod;
    }
    return result;
}

/*---------------------------------------------------------------------------*/
/* Find node by ID */
static int find_node_by_id(uint16_t node_id)
{
    for (int i = 0; i < registered_count; i++)
    {
        if (nodes[i].node_id == node_id)
        {
            return i;
        }
    }
    return -1;
}

/*---------------------------------------------------------------------------*/
/* Compute Z_common and witnesses after collecting all secrets */
static void compute_witnesses(void)
{
    if (registered_count != MAX_NODES)
        return;

    LOG_INFO("CA: Computing witnesses for all %u nodes (using PHI_N = %u)...\n", MAX_NODES, PHI_N);

    /* Compute product of all secrets */
    uint32_t product_all_exp = 1;
    for (int i = 0; i < MAX_NODES; i++)
    {
        // Ensure intermediate products don't overflow uint32_t before modulo PHI_N
        // For X_i around 100 and MAX_NODES=2, (uint32_t)product_all_exp * nodes[i].secret_x is fine.
        // If X_i or MAX_NODES were larger, might need uint64_t for temp product.
        product_all_exp = (product_all_exp * nodes[i].secret_x) % PHI_N;
        LOG_INFO("CA: Node %u secret: X_%u = %lu\n", nodes[i].node_id, i + 1, (unsigned long)nodes[i].secret_x);
    }

    LOG_INFO("CA: Product of all secrets (exponent for Z_common) = %lu (mod %u)\n",
             (unsigned long)product_all_exp, PHI_N);

    /* Compute Z_common = A^(product_all) mod N */
    z_common = mod_exp(RSA_A, product_all_exp, RSA_N);
    LOG_INFO("CA: Computed Z_common = A^(%lu) mod %u = %lu\n",
             (unsigned long)product_all_exp, RSA_N, (unsigned long)z_common);

    /* Compute witness for each node: Wi = A^(product_without_Xi) mod N */
    for (int i = 0; i < MAX_NODES; i++)
    {
        uint32_t product_without_xi_exp = 1;
        for (int j = 0; j < MAX_NODES; j++)
        {
            if (i != j)
            {
                product_without_xi_exp = (product_without_xi_exp * nodes[j].secret_x) % PHI_N;
            }
        }
        nodes[i].witness_w = mod_exp(RSA_A, product_without_xi_exp, RSA_N);
        LOG_INFO("CA: Computed W_%u = A^(%lu) mod %u = %lu for node %u\n",
                 i + 1, (unsigned long)product_without_xi_exp, RSA_N, (unsigned long)nodes[i].witness_w, nodes[i].node_id);
    }

    LOG_INFO("CA: All witnesses computed successfully!\n");
    ca_state = CA_STATE_SENDING_WITNESSES;
    witness_send_index = 0; // Ensure witness_send_index is reset here
}

/*---------------------------------------------------------------------------*/
/* Registration handler - receives Xi from nodes */
static void res_register_handler(coap_message_t *request, coap_message_t *response,
                                 uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);

    LOG_INFO("CA: Received registration request from ");
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    if (len < 6)
    { // Minimum: node_id(2) + secret_x(4)
        response->code = BAD_REQUEST_4_00;
        LOG_WARN("CA: Invalid registration payload length\n");
        return;
    }

    /* Parse payload: [node_id(2 bytes)][secret_x(4 bytes)] */
    uint16_t node_id = (payload[0] << 8) | payload[1];
    uint32_t secret_x = (payload[2] << 24) | (payload[3] << 16) | (payload[4] << 8) | payload[5];

    LOG_INFO("CA: Node %u wants to register with secret X = %lu\n", node_id, (unsigned long)secret_x);

    /* Check if node already registered */
    if (find_node_by_id(node_id) >= 0)
    {
        LOG_WARN("CA: Node %u already registered\n", node_id);
        response->code = BAD_REQUEST_4_00;
        const char *msg = "ALREADY_REGISTERED";
        coap_set_payload(response, (uint8_t *)msg, strlen(msg));
        return;
    }

    /* Check if we have space for more nodes */
    if (registered_count >= MAX_NODES)
    {
        response->code = SERVICE_UNAVAILABLE_5_03;
        LOG_WARN("CA: Maximum nodes (%u) already registered\n", MAX_NODES);
        const char *msg = "MAX_NODES_REACHED";
        coap_set_payload(response, (uint8_t *)msg, strlen(msg));
        return;
    }

    /* Store node data including IP address */
    nodes[registered_count].node_id = node_id;
    nodes[registered_count].secret_x = secret_x;
    nodes[registered_count].registered = true;
    nodes[registered_count].witness_sent = false;
    nodes[registered_count].verified = false;
    uip_ipaddr_copy(&nodes[registered_count].node_ipaddr, &UIP_IP_BUF->srcipaddr);
    registered_count++;

    LOG_INFO("CA: Node %u registered successfully (%u/%u)\n", node_id, registered_count, MAX_NODES);

    /* Send acknowledgment */
    response->code = CHANGED_2_04;
    const char *ack_msg = "REGISTERED_WAITING_FOR_ALL";
    coap_set_payload(response, (uint8_t *)ack_msg, strlen(ack_msg));

    /* If all nodes registered, trigger witness computation */
    if (registered_count == MAX_NODES)
    {
        LOG_INFO("CA: All %u nodes registered! Ready to compute witnesses...\n", MAX_NODES);
        ca_state = CA_STATE_COMPUTING_WITNESSES;
        process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
    }
    else
    {
        LOG_INFO("CA: Waiting for %u more nodes to register...\n", MAX_NODES - registered_count);
    }
}

/*---------------------------------------------------------------------------*/
/* Verification handler - receives Zi from nodes for verification */
static void res_verify_handler(coap_message_t *request, coap_message_t *response,
                               uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);

    LOG_INFO("CA: Received verification request from ");
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    if (len < 6)
    { // Minimum: node_id(2) + computed_z(4)
        response->code = BAD_REQUEST_4_00;
        LOG_WARN("CA: Invalid verification payload length\n");
        return;
    }

    /* Parse payload: [node_id(2 bytes)][computed_z(4 bytes)] */
    uint16_t node_id = (payload[0] << 8) | payload[1];
    uint32_t computed_z = (payload[2] << 24) | (payload[3] << 16) | (payload[4] << 8) | payload[5];

    LOG_INFO("CA: Node %u sent Z = %lu for verification\n", node_id, (unsigned long)computed_z);
    LOG_INFO("CA: Expected Z_common = %lu\n", (unsigned long)z_common);

    /* Find node */
    int node_index = find_node_by_id(node_id);
    if (node_index < 0)
    {
        response->code = NOT_FOUND_4_04;
        LOG_WARN("CA: Node %u not found in registration list\n", node_id);
        return;
    }

    /* Store computed Z */
    nodes[node_index].computed_z = computed_z;

    /* Verify: Zi should equal Z_common */
    if (computed_z == z_common)
    {
        nodes[node_index].verified = true;
        verified_count++;
        response->code = CHANGED_2_04;

        const char *success_msg = "VERIFIED";
        coap_set_payload(response, (uint8_t *)success_msg, strlen(success_msg));

        LOG_INFO("CA: Node %u VERIFICATION SUCCESS (%u/%u verified)\n",
                 node_id, verified_count, MAX_NODES);

        if (verified_count == MAX_NODES)
        {
            ca_state = CA_STATE_COMPLETE;
            LOG_INFO("CA: ALL NODES SUCCESSFULLY REGISTERED AND VERIFIED!\n");
            LOG_INFO("CA: ========== REGISTRATION PHASE COMPLETE ==========\n");
        }
    }
    else
    {
        response->code = UNAUTHORIZED_4_01;
        const char *fail_msg = "VERIFICATION_FAILED";
        coap_set_payload(response, (uint8_t *)fail_msg, strlen(fail_msg));

        LOG_WARN("CA: Node %u VERIFICATION FAILED (got %lu, expected %lu)\n",
                 node_id, (unsigned long)computed_z, (unsigned long)z_common);
    }
}

/*---------------------------------------------------------------------------*/
/* Response handler for witness distribution */
void witness_response_handler(coap_message_t *response)
{
    if (response == NULL)
    {
        LOG_WARN("CA: Witness sending timed out for node %u\n", nodes[witness_send_index - 1].node_id);
        return;
    }

    LOG_INFO("CA: Witness sending response: Code %d\n", response->code);

    if (response->code == CHANGED_2_04)
    {
        const uint8_t *payload;
        int len = coap_get_payload(response, &payload);
        if (len > 0)
        {
            LOG_INFO("CA: Node %u acknowledged: %.*s\n", nodes[witness_send_index - 1].node_id, len, (char *)payload);
        }
        nodes[witness_send_index - 1].witness_sent = true;
        LOG_INFO("CA: Witness successfully sent to node %u\n", nodes[witness_send_index - 1].node_id);
    }
    else
    {
        LOG_WARN("CA: Failed to send witness to node %u (code: %d)\n", nodes[witness_send_index - 1].node_id, response->code);
    }
}

/*---------------------------------------------------------------------------*/
PROCESS_THREAD(ca_process, ev, data)
{
    static struct etimer status_timer;
    static coap_message_t request[1];
    static coap_endpoint_t node_endpoint;
    uip_ipaddr_t ipaddr;

    PROCESS_BEGIN();

    LOG_INFO("=== CENTRAL AUTHORITY (CA) STARTING ===\n");
    LOG_INFO("RSA Parameters: N=%u, A=%u\n", RSA_N, RSA_A);
    LOG_INFO("Maximum nodes supported: %u\n", MAX_NODES);
    LOG_INFO("Waiting for nodes to register...\n");

    /* Initialize as RPL DAG root */
    NETSTACK_ROUTING.root_start();

    /* Get and display root IP */
    if (NETSTACK_ROUTING.get_root_ipaddr(&ipaddr))
    {
        LOG_INFO("CA: RPL DAG Root IP: ");
        LOG_INFO_6ADDR(&ipaddr);
        LOG_INFO_("\n");
    }

    /* Activate CoAP resources for authentication */
    coap_activate_resource(&res_register, "auth/register");
    coap_activate_resource(&res_verify, "auth/verify");

    LOG_INFO("CA: Authentication services activated:\n");
    LOG_INFO("  - Registration: coap://[CA_IP]/auth/register\n");
    LOG_INFO("  - Verification: coap://[CA_IP]/auth/verify\n");
    LOG_INFO("CA: Ready to accept node registrations!\n");

    /* Set timer for periodic status updates */
    etimer_set(&status_timer, 30 * CLOCK_SECOND);

    while (1)
    {
        PROCESS_WAIT_EVENT();

        /* Handle witness computation and sending */
        if (ev == PROCESS_EVENT_CONTINUE)
        {
            if (ca_state == CA_STATE_COMPUTING_WITNESSES)
            {
                LOG_INFO("CA: All secrets received, computing witnesses...\n");
                compute_witnesses();
                process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
            }
            else if (ca_state == CA_STATE_SENDING_WITNESSES && witness_send_index < registered_count)
            {
                /* Send witness to next node */
                LOG_INFO("CA: Sending witness to node %u (%u/%u)...\n",
                         nodes[witness_send_index].node_id, witness_send_index + 1, registered_count);

                /* Prepare witness payload: [node_id(2)][witness(4)][N(4)] */
                uint8_t witness_payload[10];
                witness_payload[0] = (nodes[witness_send_index].node_id >> 8) & 0xFF;
                witness_payload[1] = nodes[witness_send_index].node_id & 0xFF;
                witness_payload[2] = (nodes[witness_send_index].witness_w >> 24) & 0xFF;
                witness_payload[3] = (nodes[witness_send_index].witness_w >> 16) & 0xFF;
                witness_payload[4] = (nodes[witness_send_index].witness_w >> 8) & 0xFF;
                witness_payload[5] = nodes[witness_send_index].witness_w & 0xFF;
                witness_payload[6] = (RSA_N >> 24) & 0xFF;
                witness_payload[7] = (RSA_N >> 16) & 0xFF;
                witness_payload[8] = (RSA_N >> 8) & 0xFF;
                witness_payload[9] = RSA_N & 0xFF;

                /* Configure endpoint for this node */
                uip_ipaddr_copy(&node_endpoint.ipaddr, &nodes[witness_send_index].node_ipaddr);
                node_endpoint.port = UIP_HTONS(COAP_DEFAULT_PORT);
                node_endpoint.secure = 0;

                /* Send CoAP POST with witness */
                coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
                coap_set_header_uri_path(request, "auth/receive_witness");
                coap_set_payload(request, witness_payload, 10);

                LOG_INFO("CA: → Sending W_%u = %lu to node %u at ",
                         witness_send_index + 1, (unsigned long)nodes[witness_send_index].witness_w, nodes[witness_send_index].node_id);
                LOG_INFO_6ADDR(&nodes[witness_send_index].node_ipaddr);
                LOG_INFO_("\n");

                witness_send_index++;
                COAP_BLOCKING_REQUEST(&node_endpoint, request, witness_response_handler);

                /* Continue with next node */
                if (witness_send_index < registered_count)
                {
                    process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
                }
                else
                {
                    ca_state = CA_STATE_WAITING_VERIFICATION;
                    LOG_INFO("CA: All witnesses sent! Waiting for verification requests...\n");
                }
            }
        }

        /* Periodic status updates */
        if (ev == PROCESS_EVENT_TIMER && data == &status_timer)
        {
            LOG_INFO("CA Status: State=%d, Registered=%u/%u, Verified=%u/%u\n",
                     ca_state, registered_count, MAX_NODES, verified_count, MAX_NODES);

            switch (ca_state)
            {
            case CA_STATE_WAITING_REGISTRATION:
                LOG_INFO("CA: Waiting for %u more nodes to register\n", MAX_NODES - registered_count);
                break;
            case CA_STATE_COMPUTING_WITNESSES:
                LOG_INFO("CA: Computing witnesses...\n");
                break;
            case CA_STATE_SENDING_WITNESSES:
                LOG_INFO("CA: Sending witnesses (%u/%u sent)\n", witness_send_index, registered_count);
                break;
            case CA_STATE_WAITING_VERIFICATION:
                LOG_INFO("CA: Waiting for verification from nodes\n");
                break;
            case CA_STATE_COMPLETE:
                LOG_INFO("CA: Registration phase complete!\n");
                break;
            }

            etimer_reset(&status_timer);
        }
    }

    PROCESS_END();
}