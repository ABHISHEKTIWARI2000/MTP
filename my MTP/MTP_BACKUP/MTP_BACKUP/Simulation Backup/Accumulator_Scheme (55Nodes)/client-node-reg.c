#include "contiki.h"
#include "net/routing/routing.h"
#include "random.h"
#include "net/netstack.h"
#include "net/ipv6/uip-ds6.h"
#include "net/routing/rpl-lite/rpl.h"
#include "node-id.h"

/* CoAP specific includes */
#include "coap-engine.h"
#include "coap-blocking-api.h"

#include "sys/log.h"
#define LOG_MODULE "Client-Node"
#define LOG_LEVEL LOG_LEVEL_INFO

/* Authentication parameters */
#define RSA_N 187 // Same as CA
#define REGISTRATION_INTERVAL (20 * CLOCK_SECOND)
#define VERIFICATION_INTERVAL (5 * CLOCK_SECOND)

/* Client authentication state */
typedef enum
{
    AUTH_STATE_INIT,
    AUTH_STATE_DISCOVERING_CA,
    AUTH_STATE_REGISTERING,
    AUTH_STATE_WAITING_WITNESS,
    AUTH_STATE_RECEIVED_WITNESS,
    AUTH_STATE_VERIFYING,
    AUTH_STATE_VERIFIED,
    AUTH_STATE_FAILED
} auth_state_t;

static auth_state_t auth_state = AUTH_STATE_INIT;
static uip_ipaddr_t ca_ipaddr;
static bool ca_discovered = false;
static coap_endpoint_t ca_endpoint;

/* Node's authentication data */
static uint32_t my_secret_x = 0;
static uint32_t my_witness_w = 0;
static uint32_t my_computed_z = 0;
static uint16_t my_node_id = 0;

/* Forward declarations */
static void res_receive_witness_handler(coap_message_t *request, coap_message_t *response,
                                        uint8_t *buffer, uint16_t preferred_size, int32_t *offset);

/* CoAP Resource for receiving witness from CA */
RESOURCE(res_receive_witness, "title=\"Receive Witness\";rt=\"Auth\"",
         NULL, res_receive_witness_handler, NULL, NULL);

PROCESS(client_auth_process, "Client Authentication Process");
AUTOSTART_PROCESSES(&client_auth_process);

/*---------------------------------------------------------------------------*/
/* Simple modular exponentiation */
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
/* Print current routing information */
static void print_route_info(void)
{
    uip_ds6_addr_t *my_addr = uip_ds6_get_global(ADDR_PREFERRED);

    LOG_INFO("Node %u - ", my_node_id);
    if (my_addr != NULL)
    {
        LOG_INFO_6ADDR(&my_addr->ipaddr);
    }
    else
    {
        LOG_INFO_("(no global addr)");
    }

#if UIP_CONF_IPV6_RPL
    rpl_dag_t *dag = rpl_get_any_dag();
    if (dag != NULL)
    {
        if (dag->preferred_parent != NULL)
        {
            const uip_ipaddr_t *parent_ipaddr = rpl_parent_get_ipaddr(dag->preferred_parent);
            if (parent_ipaddr != NULL)
            {
                LOG_INFO_(" -> Parent: ");
                LOG_INFO_6ADDR(parent_ipaddr);
                LOG_INFO_(", Rank: %u", dag->rank);
            }
        }
        LOG_INFO_("\n");
    }
    else
    {
        LOG_INFO_(" - Not in RPL DAG yet\n");
    }
#endif
}

/*---------------------------------------------------------------------------*/
/* Witness reception handler - receives witness from CA */
static void res_receive_witness_handler(coap_message_t *request, coap_message_t *response,
                                        uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);

    LOG_INFO("Received witness from CA (");
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_(")\n");

    if (len < 10)
    { // Minimum: node_id(2) + witness(4) + N(4)
        response->code = BAD_REQUEST_4_00;
        LOG_WARN("Invalid witness payload length\n");
        return;
    }

    /* Parse payload: [node_id(2)][witness(4)][N(4)] */
    uint16_t recv_node_id = (payload[0] << 8) | payload[1];
    uint32_t witness_w = (payload[2] << 24) | (payload[3] << 16) | (payload[4] << 8) | payload[5];
    uint32_t recv_n = (payload[6] << 24) | (payload[7] << 16) | (payload[8] << 8) | payload[9];

    LOG_INFO("Received: node_id=%u, witness=%lu, N=%lu\n",
             recv_node_id, (unsigned long)witness_w, (unsigned long)recv_n);

    /* Validate received data */
    if (recv_node_id == my_node_id && recv_n == RSA_N)
    {
        my_witness_w = witness_w;

        LOG_INFO("Witness received successfully! W = %lu\n", (unsigned long)my_witness_w);

        /* Compute Zi = Wi^Xi mod N */
        my_computed_z = mod_exp(my_witness_w, my_secret_x, RSA_N);
        LOG_INFO("Computed Z = %lu (W^X mod N)\n", (unsigned long)my_computed_z);

        auth_state = AUTH_STATE_RECEIVED_WITNESS;

        /* Send acknowledgment */
        response->code = CHANGED_2_04;
        const char *ack_msg = "WITNESS_RECEIVED";
        coap_set_payload(response, (uint8_t *)ack_msg, strlen(ack_msg));

        LOG_INFO("Node %u ready for verification\n", my_node_id);
    }
    else
    {
        response->code = BAD_REQUEST_4_00;
        const char *error_msg = "WITNESS_MISMATCH";
        coap_set_payload(response, (uint8_t *)error_msg, strlen(error_msg));

        LOG_WARN("Witness validation failed: expected node_id=%u, N=%u\n", my_node_id, RSA_N);
        auth_state = AUTH_STATE_FAILED;
    }
}

/*---------------------------------------------------------------------------*/
/* Registration response handler */
void registration_response_handler(coap_message_t *response)
{
    const uint8_t *payload;

    if (response == NULL)
    {
        LOG_WARN("Registration request timed out\n");
        auth_state = AUTH_STATE_FAILED;
        return;
    }

    LOG_INFO("Registration response: Code %d\n", response->code);

    if (response->code == CHANGED_2_04)
    {
        int len = coap_get_payload(response, &payload);
        if (len > 0)
        {
            LOG_INFO("Registration status: %.*s\n", len, (char *)payload);

            if (strncmp((char *)payload, "REGISTERED_WAITING_FOR_ALL", 26) == 0)
            {
                LOG_INFO("Registration successful! Waiting for witness from CA...\n");
                auth_state = AUTH_STATE_WAITING_WITNESS;
            }
            else
            {
                LOG_INFO("Registration acknowledged\n");
                auth_state = AUTH_STATE_WAITING_WITNESS;
            }
        }
        else
        {
            LOG_INFO("Registration successful! Waiting for witness...\n");
            auth_state = AUTH_STATE_WAITING_WITNESS;
        }
    }
    else
    {
        LOG_WARN("Registration failed with code %d\n", response->code);
        int len = coap_get_payload(response, &payload);
        if (len > 0)
        {
            LOG_WARN("Error: %.*s\n", len, (char *)payload);
        }
        auth_state = AUTH_STATE_FAILED;
    }
}

/*---------------------------------------------------------------------------*/
/* Verification response handler */
void verification_response_handler(coap_message_t *response)
{
    const uint8_t *payload;

    if (response == NULL)
    {
        LOG_WARN("Verification request timed out\n");
        auth_state = AUTH_STATE_FAILED;
        return;
    }

    LOG_INFO("Verification response: Code %d\n", response->code);

    if (response->code == CHANGED_2_04)
    {
        int len = coap_get_payload(response, &payload);
        if (len > 0)
        {
            LOG_INFO("Verification result: %.*s\n", len, (char *)payload);
            if (strncmp((char *)payload, "VERIFIED", 8) == 0)
            {
                auth_state = AUTH_STATE_VERIFIED;
                LOG_INFO("NODE %u AUTHENTICATION COMPLETE!\n", my_node_id);
                LOG_INFO("========== NODE %u REGISTRATION PHASE COMPLETE ==========\n", my_node_id);
            }
        }
    }
    else
    {
        LOG_WARN("Verification failed with code %d\n", response->code);
        int len = coap_get_payload(response, &payload);
        if (len > 0)
        {
            LOG_WARN("Error: %.*s\n", len, (char *)payload);
        }
        auth_state = AUTH_STATE_FAILED;
    }
}

/*---------------------------------------------------------------------------*/
PROCESS_THREAD(client_auth_process, ev, data)
{
    static struct etimer registration_timer;
    static struct etimer verification_timer;
    static struct etimer route_timer;
    static coap_message_t request[1];

    PROCESS_BEGIN();

    /* Initialize node ID and secret */
    my_node_id = node_id;
    my_secret_x = (random_rand() % 100) + 10; // Simple secret for demo

    LOG_INFO("=== CLIENT NODE %u STARTING ===\n", my_node_id);
    LOG_INFO("Generated secret X = %lu\n", (unsigned long)my_secret_x);

    /* Activate CoAP resource for receiving witness */
    coap_activate_resource(&res_receive_witness, "auth/receive_witness");
    LOG_INFO("Activated witness reception endpoint: /auth/receive_witness\n");

    auth_state = AUTH_STATE_DISCOVERING_CA;

    etimer_set(&registration_timer, random_rand() % REGISTRATION_INTERVAL);
    etimer_set(&route_timer, 10 * CLOCK_SECOND);

    while (1)
    {
        PROCESS_WAIT_EVENT();

        if (ev == PROCESS_EVENT_TIMER && data == &route_timer)
        {
            print_route_info();
            etimer_reset(&route_timer);
        }

        if (ev == PROCESS_EVENT_TIMER && data == &registration_timer)
        {
            if (auth_state == AUTH_STATE_DISCOVERING_CA)
            {
                /* Try to discover CA (RPL root) */
                if (NETSTACK_ROUTING.node_is_reachable() &&
                    NETSTACK_ROUTING.get_root_ipaddr(&ca_ipaddr))
                {
                    LOG_INFO("Discovered CA at: ");
                    LOG_INFO_6ADDR(&ca_ipaddr);
                    LOG_INFO_("\n");

                    /* Configure CA endpoint */
                    uip_ipaddr_copy(&ca_endpoint.ipaddr, &ca_ipaddr);
                    ca_endpoint.port = UIP_HTONS(COAP_DEFAULT_PORT);
                    ca_endpoint.secure = 0;
                    ca_discovered = true;

                    auth_state = AUTH_STATE_REGISTERING;
                }
                else
                {
                    LOG_INFO("Still discovering CA...\n");
                }
                etimer_set(&registration_timer, REGISTRATION_INTERVAL);
            }
            else if (auth_state == AUTH_STATE_REGISTERING)
            {
                if (ca_discovered)
                {
                    LOG_INFO("Sending registration to CA...\n");

                    /* Prepare registration payload: [node_id(2)][secret_x(4)] */
                    uint8_t reg_payload[6];
                    reg_payload[0] = (my_node_id >> 8) & 0xFF;
                    reg_payload[1] = my_node_id & 0xFF;
                    reg_payload[2] = (my_secret_x >> 24) & 0xFF;
                    reg_payload[3] = (my_secret_x >> 16) & 0xFF;
                    reg_payload[4] = (my_secret_x >> 8) & 0xFF;
                    reg_payload[5] = my_secret_x & 0xFF;

                    coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
                    coap_set_header_uri_path(request, "auth/register");
                    coap_set_payload(request, reg_payload, 6);

                    COAP_BLOCKING_REQUEST(&ca_endpoint, request, registration_response_handler);
                }
                etimer_set(&registration_timer, REGISTRATION_INTERVAL);
            }
            else if (auth_state == AUTH_STATE_WAITING_WITNESS)
            {
                LOG_INFO("Still waiting for witness from CA...\n");
                etimer_set(&registration_timer, REGISTRATION_INTERVAL);
            }
            else if (auth_state == AUTH_STATE_RECEIVED_WITNESS)
            {
                /* Move to verification */
                LOG_INFO("Witness received, starting verification process...\n");
                auth_state = AUTH_STATE_VERIFYING;
                etimer_set(&verification_timer, VERIFICATION_INTERVAL);
            }
            else if (auth_state == AUTH_STATE_FAILED)
            {
                LOG_WARN("Authentication failed, retrying...\n");
                auth_state = AUTH_STATE_DISCOVERING_CA;
                etimer_set(&registration_timer, REGISTRATION_INTERVAL);
            }
            else
            {
                etimer_set(&registration_timer, REGISTRATION_INTERVAL);
            }
        }

        if (ev == PROCESS_EVENT_TIMER && data == &verification_timer)
        {
            if (auth_state == AUTH_STATE_VERIFYING)
            {
                LOG_INFO("Sending verification to CA (Z = %lu)...\n",
                         (unsigned long)my_computed_z);

                /* Prepare verification payload: [node_id(2)][computed_z(4)] */
                uint8_t verify_payload[6];
                verify_payload[0] = (my_node_id >> 8) & 0xFF;
                verify_payload[1] = my_node_id & 0xFF;
                verify_payload[2] = (my_computed_z >> 24) & 0xFF;
                verify_payload[3] = (my_computed_z >> 16) & 0xFF;
                verify_payload[4] = (my_computed_z >> 8) & 0xFF;
                verify_payload[5] = my_computed_z & 0xFF;

                coap_init_message(request, COAP_TYPE_CON, COAP_POST, 0);
                coap_set_header_uri_path(request, "auth/verify");
                coap_set_payload(request, verify_payload, 6);

                COAP_BLOCKING_REQUEST(&ca_endpoint, request, verification_response_handler);
            }

            if (auth_state != AUTH_STATE_VERIFIED)
            {
                etimer_set(&verification_timer, VERIFICATION_INTERVAL);
            }
        }
    }

    PROCESS_END();
}