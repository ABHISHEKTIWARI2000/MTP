#include "contiki.h"
#include "net/routing/routing.h"
#include "net/netstack.h"
#include "net/ipv6/uip-ds6.h"
#include "net/routing/rpl-lite/rpl.h"
#include "random.h"

/* CoAP specific includes */
#include "coap-engine.h"
#include "coap-blocking-api.h"

/* SHA256 for hashing (CA needs it for Pmask_block_i) */
#include "sha256.h"
#define SHA256_HASH_LEN 32
#include "sys/log.h"
#define LOG_MODULE "Adaptive-CA"
#define LOG_LEVEL LOG_LEVEL_INFO

/* Simplified RSA parameters for demonstration */
#define RSA_P 11
#define RSA_Q 17
#define RSA_N (RSA_P * RSA_Q) // 187
#define RSA_A 3
#define PHI_N ((RSA_P - 1) * (RSA_Q - 1)) // 160
static uint32_t phi_n_val = PHI_N;

#define MAX_NODES_SYSTEM 60   // Max nodes CA can ever handle (initial 54 + additions)
#define INITIAL_NODE_COUNT 54 // Expected initial nodes for epoch 0

/* Node registration data structure */
typedef struct
{
    uint16_t node_id;
    uint32_t secret_x;        // Xi (CA generated)
    uint32_t witness_w;       // Wi (current epoch's witness)
    uip_ipaddr_t node_ipaddr; // Node's IP address
    bool active;              // Is the node currently part of the active set for the current epoch?
    bool initial_params_sent; // Has (Xi, Wi(0), N, epoch) been sent?
} node_data_t;

/* CA state management */
typedef enum
{
    CA_STATE_INITIAL_REGISTRATION,   // Waiting for the initial INITIAL_NODE_COUNT nodes
    CA_STATE_EPOCH_0_COMPUTING,      // Computing params for epoch 0
    CA_STATE_EPOCH_0_SENDING_PARAMS, // Sending (Xi, Wi(0), N, epoch=0, Zglob(0))
    CA_STATE_OPERATIONAL,            // System running, listening for new nodes/triggers
    CA_STATE_EPOCH_UPDATING,         // Computing updates for add/delete for next epoch
    CA_STATE_EPOCH_SENDING_UPDATES   // Sending Ci or new (Xi,Wi) for epoch updates
} ca_state_t;

static node_data_t nodes[MAX_NODES_SYSTEM];
static uint8_t total_nodes_ever_joined = 0;         // Counter for unique nodes that have contacted CA
static uint8_t active_node_count_current_epoch = 0; // Nodes active in the *current* fully processed epoch

static uint32_t z_global_current = 0;
static uint32_t z_global_previous_epoch = 0; // Needed for witness recovery by nodes
static uint32_t current_epoch_num = 0;

static ca_state_t ca_state = CA_STATE_INITIAL_REGISTRATION;
static int params_send_index = 0; // Used for both epoch 0 and epoch updates sending

bool update_triggered_this_cycle;

/* For storing pending additions/deletions in an epoch update */
#define MAX_PENDING_CHANGES 10
static uint16_t pending_additions_ids[MAX_PENDING_CHANGES];
static uint8_t num_pending_additions = 0;
static uip_ipaddr_t pending_additions_ips[MAX_PENDING_CHANGES];

static uint16_t pending_deletions_ids[MAX_PENDING_CHANGES];
static uint8_t num_pending_deletions = 0;

static struct etimer periodic_check_timer;
#define PERIODIC_CHECK_INTERVAL (10 * CLOCK_SECOND)   // Check for new nodes/updates
#define DELETION_TRIGGER_TIME (5 * CLOCK_SECOND * 60) // Time after CA start to trigger deletion
static struct etimer deletion_event_timer;
static bool deletion_of_node15_triggered = false;

/* Forward declarations */
static void res_register_handler(coap_message_t *request, coap_message_t *response,
                                 uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void compute_epoch_0_parameters(void);
static void process_epoch_update(void);
static void send_initial_params_response_handler(coap_message_t *response);
static void send_witness_update_response_handler(coap_message_t *response);

/* CoAP Resources */
RESOURCE(res_register, "title=\"Node Registration/Join\";rt=\"AuthReg\"",
         NULL, res_register_handler, NULL, NULL);

PROCESS(ca_process, "Adaptive Central Authority Process");
AUTOSTART_PROCESSES(&ca_process);

/*---------------------------------------------------------------------------*/
/* Simple modular exponentiation */
static uint32_t mod_exp(uint32_t base, uint32_t exp, uint32_t mod)
{
    uint32_t result = 1;
    base = base % mod;
    while (exp > 0)
    {
        if (exp % 2 == 1)
            result = ((uint64_t)result * base) % mod;
        exp = exp >> 1;
        base = ((uint64_t)base * base) % mod;
    }
    return result;
}

/*---------------------------------------------------------------------------*/
/* Modular inverse using Extended Euclidean Algorithm (iterative) */
static uint32_t mod_inverse(uint32_t a, uint32_t m)
{
    int32_t m0 = m;
    int32_t y = 0, x = 1;
    uint32_t original_m = m;

    if (m == 1)
        return 0;
    a = a % m; // Reduce 'a' modulo 'm' first
    if (a == 0)
        return 0; // No inverse if a is 0 or multiple of m

    while (a > 1)
    {
        int32_t q = a / m0;
        int32_t t = m0;
        m0 = a % m0, a = t;
        t = y;
        y = x - q * y;
        x = t;
    }
    if (x < 0)
        x += original_m;
    return (uint32_t)x;
}

/*---------------------------------------------------------------------------*/
/* Simple GCD function */
static uint32_t gcd(uint32_t a, uint32_t b)
{
    while (b)
    {
        a %= b;
        uint32_t temp = a;
        a = b;
        b = temp;
    }
    return a;
}

/*---------------------------------------------------------------------------*/
/* CA generates a unique secret X_i for a node, coprime to phi_n_val */
static uint32_t generate_node_secret_x(uint16_t node_id_for_log)
{
    uint32_t x;
    int attempts = 0;
    bool unique;
    do
    {
        x = (random_rand() % (phi_n_val - 20)) + 10; // e.g., 10 to phi_n-11, to avoid very small/large vals
        if (gcd(x, phi_n_val) != 1)
        {
            unique = false; // Not coprime
            continue;
        }
        unique = true;
        for (int i = 0; i < total_nodes_ever_joined; ++i)
        {
            // Check against already assigned and active secrets (or all ever assigned if strict)
            if (nodes[i].active && nodes[i].secret_x == x)
            {
                unique = false;
                break;
            }
        }
        attempts++;
        if (attempts > 100)
        { // Safety break
            LOG_ERR("CA: Could not generate unique coprime secret for node %u after 100 attempts!\n", node_id_for_log);
            return 0; // Error
        }
    } while (!unique);
    LOG_INFO("CA: Generated X=%lu for Node %u\n", (unsigned long)x, node_id_for_log);
    return x;
}
/*---------------------------------------------------------------------------*/
/* Helper to serialize uint32_t to 4 bytes */
static void serialize_u32(uint32_t val, uint8_t *buf)
{
    buf[0] = (val >> 24) & 0xFF;
    buf[1] = (val >> 16) & 0xFF;
    buf[2] = (val >> 8) & 0xFF;
    buf[3] = val & 0xFF;
}
/*---------------------------------------------------------------------------*/
/* Compute SHA256 hash */
static void compute_sha256_hash(const uint8_t *data, size_t len, uint8_t *hash_output_32bytes)
{
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, hash_output_32bytes);
}

/*---------------------------------------------------------------------------*/
/* Find node by ID from the 'nodes' array (up to total_nodes_ever_joined) */
static int find_node_idx_by_id(uint16_t node_id)
{
    for (int i = 0; i < total_nodes_ever_joined; i++)
    {
        if (nodes[i].node_id == node_id)
        {
            return i;
        }
    }
    return -1;
}

/*---------------------------------------------------------------------------*/
static void compute_epoch_0_parameters(void)
{
    LOG_INFO("CA: Computing Epoch 0 parameters (Z_global, W_i) for %u nodes...\n", INITIAL_NODE_COUNT);
    current_epoch_num = 0;
    active_node_count_current_epoch = 0;

    uint64_t p_exp_0_long = 1; // Use uint64_t for intermediate product, then modulo phi_n_val

    for (int i = 0; i < total_nodes_ever_joined; i++)
    { // Iterate all initially registered
        if (nodes[i].active)
        { // Should be true for the initial 54
            nodes[i].secret_x = generate_node_secret_x(nodes[i].node_id);
            if (nodes[i].secret_x == 0)
            {
                LOG_ERR("CA: Failed to generate secret for node %u in epoch 0!\n", nodes[i].node_id);
                // Handle error: perhaps retry or mark node as problematic
                nodes[i].active = false; // Don't include in this epoch
                continue;
            }
            p_exp_0_long = (p_exp_0_long * nodes[i].secret_x);
            if (p_exp_0_long >= phi_n_val)
                p_exp_0_long %= phi_n_val; // Keep it manageable
            active_node_count_current_epoch++;
        }
    }
    uint32_t p_exp_0 = (uint32_t)p_exp_0_long;

    LOG_INFO("CA: Epoch 0 - Product of all %u secrets (P_exp_0) = %lu (mod %u)\n",
             active_node_count_current_epoch, (unsigned long)p_exp_0, phi_n_val);

    z_global_current = mod_exp(RSA_A, p_exp_0, RSA_N);
    LOG_INFO("CA: Epoch 0 - Z_global = A^(P_exp_0) mod N = %lu\n", (unsigned long)z_global_current);

    for (int i = 0; i < total_nodes_ever_joined; i++)
    {
        if (nodes[i].active)
        {
            uint32_t x_i_inv = mod_inverse(nodes[i].secret_x, phi_n_val);
            if (x_i_inv == 0 && nodes[i].secret_x != 0)
            { // Check for inverse calculation error
                LOG_ERR("CA: Failed to compute inverse for X_%u = %lu in epoch 0!\n", nodes[i].node_id, (unsigned long)nodes[i].secret_x);
                nodes[i].witness_w = 0; // Mark witness as invalid
                continue;
            }
            uint32_t exp_for_w_i = ((uint64_t)p_exp_0 * x_i_inv) % phi_n_val;
            nodes[i].witness_w = mod_exp(RSA_A, exp_for_w_i, RSA_N);
            LOG_INFO("CA: Epoch 0 - W_%u for Node %u = %lu (X=%lu, X_inv=%lu, exp=%lu)\n",
                     i, nodes[i].node_id, (unsigned long)nodes[i].witness_w,
                     (unsigned long)nodes[i].secret_x, (unsigned long)x_i_inv, (unsigned long)exp_for_w_i);
        }
    }
    LOG_INFO("CA: Epoch 0 parameters computed. Active nodes: %u\n", active_node_count_current_epoch);
}

/*---------------------------------------------------------------------------*/
static void process_epoch_update(void)
{
    LOG_INFO("CA: === ENTERING process_epoch_update === Epoch %u to %u. Pending Adds: %u, Dels: %u\n",
             current_epoch_num, current_epoch_num + 1, num_pending_additions, num_pending_deletions);
    LOG_INFO("CA: Processing Epoch Update. From Epoch %u to %u.\n", current_epoch_num, current_epoch_num + 1);
    z_global_previous_epoch = z_global_current; // Store for witness recovery mask by nodes
    current_epoch_num++;

    uint64_t p_add_exp_e_long = 1;
    for (int i = 0; i < num_pending_additions; i++)
    {
        int node_idx = find_node_idx_by_id(pending_additions_ids[i]);
        if (node_idx != -1)
        {
            nodes[node_idx].active = true;
            nodes[node_idx].initial_params_sent = false; // Will get new initial params
            nodes[node_idx].secret_x = generate_node_secret_x(nodes[node_idx].node_id);
            if (nodes[node_idx].secret_x == 0)
            {
                LOG_ERR("CA: Failed to generate secret for new node %u in epoch %u!\n", nodes[node_idx].node_id, current_epoch_num);
                nodes[node_idx].active = false; // Cannot activate
                continue;
            }
            p_add_exp_e_long = (p_add_exp_e_long * nodes[node_idx].secret_x);
            if (p_add_exp_e_long >= phi_n_val)
                p_add_exp_e_long %= phi_n_val;
            active_node_count_current_epoch++;
            LOG_INFO("CA: Epoch %u - Node %u added with X=%lu.\n", current_epoch_num, nodes[node_idx].node_id, (unsigned long)nodes[node_idx].secret_x);
        }
    }
    uint32_t p_add_exp_e = (uint32_t)p_add_exp_e_long;

    uint64_t p_del_inv_exp_e_long = 1;
    for (int i = 0; i < num_pending_deletions; i++)
    {
        int node_idx = find_node_idx_by_id(pending_deletions_ids[i]);
        if (node_idx != -1 && nodes[node_idx].active)
        {                                   // Ensure it was active
            nodes[node_idx].active = false; // Mark as inactive
            uint32_t x_inv = mod_inverse(nodes[node_idx].secret_x, phi_n_val);
            if (x_inv == 0 && nodes[node_idx].secret_x != 0)
            {
                LOG_ERR("CA: Failed to compute inverse for X_%u = %lu for deletion in epoch %u!\n", nodes[node_idx].node_id, (unsigned long)nodes[node_idx].secret_x, current_epoch_num);
                // This is problematic for global state update. Maybe skip this deletion for now.
                continue;
            }
            p_del_inv_exp_e_long = (p_del_inv_exp_e_long * x_inv);
            if (p_del_inv_exp_e_long >= phi_n_val)
                p_del_inv_exp_e_long %= phi_n_val;
            active_node_count_current_epoch--;
            LOG_INFO("CA: Epoch %u - Node %u (X=%lu) deleted.\n", current_epoch_num, nodes[node_idx].node_id, (unsigned long)nodes[node_idx].secret_x);
        }
    }
    uint32_t p_del_inv_exp_e = (uint32_t)p_del_inv_exp_e_long;

    uint32_t p_modifier_exp_e = ((uint64_t)p_add_exp_e * p_del_inv_exp_e) % phi_n_val;
    LOG_INFO("CA: Epoch %u - P_add=%lu, P_del_inv=%lu, P_modifier=%lu\n",
             current_epoch_num, (unsigned long)p_add_exp_e, (unsigned long)p_del_inv_exp_e, (unsigned long)p_modifier_exp_e);

    z_global_current = mod_exp(z_global_previous_epoch, p_modifier_exp_e, RSA_N);
    LOG_INFO("CA: Epoch %u - Z_global updated from %lu to %lu.\n",
             current_epoch_num, (unsigned long)z_global_previous_epoch, (unsigned long)z_global_current);

    // Update witnesses
    for (int i = 0; i < total_nodes_ever_joined; i++)
    {
        if (nodes[i].active)
        {
            bool is_newly_added_this_epoch = false;
            for (int k = 0; k < num_pending_additions; ++k)
            {
                if (pending_additions_ids[k] == nodes[i].node_id)
                {
                    is_newly_added_this_epoch = true;
                    break;
                }
            }

            if (is_newly_added_this_epoch)
            {
                // New node: calculate its W_i from scratch based on ALL current active secrets
                uint64_t prod_all_active_x_long = 1;
                for (int j = 0; j < total_nodes_ever_joined; j++)
                {
                    if (nodes[j].active)
                    {
                        prod_all_active_x_long = (prod_all_active_x_long * nodes[j].secret_x);
                        if (prod_all_active_x_long >= phi_n_val)
                            prod_all_active_x_long %= phi_n_val;
                    }
                }
                uint32_t prod_all_active_x = (uint32_t)prod_all_active_x_long;
                uint32_t x_i_inv = mod_inverse(nodes[i].secret_x, phi_n_val);
                if (x_i_inv == 0 && nodes[i].secret_x != 0)
                {
                    LOG_ERR("CA: Failed to compute inverse for new node X_%u in epoch %u!\n", nodes[i].node_id, current_epoch_num);
                    nodes[i].witness_w = 0;
                    continue;
                }
                uint32_t exp_for_w_i = (prod_all_active_x * (uint64_t)x_i_inv) % phi_n_val;
                nodes[i].witness_w = mod_exp(RSA_A, exp_for_w_i, RSA_N);
                LOG_INFO("CA: Epoch %u - New Node %u, W_%u computed from scratch = %lu.\n",
                         current_epoch_num, nodes[i].node_id, i, (unsigned long)nodes[i].witness_w);
            }
            else
            { // Existing, remaining node
                nodes[i].witness_w = mod_exp(nodes[i].witness_w, p_modifier_exp_e, RSA_N);
                LOG_INFO("CA: Epoch %u - Existing Node %u, W_%u updated to %lu.\n",
                         current_epoch_num, nodes[i].node_id, i, (unsigned long)nodes[i].witness_w);
            }
        }
    }
    num_pending_additions = 0; // Clear pending lists
    num_pending_deletions = 0;
    LOG_INFO("CA: Epoch %u parameters updated. Active nodes: %u\n", current_epoch_num, active_node_count_current_epoch);
}

/*---------------------------------------------------------------------------*/
/* Registration handler - receives Node ID from nodes */
static void res_register_handler(coap_message_t *request, coap_message_t *response,
                                 uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);

    LOG_INFO("CA: Received registration/join request from ");
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    if (len < 2)
    { // Minimum: node_id(2)
        coap_set_status_code(response, BAD_REQUEST_4_00);
        LOG_WARN("CA: Invalid registration payload length %d, expected 2\n", len);
        return;
    }
    uint16_t node_id = (payload[0] << 8) | payload[1];
    LOG_INFO("CA: Node %u wants to register/join.\n", node_id);

    int existing_idx = find_node_idx_by_id(node_id);

    if (ca_state == CA_STATE_INITIAL_REGISTRATION)
    {
        if (existing_idx != -1)
        {
            LOG_WARN("CA: Node %u already in initial registration list (idx %d).\n", node_id, existing_idx);
            // Potentially update IP if it changed
            uip_ipaddr_copy(&nodes[existing_idx].node_ipaddr, &UIP_IP_BUF->srcipaddr);
            coap_set_status_code(response, CHANGED_2_04); // Already known, that's fine
            coap_set_payload(response, "ALREADY_INITIAL", strlen("ALREADY_INITIAL"));
            return;
        }
        if (total_nodes_ever_joined < INITIAL_NODE_COUNT && total_nodes_ever_joined < MAX_NODES_SYSTEM)
        {
            nodes[total_nodes_ever_joined].node_id = node_id;
            nodes[total_nodes_ever_joined].active = true; // Active for epoch 0 processing
            nodes[total_nodes_ever_joined].initial_params_sent = false;
            uip_ipaddr_copy(&nodes[total_nodes_ever_joined].node_ipaddr, &UIP_IP_BUF->srcipaddr);
            total_nodes_ever_joined++;
            LOG_INFO("CA: Node %u added to initial list (%u/%u).\n", node_id, total_nodes_ever_joined, INITIAL_NODE_COUNT);
            coap_set_status_code(response, CHANGED_2_04);
            coap_set_payload(response, "REGISTERED_INITIAL_OK", strlen("REGISTERED_INITIAL_OK"));

            if (total_nodes_ever_joined == INITIAL_NODE_COUNT)
            {
                LOG_INFO("CA: All %u initial nodes registered. Moving to compute epoch 0.\n", INITIAL_NODE_COUNT);
                ca_state = CA_STATE_EPOCH_0_COMPUTING;
                process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
            }
        }
        else
        {
            LOG_WARN("CA: Max %u initial nodes already registered or system full. Node %u cannot join epoch 0.\n", INITIAL_NODE_COUNT, node_id);
            coap_set_status_code(response, SERVICE_UNAVAILABLE_5_03);
            coap_set_payload(response, "INITIAL_REG_FULL", strlen("INITIAL_REG_FULL"));
        }
    }
    else if (ca_state == CA_STATE_OPERATIONAL || ca_state == CA_STATE_EPOCH_UPDATING || ca_state == CA_STATE_EPOCH_SENDING_UPDATES)
    {
        // Check if node is already active
        if (existing_idx != -1 && nodes[existing_idx].active)
        {
            LOG_WARN("CA: Node %u is already active in current epoch %u.\n", node_id, current_epoch_num);
            coap_set_status_code(response, BAD_REQUEST_4_00); // Or 2.04 if just confirming
            coap_set_payload(response, "ALREADY_ACTIVE", strlen("ALREADY_ACTIVE"));
            return;
        }
        // Check if node is already in pending_additions_ids
        for (int i = 0; i < num_pending_additions; ++i)
        {
            if (pending_additions_ids[i] == node_id)
            {
                LOG_WARN("CA: Node %u already pending addition.\n", node_id);
                uip_ipaddr_copy(&pending_additions_ips[i], &UIP_IP_BUF->srcipaddr); // Update IP
                coap_set_status_code(response, CHANGED_2_04);
                coap_set_payload(response, "STILL_PENDING_ADD", strlen("STILL_PENDING_ADD"));
                return;
            }
        }

        if (num_pending_additions < MAX_PENDING_CHANGES)
        {
            pending_additions_ids[num_pending_additions] = node_id;
            uip_ipaddr_copy(&pending_additions_ips[num_pending_additions], &UIP_IP_BUF->srcipaddr);
            num_pending_additions++;

            // If node is completely new to the system, add to global list
            if (existing_idx == -1)
            {
                if (total_nodes_ever_joined < MAX_NODES_SYSTEM)
                {
                    nodes[total_nodes_ever_joined].node_id = node_id;
                    nodes[total_nodes_ever_joined].active = false; // Will become active after epoch update
                    nodes[total_nodes_ever_joined].initial_params_sent = false;
                    uip_ipaddr_copy(&nodes[total_nodes_ever_joined].node_ipaddr, &UIP_IP_BUF->srcipaddr);
                    total_nodes_ever_joined++;
                    LOG_INFO("CA: New Node %u added to system list (total %u), queued for epoch %u.\n", node_id, total_nodes_ever_joined, current_epoch_num + 1);
                }
                else
                {
                    LOG_WARN("CA: System full MAX_NODES_SYSTEM. Cannot add %u.\n", node_id);
                    num_pending_additions--; // Rollback
                    coap_set_status_code(response, SERVICE_UNAVAILABLE_5_03);
                    coap_set_payload(response, "SYSTEM_FULL_NO_ADD", strlen("SYSTEM_FULL_NO_ADD"));
                    return;
                }
            }
            else
            { // Node rejoining, update its IP in the main `nodes` array
                uip_ipaddr_copy(&nodes[existing_idx].node_ipaddr, &UIP_IP_BUF->srcipaddr);
                LOG_INFO("CA: Rejoining Node %u, IP updated, queued for epoch %u.\n", node_id, current_epoch_num + 1);
            }
            if (ca_state == CA_STATE_OPERATIONAL)
            {
                LOG_INFO("CA: New node registered, triggering immediate epoch update.\n");
                ca_state = CA_STATE_EPOCH_UPDATING;
                process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
            }
            coap_set_status_code(response, CHANGED_2_04);
            coap_set_payload(response, "QUEUED_FOR_EPOCH_ADD_OK", strlen("QUEUED_FOR_EPOCH_ADD_OK"));
        }

        else
        {
            LOG_WARN("CA: Pending additions queue full. Node %u cannot join now.\n", node_id);
            coap_set_status_code(response, SERVICE_UNAVAILABLE_5_03);
            coap_set_payload(response, "ADD_QUEUE_FULL", strlen("ADD_QUEUE_FULL"));
        }
    }
    else
    {
        LOG_WARN("CA: Registration/join request in unexpected CA state %d.\n", ca_state);
        coap_set_status_code(response, SERVICE_UNAVAILABLE_5_03); // Service temporarily unavailable
    }
}

/*---------------------------------------------------------------------------*/
/* Response handler for sending initial params or full updates to NEWLY ADDED nodes */
void send_initial_params_response_handler(coap_message_t *response)
{
    int node_idx = params_send_index - 1; // Index of the node params were just sent to
    if (response == NULL)
    {
        LOG_WARN("CA: Timeout sending initial params to node %u (idx %d)\n", nodes[node_idx].node_id, node_idx);
        // Optionally retry or mark node as unreachabled
    }
    else
    {
        LOG_INFO("CA: Initial params send response for node %u: Code %d\n", nodes[node_idx].node_id, response->code);
        if (response->code == CHANGED_2_04)
        { // Or whatever client sends on success
            nodes[node_idx].initial_params_sent = true;
            LOG_INFO("CA: Initial params successfully sent to node %u\n", nodes[node_idx].node_id);
        }
        else
        {
            LOG_WARN("CA: Failed to send initial params to node %u (client code: %d)\n", nodes[node_idx].node_id, response->code);
        }
    }
    // Trigger next send
    process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
}

/*---------------------------------------------------------------------------*/
/* Response handler for sending witness updates (Ci) to EXISTING nodes */
void send_witness_update_response_handler(coap_message_t *response)
{
    int node_idx = params_send_index - 1;
    if (response == NULL)
    {
        LOG_WARN("CA: Timeout sending witness update to node %u (idx %d)\n", nodes[node_idx].node_id, node_idx);
    }
    else
    {
        LOG_INFO("CA: Witness update send response for node %u: Code %d\n", nodes[node_idx].node_id, response->code);
        if (response->code == CHANGED_2_04)
        {
            LOG_INFO("CA: Witness update successfully sent to node %u\n", nodes[node_idx].node_id);
        }
        else
        {
            LOG_WARN("CA: Failed to send witness update to node %u (client code: %d)\n", nodes[node_idx].node_id, response->code);
        }
    }
    process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
}

/*---------------------------------------------------------------------------*/
PROCESS_THREAD(ca_process, ev, data)
{
    static coap_message_t request_msg[1]; // Reusable CoAP message
    static coap_endpoint_t target_node_ep;
    static struct etimer heartbeat_timer;

    PROCESS_BEGIN();

    LOG_INFO("=== ADAPTIVE CENTRAL AUTHORITY (CA) STARTING ===\n");
    LOG_INFO("RSA Params: N=%u, A=%u, PHI_N=%u\n", RSA_N, RSA_A, phi_n_val);
    LOG_INFO("Initial node count target: %u. Max system nodes: %u\n", INITIAL_NODE_COUNT, MAX_NODES_SYSTEM);

    NETSTACK_ROUTING.root_start();
    uip_ipaddr_t ca_ipaddr;
    if (NETSTACK_ROUTING.get_root_ipaddr(&ca_ipaddr))
    {
        LOG_INFO("CA: RPL DAG Root IP: ");
        LOG_INFO_6ADDR(&ca_ipaddr);
        LOG_INFO_("\n");
    }

    coap_activate_resource(&res_register, "auth/register");
    LOG_INFO("CA: Registration service at coap://[CA_IP]/auth/register\n");
    LOG_INFO("CA: Waiting for %u initial nodes to register...\n", INITIAL_NODE_COUNT);

    ca_state = CA_STATE_INITIAL_REGISTRATION;
    etimer_set(&periodic_check_timer, PERIODIC_CHECK_INTERVAL); // Start checking periodically
    etimer_set(&deletion_event_timer, DELETION_TRIGGER_TIME);
    etimer_set(&heartbeat_timer, 5 * CLOCK_SECOND);

    while (1)
    {
        PROCESS_WAIT_EVENT();

        if (ev == PROCESS_EVENT_TIMER && data == &heartbeat_timer)
        {
            LOG_INFO("CA HEARTBEAT: State=%d, Epoch=%u, PendAdd=%u, PendDel=%u, ActiveNodes=%u, TotalEver=%u, Time=%lu\n",
                     ca_state, current_epoch_num, num_pending_additions, num_pending_deletions,
                     active_node_count_current_epoch, total_nodes_ever_joined, clock_seconds());
            etimer_reset(&heartbeat_timer);
        }
        if (ev == PROCESS_EVENT_CONTINUE)
        {
            if (ca_state == CA_STATE_EPOCH_0_COMPUTING)
            {
                LOG_INFO("CA: Event - Start computing Epoch 0 parameters.\n");
                compute_epoch_0_parameters();
                params_send_index = 0;
                ca_state = CA_STATE_EPOCH_0_SENDING_PARAMS;
                LOG_INFO("CA: Transitioned to CA_STATE_EPOCH_0_SENDING_PARAMS. Posting continue.\n");
                process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL); // Trigger first send
            }
            else if (ca_state == CA_STATE_EPOCH_0_SENDING_PARAMS)
            {
                if (params_send_index < total_nodes_ever_joined)
                {
                    // Find next node that needs initial params (nodes[params_send_index].active should be true)
                    if (!nodes[params_send_index].active || nodes[params_send_index].initial_params_sent)
                    {
                        params_send_index++;
                        process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL); // Skip and check next
                        continue;
                    }
                    LOG_INFO("CA: Sending Epoch 0 params to Node %u (idx %d, X=%lu, W=%lu) Zglob0=%lu\n",
                             nodes[params_send_index].node_id, params_send_index,
                             (unsigned long)nodes[params_send_index].secret_x,
                             (unsigned long)nodes[params_send_index].witness_w,
                             (unsigned long)z_global_current);

                    uint8_t payload_buf[2 + 4 + 4 + 4 + 1 + 4]; // id, X, W, N, epoch, Zglob
                    payload_buf[0] = (nodes[params_send_index].node_id >> 8) & 0xFF;
                    payload_buf[1] = nodes[params_send_index].node_id & 0xFF;
                    serialize_u32(nodes[params_send_index].secret_x, payload_buf + 2);
                    serialize_u32(nodes[params_send_index].witness_w, payload_buf + 6);
                    serialize_u32(RSA_N, payload_buf + 10);
                    payload_buf[14] = (uint8_t)current_epoch_num;
                    serialize_u32(z_global_current, payload_buf + 15);

                    // coap_endpoint_copy(&target_node_ep, &coap_empty_endpoint); // Clear previous
                    uip_ipaddr_copy(&target_node_ep.ipaddr, &nodes[params_send_index].node_ipaddr);
                    target_node_ep.port = UIP_HTONS(COAP_DEFAULT_PORT);

                    coap_init_message(request_msg, COAP_TYPE_CON, COAP_POST, 0);
                    coap_set_header_uri_path(request_msg, "auth/receive_initial_secret");
                    coap_set_payload(request_msg, payload_buf, sizeof(payload_buf));

                    params_send_index++;
                    COAP_BLOCKING_REQUEST(&target_node_ep, request_msg, send_initial_params_response_handler);
                    // Handler will post_event to continue
                }
                else
                { // All initial params sent
                    LOG_INFO("CA: All Epoch 0 parameters sent. CA Operational.\n");
                    ca_state = CA_STATE_OPERATIONAL;
                    // Timers already set, will now trigger updates if needed
                }
            }
            else if (ca_state == CA_STATE_EPOCH_UPDATING)
            {
                LOG_INFO("CA: Event - Start processing epoch update.\n");
                process_epoch_update(); // This updates current_epoch_num, z_global_current, witnesses
                params_send_index = 0;
                ca_state = CA_STATE_EPOCH_SENDING_UPDATES;
                process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
            }
            else if (ca_state == CA_STATE_EPOCH_SENDING_UPDATES)
            {
                LOG_INFO("CA: === ENTERING CA_STATE_EPOCH_SENDING_UPDATES === Epoch: %u, params_send_index: %d, total_nodes_ever: %u\n",
                         current_epoch_num, params_send_index, total_nodes_ever_joined);
                bool sent_something = false;
                while (params_send_index < total_nodes_ever_joined && !sent_something)
                {
                    node_data_t *current_node = &nodes[params_send_index];
                    LOG_INFO("CA: SendingUpdates - Checking node_id %u at index %d. Active: %d, InitialParamsSent: %d\n",
                             current_node->node_id, params_send_index, current_node->active, current_node->initial_params_sent);
                    if (!current_node->active)
                    {
                        params_send_index++; // Skip inactive nodes
                        continue;
                    }

                    // Check if this node was newly added in *this* just-processed epoch update
                    bool is_newly_added_this_epoch = false;
                    // This check is tricky. We need to know if it was in num_pending_additions *before* it was cleared.
                    // A simpler way: if initial_params_sent is false, it means it's new OR failed previous sends.
                    // For epoch > 0, a node becomes active AND needs its first set of params.
                    if (!current_node->initial_params_sent && current_node->active)
                    { // Node is active but hasn't received its first set
                        is_newly_added_this_epoch = true;
                    }

                    LOG_INFO("CA: SendingUpdates - For Node %u, is_newly_added_this_epoch = %d\n", current_node->node_id, is_newly_added_this_epoch);
                    // ... rest of the if/else ...

                    if (is_newly_added_this_epoch)
                    {
                        LOG_INFO("CA: Sending full params (newly added) to Node %u (idx %d) in Epoch %u. ZglobCur=%lu\n",
                                 current_node->node_id, params_send_index, current_epoch_num, (unsigned long)z_global_current);
                        uint8_t payload_buf[2 + 4 + 4 + 4 + 1 + 4]; // id, X, W, N, epoch, Zglob
                        payload_buf[0] = (current_node->node_id >> 8) & 0xFF;
                        payload_buf[1] = current_node->node_id & 0xFF;
                        serialize_u32(current_node->secret_x, payload_buf + 2);
                        serialize_u32(current_node->witness_w, payload_buf + 6);
                        serialize_u32(RSA_N, payload_buf + 10);
                        payload_buf[14] = (uint8_t)current_epoch_num;
                        serialize_u32(z_global_current, payload_buf + 15);

                        memset(&target_node_ep, 0, sizeof(coap_endpoint_t));
                        uip_ipaddr_copy(&target_node_ep.ipaddr, &nodes[params_send_index].node_ipaddr);
                        target_node_ep.port = UIP_HTONS(COAP_DEFAULT_PORT);
                        target_node_ep.secure = 0; // Assuming non-secure CoAP
                        coap_init_message(request_msg, COAP_TYPE_CON, COAP_POST, 0);
                        coap_set_header_uri_path(request_msg, "auth/receive_initial_secret");
                        coap_set_payload(request_msg, payload_buf, sizeof(payload_buf));

                        sent_something = true;
                        params_send_index++;
                        COAP_BLOCKING_REQUEST(&target_node_ep, request_msg, send_initial_params_response_handler);
                    }
                    else
                    { // Existing, remaining node, send C_i
                        LOG_INFO("CA: Sending witness update (C_i) to Node %u (idx %d) in Epoch %u. ZglobCur=%lu, ZglobPrev=%lu\n",
                                 current_node->node_id, params_send_index, current_epoch_num,
                                 (unsigned long)z_global_current, (unsigned long)z_global_previous_epoch);

                        uint8_t pmask_input[4 + 4]; // X_i || Z_global_previous_epoch
                        serialize_u32(current_node->secret_x, pmask_input);
                        serialize_u32(z_global_previous_epoch, pmask_input + 4);
                        uint8_t pmask_hash_full[SHA256_HASH_LEN];                               // Assuming SHA256_HASH_LEN is defined
                        compute_sha256_hash(pmask_input, sizeof(pmask_input), pmask_hash_full); // <--- CALL IS HERE
                        uint32_t k_mask_truncated = (pmask_hash_full[0] << 24) |
                                                    (pmask_hash_full[1] << 16) |
                                                    (pmask_hash_full[2] << 8) |
                                                    pmask_hash_full[3];
                        uint32_t C_i = current_node->witness_w ^ k_mask_truncated;

                        uint8_t payload_buf[2 + 4 + 4 + 1 + 4 + 4]; // id, Ci, N, epoch
                        payload_buf[0] = (current_node->node_id >> 8) & 0xFF;
                        payload_buf[1] = current_node->node_id & 0xFF;
                        serialize_u32(C_i, payload_buf + 2);
                        serialize_u32(RSA_N, payload_buf + 6);
                        payload_buf[10] = (uint8_t)current_epoch_num;
                        serialize_u32(z_global_current, payload_buf + 11);
                        serialize_u32(z_global_previous_epoch, payload_buf + 15);

                        // coap_endpoint_copy(&target_node_ep, &coap_empty_endpoint);
                        uip_ipaddr_copy(&target_node_ep.ipaddr, &current_node->node_ipaddr);
                        target_node_ep.port = UIP_HTONS(COAP_DEFAULT_PORT);
                        coap_init_message(request_msg, COAP_TYPE_CON, COAP_POST, 0);
                        coap_set_header_uri_path(request_msg, "auth/receive_witness_update");
                        coap_set_payload(request_msg, payload_buf, sizeof(payload_buf));

                        sent_something = true;
                        params_send_index++;
                        COAP_BLOCKING_REQUEST(&target_node_ep, request_msg, send_witness_update_response_handler);
                    }
                } // end while
                if (!sent_something && params_send_index >= total_nodes_ever_joined)
                { // All active nodes processed
                    LOG_INFO("CA: All Epoch %u updates sent. CA Operational.\n", current_epoch_num);
                    ca_state = CA_STATE_OPERATIONAL;
                    etimer_reset(&periodic_check_timer);
                }
                else if (!sent_something)
                { // Should not happen if logic is correct, means stuck
                    LOG_WARN("CA: Stuck in sending updates, no active node found to send to. Idx: %d\n", params_send_index);
                    ca_state = CA_STATE_OPERATIONAL; // Recover
                    update_triggered_this_cycle = false;
                    etimer_reset(&periodic_check_timer);
                }
            }
        } // End PROCESS_EVENT_CONTINUE

        if (ev == PROCESS_EVENT_TIMER)
        {
            if (data == &periodic_check_timer)
            {
                LOG_INFO("CA: Periodic check timer fired. CA State: %d, Pending Adds: %u, Pending Dels: %u\n",
                         ca_state, num_pending_additions, num_pending_deletions);
                if (ca_state == CA_STATE_OPERATIONAL && (num_pending_additions > 0 || num_pending_deletions > 0))
                {
                    LOG_INFO("CA: Periodic check triggered epoch update. Pending Add: %u, Del: %u.\n", num_pending_additions, num_pending_deletions);
                    ca_state = CA_STATE_EPOCH_UPDATING;
                    process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL); // This will start the update
                    // The timer will be reset once the CA returns to CA_STATE_OPERATIONAL AFTER the update.
                    // etimer_reset(&periodic_check_timer);
                    // update_triggered_this_cycle = true;
                }
                else if (!update_triggered_this_cycle && ca_state == CA_STATE_OPERATIONAL)
                {                                                                           // No updates pending, just reset
                    LOG_INFO("CA: Periodic check, no pending updates. Resetting timer.\n"); // Add this log
                    etimer_reset(&periodic_check_timer);
                }
                else if (update_triggered_this_cycle)
                {
                    LOG_INFO("CA: Periodic check triggered an update. Timer will be reset upon completion.\n");
                }
                else
                {
                    // If CA is busy (e.g., EPOCH_UPDATING, EPOCH_SENDING_UPDATES),
                    // the timer might fire but we shouldn't reset it here.
                    // It should be reset when the CA becomes CA_STATE_OPERATIONAL again.
                    LOG_INFO("CA: Periodic check timer fired but CA is busy in state %d. Not resetting now.\n", ca_state);
                }
            }
            else if (data == &deletion_event_timer && !deletion_of_node15_triggered)
            {
                deletion_of_node15_triggered = true; // Fire only once
                LOG_INFO("CA: Deletion timer for Node 15 fired.\n");
                int node_15_idx = find_node_idx_by_id(15);
                if (node_15_idx != -1 && nodes[node_15_idx].active)
                {
                    if (num_pending_deletions < MAX_PENDING_CHANGES)
                    {
                        pending_deletions_ids[num_pending_deletions++] = 15;
                        LOG_INFO("CA: Node 15 (idx %d) queued for deletion.\n", node_15_idx);
                        if (ca_state == CA_STATE_OPERATIONAL)
                        { // If not already updating, trigger one
                            ca_state = CA_STATE_EPOCH_UPDATING;
                            process_post(&ca_process, PROCESS_EVENT_CONTINUE, NULL);
                        }
                    }
                    else
                    {
                        LOG_WARN("CA: Deletion queue full, cannot add Node 15 for deletion now.\n");
                    }
                }
                else
                {
                    LOG_INFO("CA: Node 15 not found or not active. No deletion scheduled by timer.\n");
                }
            }
        } // End PROCESS_EVENT_TIMER
    } // End while(1)
    PROCESS_END();
}