#include "contiki.h"
#include "net/routing/routing.h"
#include "random.h"
#include "net/netstack.h"
#include "net/ipv6/uip-ds6.h"
#include "net/routing/rpl-lite/rpl.h"
#include "net/ipv6/uip-ds6-route.h" // For routing table inspection (optional)
#include "node-id.h"
#include "sys/clock.h"

/* CoAP specific includes */
#include "coap-engine.h"
#include "coap-blocking-api.h"

/* SHA256 for hashing */
#include "sha256.h"

#include "sys/log.h"
#define LOG_MODULE "Client-Node"
#define LOG_LEVEL LOG_LEVEL_INFO

/* --- [Keep all your existing DEFINES, ENUMS, STRUCTS, GLOBALS, FORWARD DECLS, RESOURCE DEFS here] --- */
/* Authentication parameters */
#define RSA_N 187 // Same as CA
#define REGISTRATION_INTERVAL (20 * CLOCK_SECOND)
#define VERIFICATION_INTERVAL (5 * CLOCK_SECOND)
#define MUTUAL_AUTH_INIT_DELAY (CLOCK_SECOND * 7) // Increased delay for stability after registration
#define MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL (CLOCK_SECOND * 10)
#define MUTUAL_AUTH_ATTEMPT_INTERVAL (CLOCK_SECOND * 20) // Interval between M1 send attempts
#define MUTUAL_AUTH_RETRY_MAX 3
#define NONCE_TIMEOUT_SECONDS (60)

/* SHA256 Digest Length */
#define SHA256_HASH_LEN 32

/* Payload Sizes for Mutual Auth */
#define M_SIZE SHA256_HASH_LEN
#define NONCE_SIZE 8
#define ID_SIZE 2
#define MSG1_PAYLOAD_SIZE (M_SIZE + NONCE_SIZE + ID_SIZE)
#define MSG2_PAYLOAD_SIZE (M_SIZE + NONCE_SIZE + ID_SIZE)
#define MSG3_ACK_MAX_PAYLOAD_SIZE 10

typedef enum
{ /* ... Same auth_state_t ... */
  AUTH_STATE_INIT,
  AUTH_STATE_DISCOVERING_CA,
  AUTH_STATE_REGISTERING,
  AUTH_STATE_WAITING_WITNESS,
  AUTH_STATE_RECEIVED_WITNESS,
  AUTH_STATE_VERIFYING,
  AUTH_STATE_VERIFIED_AND_REGISTERED,
  AUTH_STATE_MUTUAL_AUTH_IDLE,          // General idle state for mutual auth, before deciding to initiate/wait
  AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER, // Initiator finding a peer
  AUTH_STATE_MUTUAL_AUTH_INITIATE_M1,   // Initiator preparing and sending M1
  AUTH_STATE_MUTUAL_AUTH_WAIT_M2,       // Initiator waiting for M2
  AUTH_STATE_MUTUAL_AUTH_SEND_M3,       // Initiator sending M3
  AUTH_STATE_MUTUAL_AUTH_COMPLETE,
  AUTH_STATE_FAILED
} auth_state_t;

typedef struct
{ /* ... Same nonce_t ... */
    uint32_t random_value;
    uint32_t timestamp;
} nonce_t;

typedef struct
{ /* ... Same active_mutual_auth_t ... */
    uint16_t peer_node_id;
    uip_ipaddr_t peer_ipaddr;
    nonce_t my_nonce;
    nonce_t peer_nonce;
    uint8_t M1_send_retries; // Retries for the current M1 to this peer
} active_mutual_auth_t;

static auth_state_t auth_state = AUTH_STATE_INIT;
static uip_ipaddr_t ca_ipaddr;
static bool ca_discovered = false;
static coap_endpoint_t ca_endpoint;
static uint32_t my_secret_x = 0;
static uint32_t my_witness_w = 0;
static uint32_t my_computed_z = 0;
static uint16_t my_node_id = 0;
static active_mutual_auth_t current_auth_session;
static coap_endpoint_t peer_endpoint;
static uint8_t overall_mutual_auth_partner_search_retries = 0;


/* --- Forward declarations for CoAP resource handlers --- */
static void res_receive_witness_handler(coap_message_t *request, coap_message_t *response,
                                        uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void res_mutual_auth_msg1_handler(coap_message_t *request, coap_message_t *response,
                                         uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void res_mutual_auth_msg3_ack_handler(coap_message_t *request, coap_message_t *response,
                                             uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
/* --- End of Forward declarations --- */


PROCESS(client_auth_process, "Client Authentication Process");
AUTOSTART_PROCESSES(&client_auth_process);

RESOURCE(res_receive_witness, "title=\"Receive Witness\";rt=\"AuthReg\"", NULL, res_receive_witness_handler, NULL, NULL);
RESOURCE(res_mutual_auth_msg1, "title=\"Mutual Auth Message1\";rt=\"AuthMutual\"", NULL, res_mutual_auth_msg1_handler, NULL, NULL);
RESOURCE(res_mutual_auth_msg3_ack, "title=\"Mutual Auth Message3 ACK\";rt=\"AuthMutual\"", NULL, res_mutual_auth_msg3_ack_handler, NULL, NULL);
/* --- [End of kept section] --- */



/*---------------------------------------------------------------------------*/
/* Helper functions (mod_exp, generate_nonce, is_nonce_fresh, serializers, hash, xor, print_route_info) */
/* ... Keep all these helper functions as they were in the previously corrected version ... */
static uint32_t mod_exp(uint32_t base, uint32_t exp, uint32_t mod)
{
    uint32_t result = 1;
    base = base % mod;
    while (exp > 0)
    {
        if (exp % 2 == 1)
        {
            result = ((uint64_t)result * base) % mod;
        }
        exp = exp >> 1;
        base = ((uint64_t)base * base) % mod;
    }
    return result;
}
static void generate_nonce(nonce_t *nonce)
{
    nonce->random_value = random_rand();
    nonce->timestamp = clock_seconds();
}
static bool is_nonce_fresh(const nonce_t *nonce)
{
    uint32_t current_time = clock_seconds();
    if (current_time < nonce->timestamp)
        return false;
    return (current_time - nonce->timestamp) <= NONCE_TIMEOUT_SECONDS;
}
static void serialize_nonce(const nonce_t *nonce, uint8_t *buf)
{
    buf[0] = (nonce->random_value >> 24) & 0xFF;
    buf[1] = (nonce->random_value >> 16) & 0xFF;
    buf[2] = (nonce->random_value >> 8) & 0xFF;
    buf[3] = nonce->random_value & 0xFF;
    buf[4] = (nonce->timestamp >> 24) & 0xFF;
    buf[5] = (nonce->timestamp >> 16) & 0xFF;
    buf[6] = (nonce->timestamp >> 8) & 0xFF;
    buf[7] = nonce->timestamp & 0xFF;
}
static void deserialize_nonce(const uint8_t *buf, nonce_t *nonce)
{
    nonce->random_value = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
                          ((uint32_t)buf[2] << 8) | buf[3];
    nonce->timestamp = ((uint32_t)buf[4] << 24) | ((uint32_t)buf[5] << 16) |
                       ((uint32_t)buf[6] << 8) | buf[7];
}
static void compute_sha256_hash(const uint8_t *data, size_t len, uint8_t *hash_output_32bytes)
{
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, hash_output_32bytes);
}
static void xor_32_bytes(const uint8_t *a, const uint8_t *b, uint8_t *result)
{
    for (size_t i = 0; i < SHA256_HASH_LEN; i++)
    {
        result[i] = a[i] ^ b[i];
    }
}
static void serialize_z(uint32_t z_val, uint8_t *z_bytes)
{
    z_bytes[0] = (z_val >> 24) & 0xFF;
    z_bytes[1] = (z_val >> 16) & 0xFF;
    z_bytes[2] = (z_val >> 8) & 0xFF;
    z_bytes[3] = z_val & 0xFF;
}
static void print_route_info(void)
{
    uip_ds6_addr_t *my_addr = uip_ds6_get_global(ADDR_PREFERRED);
    LOG_INFO("Node %u IP: ", my_node_id);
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
        else if (NETSTACK_ROUTING.node_is_root())
        {
            LOG_INFO_(" (RPL Root)");
        }
    }
    else
    {
        LOG_INFO_(" - Not in RPL DAG yet");
    }
#endif
    LOG_INFO_("\n");
}
/*---------------------------------------------------------------------------*/
// UPDATED to select a peer based on node ID (even initiates with next odd)
static bool discover_peer_to_authenticate_with(void)
{
    uint16_t target_peer_id = 0;
    // Node 1 is CA. Nodes 2-15 are clients.
    // Even nodes (2, 4, ..., 14) will try to initiate with the next odd node (3, 5, ..., 15)
    if (my_node_id >= 2 && my_node_id <= 14 && (my_node_id % 2 == 0))
    {
        target_peer_id = my_node_id + 1;
    }
    else
    {
        // Odd nodes or nodes outside the range do not initiate in this scheme
        return false;
    }

    // Ensure target_peer_id is within a valid client range (e.g., up to 15 if you have 14 clients + 1 CA)
    if (target_peer_id > 15)
    { // Adjust 15 based on your MAX_NODES in CA if different
        LOG_WARN("Node %u: Calculated target peer %u is out of range.\n", my_node_id, target_peer_id);
        return false;
    }

    current_auth_session.peer_node_id = target_peer_id;

    // Construct peer's expected global IP based on Contiki's typical IID: fd00::02XX:00XX:00XX:00XX
    // where XX is the two-digit hex of the node_id.
    // For node_id < 16 (0x0F), the IID is simpler: 020<ID>:000<ID>:000<ID>:000<ID>
    // For node_id >= 16, it's 02<ID_HEX_BYTE1><ID_HEX_BYTE0>:... (Contiki convention)
    // We'll use the simpler version assuming node IDs are small.
    // Example for target_peer_id = 3: IID becomes 0203:0003:0003:0003
    // Example for target_peer_id = 15 (0x0F): IID becomes 020F:000F:000F:000F
    uip_ip6addr_u8(&current_auth_session.peer_ipaddr,
                   0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,               // Prefix fd00::
                   0x02, (uint8_t)target_peer_id, 0x00, (uint8_t)target_peer_id, // Simplified IID construction
                   0x00, (uint8_t)target_peer_id, 0x00, (uint8_t)target_peer_id);

    uip_ipaddr_copy(&peer_endpoint.ipaddr, &current_auth_session.peer_ipaddr);
    peer_endpoint.port = UIP_HTONS(COAP_DEFAULT_PORT);
    peer_endpoint.secure = 0;

    LOG_INFO("Node %u: Selected peer Node %u for mutual auth at ",
             my_node_id, current_auth_session.peer_node_id);
    LOG_INFO_6ADDR(&current_auth_session.peer_ipaddr);
    LOG_INFO_("\n");
    current_auth_session.M1_send_retries = 0; // Reset M1 send retries for this new peer session
    return true;
}

/*---------------------------------------------------------------------------*/
/* CoAP Resource Handlers (res_receive_witness_handler, res_mutual_auth_msg1_handler, res_mutual_auth_msg3_ack_handler) */
/* ... Keep these handlers exactly as they were in the previously corrected version ... */
static void res_receive_witness_handler(coap_message_t *request, coap_message_t *response,
                                        uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);

    LOG_INFO("Node %u: Received CoAP msg on /auth/receive_witness from ", my_node_id);
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    if (auth_state != AUTH_STATE_WAITING_WITNESS)
    {
        LOG_WARN("Node %u: Received witness in unexpected state %d\n", my_node_id, auth_state);
        response->code = SERVICE_UNAVAILABLE_5_03;
        return;
    }

    if (len != 10)
    {
        response->code = BAD_REQUEST_4_00;
        LOG_WARN("Node %u: Invalid witness payload length %d, expected 10\n", my_node_id, len);
        return;
    }

    uint16_t recv_node_id = (payload[0] << 8) | payload[1];
    uint32_t witness_w = ((uint32_t)payload[2] << 24) | ((uint32_t)payload[3] << 16) | ((uint32_t)payload[4] << 8) | payload[5];
    uint32_t recv_n = ((uint32_t)payload[6] << 24) | ((uint32_t)payload[7] << 16) | ((uint32_t)payload[8] << 8) | payload[9];

    LOG_INFO("Node %u: Parsed witness: node_id=%u, W=%lu, N=%lu\n",
             my_node_id, recv_node_id, (unsigned long)witness_w, (unsigned long)recv_n);

    if (recv_node_id == my_node_id && recv_n == RSA_N)
    {
        my_witness_w = witness_w;
        my_computed_z = mod_exp(my_witness_w, my_secret_x, RSA_N);
        LOG_INFO("Node %u: Witness W=%lu accepted. Computed my Z = %lu\n", my_node_id, (unsigned long)my_witness_w, (unsigned long)my_computed_z);
        auth_state = AUTH_STATE_RECEIVED_WITNESS;

        response->code = CHANGED_2_04;
        coap_set_payload(response, (uint8_t *)"WITNESS_OK", strlen("WITNESS_OK"));
    }
    else
    {
        response->code = BAD_REQUEST_4_00;
        coap_set_payload(response, (uint8_t *)"WITNESS_INVALID", strlen("WITNESS_INVALID"));
        LOG_WARN("Node %u: Witness validation failed (ID or N mismatch)\n", my_node_id);
        auth_state = AUTH_STATE_FAILED;
    }
}
static void res_mutual_auth_msg1_handler(coap_message_t *request, coap_message_t *response,
                                         uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);

    LOG_INFO("Node %u (Responder): Received CoAP on /auth/mutual/msg1 from ", my_node_id);
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    // Changed from MUTUAL_AUTH_READY to MUTUAL_AUTH_IDLE for responders
    if (auth_state != AUTH_STATE_MUTUAL_AUTH_IDLE)
    {
        LOG_WARN("Node %u: Received mutual auth msg1 in unexpected state %d (expected IDLE for responder)\n", my_node_id, auth_state);
        response->code = SERVICE_UNAVAILABLE_5_03;
        return;
    }
    if (my_computed_z == 0)
    {
        LOG_WARN("Node %u: Z_common not available for mutual auth.\n", my_node_id);
        response->code = INTERNAL_SERVER_ERROR_5_00;
        return;
    }

    if (len != MSG1_PAYLOAD_SIZE)
    {
        response->code = BAD_REQUEST_4_00;
        LOG_WARN("Node %u: Invalid M1 payload length %d, expected %d\n", my_node_id, len, MSG1_PAYLOAD_SIZE);
        return;
    }

    uint8_t received_M_A[M_SIZE];
    nonce_t received_nonce_A;
    uint16_t initiator_ID_A;

    int p_offset = 0;
    memcpy(received_M_A, payload + p_offset, M_SIZE);
    p_offset += M_SIZE;
    deserialize_nonce(payload + p_offset, &received_nonce_A);
    p_offset += NONCE_SIZE;
    initiator_ID_A = (payload[p_offset] << 8) | payload[p_offset + 1];

    LOG_INFO("Node %u: Parsed M1 from Node %u. Nonce_A(rand=%lu, ts=%lu)\n",
             my_node_id, initiator_ID_A, (unsigned long)received_nonce_A.random_value, (unsigned long)received_nonce_A.timestamp);

    if (!is_nonce_fresh(&received_nonce_A))
    {
        response->code = PRECONDITION_FAILED_4_12;
        LOG_WARN("Node %u: Nonce_A from Node %u is not fresh.\n", my_node_id, initiator_ID_A);
        return;
    }

    uint8_t my_z_bytes[4];
    serialize_z(my_computed_z, my_z_bytes);
    uint8_t h_my_z[SHA256_HASH_LEN];
    compute_sha256_hash(my_z_bytes, 4, h_my_z);

    uint8_t k_a_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE];
    p_offset = 0;
    memcpy(k_a_hash_input + p_offset, h_my_z, SHA256_HASH_LEN);
    p_offset += SHA256_HASH_LEN;
    k_a_hash_input[p_offset++] = (initiator_ID_A >> 8) & 0xFF;
    k_a_hash_input[p_offset++] = initiator_ID_A & 0xFF;
    k_a_hash_input[p_offset++] = (my_node_id >> 8) & 0xFF;
    k_a_hash_input[p_offset++] = my_node_id & 0xFF;
    serialize_nonce(&received_nonce_A, k_a_hash_input + p_offset);

    uint8_t expected_K_A[SHA256_HASH_LEN];
    compute_sha256_hash(k_a_hash_input, sizeof(k_a_hash_input), expected_K_A);

    uint8_t actual_K_A[SHA256_HASH_LEN];
    xor_32_bytes(received_M_A, h_my_z, actual_K_A);

    if (memcmp(actual_K_A, expected_K_A, SHA256_HASH_LEN) == 0)
    {
        LOG_INFO("Node %u: Initiator Node %u successfully authenticated to me!\n", my_node_id, initiator_ID_A);

        nonce_t my_nonce_B;
        generate_nonce(&my_nonce_B);

        uint8_t k_b_prime_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE + NONCE_SIZE];
        p_offset = 0;
        memcpy(k_b_prime_hash_input + p_offset, h_my_z, SHA256_HASH_LEN);
        p_offset += SHA256_HASH_LEN;
        k_b_prime_hash_input[p_offset++] = (my_node_id >> 8) & 0xFF;
        k_b_prime_hash_input[p_offset++] = my_node_id & 0xFF;
        k_b_prime_hash_input[p_offset++] = (initiator_ID_A >> 8) & 0xFF;
        k_b_prime_hash_input[p_offset++] = initiator_ID_A & 0xFF;
        serialize_nonce(&my_nonce_B, k_b_prime_hash_input + p_offset);
        p_offset += NONCE_SIZE;
        serialize_nonce(&received_nonce_A, k_b_prime_hash_input + p_offset);

        uint8_t K_B_prime[SHA256_HASH_LEN];
        compute_sha256_hash(k_b_prime_hash_input, sizeof(k_b_prime_hash_input), K_B_prime);

        uint8_t M_B[M_SIZE];
        xor_32_bytes(K_B_prime, h_my_z, M_B);

        uint8_t response_payload[MSG2_PAYLOAD_SIZE];
        p_offset = 0;
        memcpy(response_payload + p_offset, M_B, M_SIZE);
        p_offset += M_SIZE;
        serialize_nonce(&my_nonce_B, response_payload + p_offset);
        p_offset += NONCE_SIZE;
        response_payload[p_offset++] = (my_node_id >> 8) & 0xFF;
        response_payload[p_offset++] = my_node_id & 0xFF;

        coap_set_status_code(response, CHANGED_2_04);
        coap_set_payload(response, response_payload, sizeof(response_payload));
        LOG_INFO("Node %u: Sent M2 (auth response) to Node %u. Nonce_B(rand=%lu, ts=%lu)\n",
                 my_node_id, initiator_ID_A, (unsigned long)my_nonce_B.random_value, (unsigned long)my_nonce_B.timestamp);
    }
    else
    {
        LOG_WARN("Node %u: Initiator Node %u FAILED authentication (K_A mismatch).\n", my_node_id, initiator_ID_A);
        response->code = UNAUTHORIZED_4_01;
        coap_set_payload(response, (uint8_t *)"AUTH_A_FAIL", strlen("AUTH_A_FAIL"));
    }
}
static void res_mutual_auth_msg3_ack_handler(coap_message_t *request, coap_message_t *response,
                                             uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    LOG_INFO("Node %u (Responder): Received CoAP on /auth/mutual/msg3_ack from ", my_node_id);
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    // Allow receiving ACK if we are IDLE (meaning we sent M2) or already COMPLETE (if initiator was quick)
    if (auth_state != AUTH_STATE_MUTUAL_AUTH_IDLE && auth_state != AUTH_STATE_MUTUAL_AUTH_COMPLETE)
    {
        LOG_WARN("Node %u: Received mutual auth ACK in unexpected state %d\n", my_node_id, auth_state);
    }

    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);
    if (len > 0)
    {
        LOG_INFO("Node %u: ACK payload from initiator: %.*s\n", my_node_id, len, (char *)payload);
    }

    LOG_INFO("Node %u: Mutual authentication with peer completed successfully (I am Responder).\n", my_node_id);
    auth_state = AUTH_STATE_MUTUAL_AUTH_COMPLETE; // Responder is now complete.

    coap_set_status_code(response, CHANGED_2_04);
    coap_set_payload(response, (uint8_t *)"ACK_OF_ACK", strlen("ACK_OF_ACK"));
}

/*---------------------------------------------------------------------------*/
/* CoAP Client Callback Handlers (registration_response_handler, verification_response_handler, etc.) */
/* ... Keep these handlers exactly as they were in the previously corrected version ... */
void registration_response_handler(coap_message_t *response_from_ca)
{
    const uint8_t *payload;
    if (response_from_ca == NULL)
    {
        LOG_WARN("Node %u: CA Registration request timed out\n", my_node_id);
        auth_state = AUTH_STATE_FAILED;
        return;
    }
    LOG_INFO("Node %u: CA Registration response code %d\n", my_node_id, response_from_ca->code);
    if (response_from_ca->code == CHANGED_2_04)
    {
        int len = coap_get_payload(response_from_ca, &payload);
        LOG_INFO("Node %u: CA Registration successful. Status: %.*s. Waiting for witness.\n", my_node_id, len, (char *)payload);
        auth_state = AUTH_STATE_WAITING_WITNESS;
    }
    else
    {
        LOG_WARN("Node %u: CA Registration failed.\n", my_node_id);
        auth_state = AUTH_STATE_FAILED;
    }
}
void verification_response_handler(coap_message_t *response_from_ca)
{
    const uint8_t *payload;
    if (response_from_ca == NULL)
    {
        LOG_WARN("Node %u: CA Verification request timed out\n", my_node_id);
        auth_state = AUTH_STATE_FAILED;
        return;
    }
    LOG_INFO("Node %u: CA Verification response code %d\n", my_node_id, response_from_ca->code);
    if (response_from_ca->code == CHANGED_2_04)
    {
        int len = coap_get_payload(response_from_ca, &payload);
        if (len > 0 && strncmp((char *)payload, "VERIFIED", 8) == 0)
        {
            LOG_INFO("Node %u: CA Verification SUCCESSFUL! Result: %.*s\n", my_node_id, len, (char *)payload);
            LOG_INFO("Node %u: ========== REGISTRATION PHASE COMPLETE ==========\n", my_node_id);
            auth_state = AUTH_STATE_VERIFIED_AND_REGISTERED;
        }
        else
        {
            LOG_WARN("Node %u: CA Verification OK code, but unexpected payload: %.*s\n", my_node_id, len, (char *)payload);
            auth_state = AUTH_STATE_FAILED;
        }
    }
    else
    {
        LOG_WARN("Node %u: CA Verification failed.\n", my_node_id);
        auth_state = AUTH_STATE_FAILED;
    }
}
void mutual_auth_msg2_response_handler(coap_message_t *response_from_peer)
{
    // Expected state for initiator receiving M2
    if (auth_state != AUTH_STATE_MUTUAL_AUTH_WAIT_M2)
    {
        LOG_WARN("Node %u: Received M2 response in unexpected state %d\n", my_node_id, auth_state);
        // Could be a late response, initiator might have already timed out and reset.
        // If current_auth_session.M1_send_retries indicates a timeout occurred, just ignore.
        return;
    }

    const uint8_t *payload;
    if (response_from_peer == NULL)
    {
        LOG_WARN("Node %u (Initiator): M1 request to Node %u timed out (no M2 received).\n",
                 my_node_id, current_auth_session.peer_node_id);
        current_auth_session.M1_send_retries++;
        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER; // Go back to (re)discover or retry M1
        return;
    }

    LOG_INFO("Node %u (Initiator): Received M2 response from peer Node %u, code %d\n",
             my_node_id, current_auth_session.peer_node_id, response_from_peer->code);

    if (response_from_peer->code != CHANGED_2_04)
    {
        LOG_WARN("Node %u: Peer Node %u responded to M1 with error %d.\n",
                 my_node_id, current_auth_session.peer_node_id, response_from_peer->code);
        current_auth_session.M1_send_retries++;
        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER;
        return;
    }

    int len = coap_get_payload(response_from_peer, &payload);
    if (len != MSG2_PAYLOAD_SIZE)
    {
        LOG_WARN("Node %u: Invalid M2 payload length %d from Node %u, expected %d.\n",
                 my_node_id, len, current_auth_session.peer_node_id, MSG2_PAYLOAD_SIZE);
        current_auth_session.M1_send_retries++;
        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER;
        return;
    }

    uint8_t received_M_B[M_SIZE];
    uint16_t responder_ID_B;

    int p_offset = 0;
    memcpy(received_M_B, payload + p_offset, M_SIZE);
    p_offset += M_SIZE;
    deserialize_nonce(payload + p_offset, &current_auth_session.peer_nonce);
    p_offset += NONCE_SIZE;
    responder_ID_B = (payload[p_offset] << 8) | payload[p_offset + 1];

    LOG_INFO("Node %u: Parsed M2 from Node %u. Nonce_B(rand=%lu, ts=%lu)\n",
             my_node_id, responder_ID_B,
             (unsigned long)current_auth_session.peer_nonce.random_value,
             (unsigned long)current_auth_session.peer_nonce.timestamp);

    if (responder_ID_B != current_auth_session.peer_node_id)
    {
        LOG_WARN("Node %u: M2 is from unexpected peer %u, expected %u.\n",
                 my_node_id, responder_ID_B, current_auth_session.peer_node_id);
        current_auth_session.M1_send_retries++;            // Treat as a failed attempt with this peer
        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER; // Re-evaluate peer choice
        return;
    }
    if (!is_nonce_fresh(&current_auth_session.peer_nonce))
    {
        LOG_WARN("Node %u: Nonce_B from Node %u is not fresh.\n", my_node_id, responder_ID_B);
        current_auth_session.M1_send_retries++;
        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER;
        return;
    }

    uint8_t my_z_bytes[4];
    serialize_z(my_computed_z, my_z_bytes);
    uint8_t h_my_z[SHA256_HASH_LEN];
    compute_sha256_hash(my_z_bytes, 4, h_my_z);

    uint8_t k_b_prime_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE + NONCE_SIZE];
    p_offset = 0;
    memcpy(k_b_prime_hash_input + p_offset, h_my_z, SHA256_HASH_LEN);
    p_offset += SHA256_HASH_LEN;
    k_b_prime_hash_input[p_offset++] = (responder_ID_B >> 8) & 0xFF;
    k_b_prime_hash_input[p_offset++] = responder_ID_B & 0xFF;
    k_b_prime_hash_input[p_offset++] = (my_node_id >> 8) & 0xFF;
    k_b_prime_hash_input[p_offset++] = my_node_id & 0xFF;
    serialize_nonce(&current_auth_session.peer_nonce, k_b_prime_hash_input + p_offset);
    p_offset += NONCE_SIZE;
    serialize_nonce(&current_auth_session.my_nonce, k_b_prime_hash_input + p_offset);

    uint8_t expected_K_B_prime[SHA256_HASH_LEN];
    compute_sha256_hash(k_b_prime_hash_input, sizeof(k_b_prime_hash_input), expected_K_B_prime);

    uint8_t actual_K_B_prime[SHA256_HASH_LEN];
    xor_32_bytes(received_M_B, h_my_z, actual_K_B_prime);

    if (memcmp(actual_K_B_prime, expected_K_B_prime, SHA256_HASH_LEN) == 0)
    {
        LOG_INFO("Node %u: Responder Node %u successfully authenticated to me!\n", my_node_id, responder_ID_B);
        auth_state = AUTH_STATE_MUTUAL_AUTH_SEND_M3; // Change state
        process_poll(&client_auth_process);          // Poll to send M3 immediately
    }
    else
    {
        LOG_WARN("Node %u: Responder Node %u FAILED authentication (K_B' mismatch).\n", my_node_id, responder_ID_B);
        current_auth_session.M1_send_retries++;
        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER;
    }
}
void mutual_auth_msg3_ack_final_response_handler(coap_message_t *response_from_peer)
{
    bool success = false;
    if (auth_state != AUTH_STATE_MUTUAL_AUTH_SEND_M3 && auth_state != AUTH_STATE_MUTUAL_AUTH_COMPLETE)
    { // Could already be complete from another path
        LOG_WARN("Node %u: Received final M3 ACK CoAP response in unexpected state %d\n", my_node_id, auth_state);
    }

    if (response_from_peer == NULL)
    {
        LOG_WARN("Node %u (Initiator): Timeout waiting for CoAP ACK for our M3 sent to Node %u.\n",
                 my_node_id, current_auth_session.peer_node_id);
        // If M3's CoAP ACK times out, we might still consider the protocol "mostly" complete
        // as M2 was successful. Or retry M3? For now, proceed to complete.
        success = true; // Or false if strict M3 ACK is needed
    }
    else
    {
        LOG_INFO("Node %u (Initiator): Received CoAP ACK (code %d) for M3 sent to Node %u.\n",
                 my_node_id, response_from_peer->code, current_auth_session.peer_node_id);
        // We expect a 2.04 CHANGED from the peer's res_mutual_auth_msg3_ack_handler
        if (response_from_peer->code == CHANGED_2_04)
        {
            success = true;
        }
        else
        {
            LOG_WARN("Node %u: M3 CoAP ACK from Node %u had unexpected code %d (expected 2.04 Changed)\n",
                     my_node_id, current_auth_session.peer_node_id, response_from_peer->code);
        }
    }

    if (success)
    {
        LOG_INFO("Node %u: Mutual authentication with peer %u completed successfully (I am Initiator).\n",
                 my_node_id, current_auth_session.peer_node_id);
        auth_state = AUTH_STATE_MUTUAL_AUTH_COMPLETE;
        overall_mutual_auth_partner_search_retries = 0; // Reset overall retries on success
    }
    else
    {
        LOG_WARN("Node %u: M3 ACK process with Node %u did not fully succeed. Returning to idle.\n",
                 my_node_id, current_auth_session.peer_node_id);
        // If M3 ACK fails, maybe don't mark as fully complete, try finding a new partner later.
        auth_state = AUTH_STATE_MUTUAL_AUTH_IDLE;
        overall_mutual_auth_partner_search_retries++;
    }
}

/*---------------------------------------------------------------------------*/
PROCESS_THREAD(client_auth_process, ev, data)
{
    static struct etimer general_timer;
    static coap_message_t coap_req[1];

    PROCESS_BEGIN();

    my_node_id = node_id;
    my_secret_x = (random_rand() % 200) + 10;

    LOG_INFO("=== CLIENT NODE %u STARTING === Secret X=%lu\n", my_node_id, (unsigned long)my_secret_x);

    coap_activate_resource(&res_receive_witness, "auth/receive_witness");
    coap_activate_resource(&res_mutual_auth_msg1, "auth/mutual/msg1");
    coap_activate_resource(&res_mutual_auth_msg3_ack, "auth/mutual/msg3_ack");
    LOG_INFO("Node %u: CoAP resources activated.\n", my_node_id);

    auth_state = AUTH_STATE_DISCOVERING_CA;
    etimer_set(&general_timer, (random_rand() % (CLOCK_SECOND * 3)) + CLOCK_SECOND * 2); // Stagger initial CA discovery

    while (1)
    {
        PROCESS_WAIT_EVENT();

        if (ev == PROCESS_EVENT_TIMER && data == &general_timer)
        {
            // --- CA Registration Phase ---
            if (auth_state == AUTH_STATE_DISCOVERING_CA)
            {
                // ... same as before ...
                if (NETSTACK_ROUTING.node_is_reachable() && NETSTACK_ROUTING.get_root_ipaddr(&ca_ipaddr))
                {
                    LOG_INFO("Node %u: Discovered CA at: ", my_node_id);
                    LOG_INFO_6ADDR(&ca_ipaddr);
                    LOG_INFO_("\n");
                    uip_ipaddr_copy(&ca_endpoint.ipaddr, &ca_ipaddr);
                    ca_endpoint.port = UIP_HTONS(COAP_DEFAULT_PORT);
                    ca_discovered = true;
                    auth_state = AUTH_STATE_REGISTERING;
                    etimer_set(&general_timer, CLOCK_SECOND / 2);
                }
                else
                {
                    LOG_INFO("Node %u: Still discovering CA...\n", my_node_id);
                    print_route_info();
                    etimer_set(&general_timer, REGISTRATION_INTERVAL / 2);
                }
            }
            else if (auth_state == AUTH_STATE_REGISTERING)
            {
                // ... same as before ...
                if (ca_discovered)
                {
                    LOG_INFO("Node %u: Sending registration (X=%lu) to CA...\n", my_node_id, (unsigned long)my_secret_x);
                    uint8_t reg_payload[6];
                    reg_payload[0] = (my_node_id >> 8) & 0xFF;
                    reg_payload[1] = my_node_id & 0xFF;
                    serialize_z(my_secret_x, reg_payload + 2);

                    coap_init_message(coap_req, COAP_TYPE_CON, COAP_POST, 0);
                    coap_set_header_uri_path(coap_req, "auth/register");
                    coap_set_payload(coap_req, reg_payload, sizeof(reg_payload));
                    COAP_BLOCKING_REQUEST(&ca_endpoint, coap_req, registration_response_handler);
                    if (auth_state == AUTH_STATE_WAITING_WITNESS)
                    {
                        etimer_set(&general_timer, CLOCK_SECOND * 5);
                    }
                    else
                    {
                        etimer_set(&general_timer, REGISTRATION_INTERVAL);
                    }
                }
                else
                {
                    auth_state = AUTH_STATE_DISCOVERING_CA;
                    etimer_set(&general_timer, REGISTRATION_INTERVAL);
                }
            }
            else if (auth_state == AUTH_STATE_WAITING_WITNESS)
            {
                // ... same as before ...
                LOG_INFO("Node %u: Still waiting for witness from CA...\n", my_node_id);
                etimer_set(&general_timer, CLOCK_SECOND * 5);
            }
            else if (auth_state == AUTH_STATE_RECEIVED_WITNESS)
            {
                // ... same as before ...
                LOG_INFO("Node %u: Witness received, proceeding to CA verification...\n", my_node_id);
                auth_state = AUTH_STATE_VERIFYING;
                etimer_set(&general_timer, CLOCK_SECOND / 2);
            }
            else if (auth_state == AUTH_STATE_VERIFYING)
            {
                // ... same as before ...
                LOG_INFO("Node %u: Sending verification (my_Z=%lu) to CA...\n", my_node_id, (unsigned long)my_computed_z);
                uint8_t verify_payload[6];
                verify_payload[0] = (my_node_id >> 8) & 0xFF;
                verify_payload[1] = my_node_id & 0xFF;
                serialize_z(my_computed_z, verify_payload + 2);

                coap_init_message(coap_req, COAP_TYPE_CON, COAP_POST, 0);
                coap_set_header_uri_path(coap_req, "auth/verify");
                coap_set_payload(coap_req, verify_payload, sizeof(verify_payload));
                COAP_BLOCKING_REQUEST(&ca_endpoint, coap_req, verification_response_handler);
                if (auth_state == AUTH_STATE_VERIFIED_AND_REGISTERED)
                {
                    etimer_set(&general_timer, MUTUAL_AUTH_INIT_DELAY); // Wait before starting mutual auth phase
                }
                else
                {
                    etimer_set(&general_timer, VERIFICATION_INTERVAL);
                }
            }
            // --- Mutual Authentication Phase ---
            else if (auth_state == AUTH_STATE_VERIFIED_AND_REGISTERED)
            {
                LOG_INFO("Node %u: Registration complete. Moving to Mutual Auth Idle.\n", my_node_id);
                auth_state = AUTH_STATE_MUTUAL_AUTH_IDLE;
                overall_mutual_auth_partner_search_retries = 0; // Reset for new round of MA attempts
                // All nodes will evaluate if they should initiate or wait in the IDLE state.
                etimer_set(&general_timer, (random_rand() % (CLOCK_SECOND * 3)) + MUTUAL_AUTH_INIT_DELAY); // Stagger MA starts
            }
            else if (auth_state == AUTH_STATE_MUTUAL_AUTH_IDLE)
            {
                // Check if this node should be an initiator
                if (my_node_id >= 2 && my_node_id <= 14 && (my_node_id % 2 == 0))
                { // Even nodes initiate
                    if (overall_mutual_auth_partner_search_retries < MUTUAL_AUTH_RETRY_MAX)
                    {
                        LOG_INFO("Node %u (Initiator): Is an initiator. Moving to discover peer.\n", my_node_id);
                        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER;
                        etimer_set(&general_timer, CLOCK_SECOND / 2); // Discover quickly
                    }
                    else
                    {
                        LOG_WARN("Node %u: Max overall partner search retries reached. Idling for long.\n", my_node_id);
                        etimer_set(&general_timer, CLOCK_SECOND * 600); // Long idle
                    }
                }
                else
                { // Odd nodes are responders
                    LOG_INFO("Node %u (Responder): Is a responder. Idling and waiting for M1.\n", my_node_id);
                    etimer_set(&general_timer, CLOCK_SECOND * 600); // Long idle, CoAP server handles incoming M1
                }
            }
            else if (auth_state == AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER)
            {
                // This state is for initiators
                LOG_INFO("Node %u (Initiator): Attempting to discover/select peer.\n", my_node_id);
                if (discover_peer_to_authenticate_with())
                {
                    auth_state = AUTH_STATE_MUTUAL_AUTH_INITIATE_M1;
                    LOG_INFO("Node %u: Peer Node %u selected. Will initiate M1.\n", my_node_id, current_auth_session.peer_node_id);
                    etimer_set(&general_timer, CLOCK_SECOND / 2); // Send M1 quickly
                }
                else
                {
                    LOG_WARN("Node %u: Could not select a peer this time. Will retry discovery.\n", my_node_id);
                    overall_mutual_auth_partner_search_retries++;
                    auth_state = AUTH_STATE_MUTUAL_AUTH_IDLE; // Go back to idle to re-evaluate
                    etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL);
                }
            }
            else if (auth_state == AUTH_STATE_MUTUAL_AUTH_INITIATE_M1)
            {
                // This state is for initiators
                if (current_auth_session.M1_send_retries < MUTUAL_AUTH_RETRY_MAX)
                {
                    LOG_INFO("Node %u (Initiator): Sending M1 to Node %u (Attempt %u/%u)\n",
                             my_node_id, current_auth_session.peer_node_id,
                             current_auth_session.M1_send_retries + 1, MUTUAL_AUTH_RETRY_MAX);
                    generate_nonce(&current_auth_session.my_nonce);

                    uint8_t my_z_bytes[4];
                    serialize_z(my_computed_z, my_z_bytes);
                    uint8_t h_my_z[SHA256_HASH_LEN];
                    compute_sha256_hash(my_z_bytes, 4, h_my_z);

                    uint8_t k_a_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE];
                    int p_offset = 0;
                    memcpy(k_a_hash_input + p_offset, h_my_z, SHA256_HASH_LEN);
                    p_offset += SHA256_HASH_LEN;
                    k_a_hash_input[p_offset++] = (my_node_id >> 8) & 0xFF;
                    k_a_hash_input[p_offset++] = my_node_id & 0xFF;
                    k_a_hash_input[p_offset++] = (current_auth_session.peer_node_id >> 8) & 0xFF;
                    k_a_hash_input[p_offset++] = current_auth_session.peer_node_id & 0xFF;
                    serialize_nonce(&current_auth_session.my_nonce, k_a_hash_input + p_offset);

                    uint8_t K_A[SHA256_HASH_LEN];
                    compute_sha256_hash(k_a_hash_input, sizeof(k_a_hash_input), K_A);

                    uint8_t M_A[M_SIZE];
                    xor_32_bytes(K_A, h_my_z, M_A);

                    uint8_t m1_payload[MSG1_PAYLOAD_SIZE];
                    p_offset = 0;
                    memcpy(m1_payload + p_offset, M_A, M_SIZE);
                    p_offset += M_SIZE;
                    serialize_nonce(&current_auth_session.my_nonce, m1_payload + p_offset);
                    p_offset += NONCE_SIZE;
                    m1_payload[p_offset++] = (my_node_id >> 8) & 0xFF;
                    m1_payload[p_offset++] = my_node_id & 0xFF;

                    coap_init_message(coap_req, COAP_TYPE_CON, COAP_POST, 0);
                    coap_set_header_uri_path(coap_req, "auth/mutual/msg1");
                    coap_set_payload(coap_req, m1_payload, sizeof(m1_payload));

                    LOG_INFO("Node %u: Nonce_A(rand=%lu, ts=%lu) for M1 to Node %u\n", my_node_id,
                             (unsigned long)current_auth_session.my_nonce.random_value,
                             (unsigned long)current_auth_session.my_nonce.timestamp,
                             current_auth_session.peer_node_id);

                    auth_state = AUTH_STATE_MUTUAL_AUTH_WAIT_M2;
                    // COAP_BLOCKING_REQUEST will block this process. The handler (mutual_auth_msg2_response_handler)
                    // will be called upon response or timeout.
                    COAP_BLOCKING_REQUEST(&peer_endpoint, coap_req, mutual_auth_msg2_response_handler);

                    // After COAP_BLOCKING_REQUEST returns, check the state set by the handler
                    if (auth_state == AUTH_STATE_MUTUAL_AUTH_WAIT_M2)
                    { // M1 timed out, handler reset state
                        LOG_WARN("Node %u: M1 to Node %u appears to have timed out (still in WAIT_M2 after blocking call).\n",
                                 my_node_id, current_auth_session.peer_node_id);
                        // M1_send_retries was incremented in handler
                        if (current_auth_session.M1_send_retries < MUTUAL_AUTH_RETRY_MAX)
                        {
                            auth_state = AUTH_STATE_MUTUAL_AUTH_INITIATE_M1; // Retry M1
                            etimer_set(&general_timer, MUTUAL_AUTH_ATTEMPT_INTERVAL);
                        }
                        else
                        {
                            LOG_WARN("Node %u: Max M1 retries to Node %u reached. Returning to peer discovery.\n",
                                     my_node_id, current_auth_session.peer_node_id);
                            overall_mutual_auth_partner_search_retries++;
                            auth_state = AUTH_STATE_MUTUAL_AUTH_IDLE;
                            etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL);
                        }
                    }
                    else if (auth_state == AUTH_STATE_MUTUAL_AUTH_SEND_M3)
                    {                                                 // M2 received and OK
                        etimer_set(&general_timer, CLOCK_SECOND / 4); // Send M3 quickly via poll
                    }
                    else if (auth_state == AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER)
                    { // M2 processing failed, retry discovery
                        etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL);
                    }
                    else if (auth_state == AUTH_STATE_MUTUAL_AUTH_COMPLETE)
                    {                                                   // Should not happen here
                        etimer_set(&general_timer, CLOCK_SECOND * 600); // Long idle
                    }
                }
                else
                { // Max M1 retries for this peer reached
                    LOG_WARN("Node %u: Max M1 retries reached for current peer %u. Finding new peer.\n",
                             my_node_id, current_auth_session.peer_node_id);
                    overall_mutual_auth_partner_search_retries++;
                    auth_state = AUTH_STATE_MUTUAL_AUTH_IDLE; // Go back to idle to re-evaluate
                    etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL);
                }
            }
            else if (auth_state == AUTH_STATE_MUTUAL_AUTH_WAIT_M2)
            {
                // This state is primarily for the COAP_BLOCKING_REQUEST. If timer fires, it's an issue.
                LOG_WARN("Node %u: Unexpected timer expiry in AUTH_STATE_MUTUAL_AUTH_WAIT_M2 for peer %u.\n",
                         my_node_id, current_auth_session.peer_node_id);
                current_auth_session.M1_send_retries++;          // Count as a failed attempt for M1
                auth_state = AUTH_STATE_MUTUAL_AUTH_INITIATE_M1; // Try sending M1 again if retries allow
                etimer_set(&general_timer, MUTUAL_AUTH_ATTEMPT_INTERVAL);
            }
            else if (auth_state == AUTH_STATE_FAILED)
            {
                LOG_WARN("Node %u: Authentication process failed. Resetting to CA discovery.\n", my_node_id);
                auth_state = AUTH_STATE_DISCOVERING_CA;
                ca_discovered = false;
                my_witness_w = 0;
                my_computed_z = 0;
                etimer_set(&general_timer, REGISTRATION_INTERVAL * 2);
            }
            else if (auth_state == AUTH_STATE_MUTUAL_AUTH_COMPLETE)
            {
                LOG_INFO("Node %u: Mutual authentication is complete. Idling for a while.\n", my_node_id);
                // Potentially look for another peer after some time, or just stay complete.
                // For this example, we'll try to find another partner after a long delay.
                auth_state = AUTH_STATE_MUTUAL_AUTH_IDLE;
                overall_mutual_auth_partner_search_retries = 0;                                         // Reset for a new partner search
                etimer_set(&general_timer, CLOCK_SECOND * 120 + (random_rand() % (CLOCK_SECOND * 60))); // Long random delay
            }
        } // End of Timer Event

        if (ev == PROCESS_EVENT_POLL && auth_state == AUTH_STATE_MUTUAL_AUTH_SEND_M3)
        {
            // This is triggered by initiator after successfully verifying M2
            if (my_node_id >= 2 && my_node_id <= 14 && (my_node_id % 2 == 0))
            { // Check if initiator
                LOG_INFO("Node %u (Initiator): Sending M3 (ACK) to Node %u\n", my_node_id, current_auth_session.peer_node_id);
                static coap_message_t ack_to_peer_req[1];
                coap_init_message(ack_to_peer_req, COAP_TYPE_CON, COAP_POST, 0);
                coap_set_header_uri_path(ack_to_peer_req, "auth/mutual/msg3_ack");
                coap_set_payload(ack_to_peer_req, (uint8_t *)"M_ACK_OK", strlen("M_ACK_OK"));

                COAP_BLOCKING_REQUEST(&peer_endpoint, ack_to_peer_req, mutual_auth_msg3_ack_final_response_handler);
                // State change to _COMPLETE happens in mutual_auth_msg3_ack_final_response_handler

                // After M3 attempt, regardless of CoAP ACK outcome for M3, initiator goes to find new partner or idle.
                // The mutual_auth_msg3_ack_final_response_handler will set to COMPLETE if CoAP ACK is fine.
                // If it failed, it might have reset to IDLE.
                if (auth_state != AUTH_STATE_MUTUAL_AUTH_COMPLETE)
                {
                    LOG_WARN("Node %u: M3 ACK process with Node %u did not result in COMPLETE state. Current state: %d\n",
                             my_node_id, current_auth_session.peer_node_id, auth_state);
                    auth_state = AUTH_STATE_MUTUAL_AUTH_IDLE; // Default to idle to retry partner search
                }
                etimer_set(&general_timer, CLOCK_SECOND * 120 + (random_rand() % (CLOCK_SECOND * 60))); // Long random delay before next MA attempt
            }
        }
    } // End of while(1)
    PROCESS_END();
}