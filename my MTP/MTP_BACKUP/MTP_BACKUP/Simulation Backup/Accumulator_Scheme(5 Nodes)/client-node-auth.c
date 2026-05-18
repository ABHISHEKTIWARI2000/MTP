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
    #include "sha256.h" // Ensure this is the correct include for Contiki-NG's SHA256

    #include "sys/log.h"
    #define LOG_MODULE "Client-Node"
    #define LOG_LEVEL LOG_LEVEL_INFO

    /* Authentication parameters */
    #define RSA_N 187 // Same as CA
    #define REGISTRATION_INTERVAL (20 * CLOCK_SECOND)
    #define VERIFICATION_INTERVAL (5 * CLOCK_SECOND)
    #define MUTUAL_AUTH_INIT_DELAY (5 * CLOCK_SECOND) // Delay before initiator starts
    #define MUTUAL_AUTH_RETRY_INTERVAL (30 * CLOCK_SECOND)
    #define NEIGHBOR_DISCOVERY_INTERVAL (15 * CLOCK_SECOND) // For initiator
    #define NONCE_TIMEOUT_SECONDS (60)                      // 60 seconds for nonce freshness

    /* SHA256 Digest Length */
    #define SHA256_HASH_LEN 32 // Standard SHA-256 output length in bytes

    /* Payload Sizes for Mutual Auth */
    #define M_SIZE SHA256_HASH_LEN                            // Size of M_A, M_B (SHA256 output)
    #define NONCE_SIZE 8                                      // Size of Nonce (random_val 4B + timestamp 4B)
    #define ID_SIZE 2                                         // Size of Node ID
    #define MSG1_PAYLOAD_SIZE (M_SIZE + NONCE_SIZE + ID_SIZE) // 32 + 8 + 2 = 42 bytes
    #define MSG2_PAYLOAD_SIZE (M_SIZE + NONCE_SIZE + ID_SIZE) // 32 + 8 + 2 = 42 bytes
    #define MSG3_ACK_MAX_PAYLOAD_SIZE 10                      // For simple "ACK_OK"

    /* Client authentication state */
    typedef enum
    {
        AUTH_STATE_INIT,
        AUTH_STATE_DISCOVERING_CA,
        AUTH_STATE_REGISTERING,
        AUTH_STATE_WAITING_WITNESS,
        AUTH_STATE_RECEIVED_WITNESS,
        AUTH_STATE_VERIFYING,
        AUTH_STATE_VERIFIED_AND_REGISTERED, // Registration phase complete
        AUTH_STATE_MUTUAL_AUTH_READY,       // Node is ready for mutual auth (either as initiator or responder)
        AUTH_STATE_DISCOVERING_PEERS,       // Initiator specific
        AUTH_STATE_INITIATING_MUTUAL_AUTH,  // Initiator specific
        AUTH_STATE_WAITING_MUTUAL_RESPONSE, // Initiator waiting for Message 2
        AUTH_STATE_SENDING_MUTUAL_ACK,      // Initiator sending Message 3
        AUTH_STATE_MUTUAL_AUTH_COMPLETE,
        AUTH_STATE_FAILED
    } auth_state_t;

    /* Nonce structure */
    typedef struct
    {
        uint32_t random_value;
        uint32_t timestamp;
    } nonce_t;

    /* Data for an ongoing mutual authentication attempt (primarily for initiator) */
    typedef struct
    {
        uint16_t peer_node_id;
        uip_ipaddr_t peer_ipaddr;
        nonce_t my_nonce;   // Nonce_A if I am initiator, Nonce_B if I am responder (when I generate it)
        nonce_t peer_nonce; // Nonce_A if I am responder, Nonce_B if I am initiator (when I receive it)
    } active_mutual_auth_t;

    static auth_state_t auth_state = AUTH_STATE_INIT;
    static uip_ipaddr_t ca_ipaddr;
    static bool ca_discovered = false;
    static coap_endpoint_t ca_endpoint;

    /* Node's registration data */
    static uint32_t my_secret_x = 0;
    static uint32_t my_witness_w = 0;
    static uint32_t my_computed_z = 0; // This is Z_common once verified
    static uint16_t my_node_id = 0;

    /* Mutual authentication data */
    static active_mutual_auth_t current_auth_session; // For the node acting as initiator
    static coap_endpoint_t peer_endpoint;             // Endpoint of the peer we are talking to

    /* Forward declarations */
    static void res_receive_witness_handler(coap_message_t *request, coap_message_t *response,
                                            uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
    static void res_mutual_auth_msg1_handler(coap_message_t *request, coap_message_t *response,
                                            uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
    static void res_mutual_auth_msg3_ack_handler(coap_message_t *request, coap_message_t *response,
                                                uint8_t *buffer, uint16_t preferred_size, int32_t *offset);

    PROCESS(client_auth_process, "Client Authentication Process");
    AUTOSTART_PROCESSES(&client_auth_process);

    /* CoAP Resources */
    RESOURCE(res_receive_witness, "title=\"Receive Witness\";rt=\"AuthReg\"",
            NULL, res_receive_witness_handler, NULL, NULL); // URI: /auth/receive_witness
    RESOURCE(res_mutual_auth_msg1, "title=\"Mutual Auth Message1\";rt=\"AuthMutual\"",
            NULL, res_mutual_auth_msg1_handler, NULL, NULL); // URI: /auth/mutual/msg1
    RESOURCE(res_mutual_auth_msg3_ack, "title=\"Mutual Auth Message3 ACK\";rt=\"AuthMutual\"",
            NULL, res_mutual_auth_msg3_ack_handler, NULL, NULL); // URI: /auth/mutual/msg3_ack

    /*---------------------------------------------------------------------------*/
    /* Simple modular exponentiation */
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

    /*---------------------------------------------------------------------------*/
    /* Generate nonce with random value and timestamp */
    static void generate_nonce(nonce_t *nonce)
    {
        nonce->random_value = random_rand();
        nonce->timestamp = clock_seconds();
    }

    /*---------------------------------------------------------------------------*/
    /* Check if nonce is fresh (within timeout) */
    static bool is_nonce_fresh(const nonce_t *nonce)
    {
        uint32_t current_time = clock_seconds();
        if (current_time < nonce->timestamp)
            return false; // Clock wrapped or bad timestamp
        return (current_time - nonce->timestamp) <= NONCE_TIMEOUT_SECONDS;
    }
    /*---------------------------------------------------------------------------*/
    /* Serialize a nonce_t into a byte buffer */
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

    /*---------------------------------------------------------------------------*/
    /* Deserialize a nonce_t from a byte buffer */
    static void deserialize_nonce(const uint8_t *buf, nonce_t *nonce)
    {
        nonce->random_value = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
                            ((uint32_t)buf[2] << 8) | buf[3];
        nonce->timestamp = ((uint32_t)buf[4] << 24) | ((uint32_t)buf[5] << 16) |
                        ((uint32_t)buf[6] << 8) | buf[7];
    }

    /*---------------------------------------------------------------------------*/
    /* Compute hash H(data) using SHA256 */
    static void compute_sha256_hash(const uint8_t *data, size_t len, uint8_t *hash_output_32bytes)
    {
        sha256_ctx ctx; // Use Contiki-NG's type sha256_ctx
        sha256_init(&ctx);
        sha256_update(&ctx, data, len);
        sha256_final(&ctx, hash_output_32bytes);
    }

    /*---------------------------------------------------------------------------*/
    /* XOR two byte arrays of SHA256_HASH_LEN bytes length */
    static void xor_32_bytes(const uint8_t *a, const uint8_t *b, uint8_t *result)
    {
        for (size_t i = 0; i < SHA256_HASH_LEN; i++)
        {
            result[i] = a[i] ^ b[i];
        }
    }

    /*---------------------------------------------------------------------------*/
    /* Serialize Z (uint32_t) into a 4-byte array */
    static void serialize_z(uint32_t z_val, uint8_t *z_bytes)
    {
        z_bytes[0] = (z_val >> 24) & 0xFF;
        z_bytes[1] = (z_val >> 16) & 0xFF;
        z_bytes[2] = (z_val >> 8) & 0xFF;
        z_bytes[3] = z_val & 0xFF;
    }

    /*---------------------------------------------------------------------------*/
    /* Print current routing information */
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
        // Removed dag->instance check as it might not be in all RPL versions or needed here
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
    /* Hardcoded peer discovery for Node 2 to find Node 3 */
    static bool discover_peer_to_authenticate_with(void)
    {
        if (my_node_id == 2)
        { // Node 2 will initiate with Node 3
            current_auth_session.peer_node_id = 3;

            // Construct Node 3's expected global IP: fd00::0203:0003:0003:0003
            uip_ip6addr_u8(&current_auth_session.peer_ipaddr,                     // Corrected variable name
                        0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // Prefix fd00::
                        0x02, 0x03, 0x00, 0x03, 0x00, 0x03, 0x00, 0x03); // IID for node 3

            uip_ipaddr_copy(&peer_endpoint.ipaddr, &current_auth_session.peer_ipaddr); // Corrected
            peer_endpoint.port = UIP_HTONS(COAP_DEFAULT_PORT);
            peer_endpoint.secure = 0;

            LOG_INFO("Node %u: Selected peer for mutual auth: Node %u at ", my_node_id, current_auth_session.peer_node_id);
            LOG_INFO_6ADDR(&current_auth_session.peer_ipaddr); // Corrected
            LOG_INFO_("\n");
            return true;
        }
        return false; // Other nodes don't initiate in this example
    }

    /*---------------------------------------------------------------------------*/
    /* Witness reception handler - receives witness from CA */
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
        { // Expected: node_id(2) + witness(4) + N(4)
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

    /*---------------------------------------------------------------------------*/
    /* Responder: Handles Message 1 (M_A, Nonce_A, ID_A) from Initiator */
    static void res_mutual_auth_msg1_handler(coap_message_t *request, coap_message_t *response,
                                            uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
    {
        const uint8_t *payload;
        int len = coap_get_payload(request, &payload);

        LOG_INFO("Node %u (Responder): Received CoAP on /auth/mutual/msg1 from ", my_node_id);
        LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
        LOG_INFO_("\n");

        if (auth_state != AUTH_STATE_MUTUAL_AUTH_READY)
        {
            LOG_WARN("Node %u: Received mutual auth msg1 in unexpected state %d\n", my_node_id, auth_state);
            response->code = SERVICE_UNAVAILABLE_5_03;
            return;
        }
        if (my_computed_z == 0)
        { // Not registered or Z not computed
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
            response->code = PRECONDITION_FAILED_4_12; // Or other appropriate error
            LOG_WARN("Node %u: Nonce_A from Node %u is not fresh.\n", my_node_id, initiator_ID_A);
            return;
        }

        // --- Verify Initiator (Node A) ---
        // K_A_expected = H(H(Z_B) || ID_A || ID_B || Nonce_A)
        // Here, Z_B is my_computed_z
        uint8_t my_z_bytes[4];
        serialize_z(my_computed_z, my_z_bytes);
        uint8_t h_my_z[SHA256_HASH_LEN]; // H(Z_B)
        compute_sha256_hash(my_z_bytes, 4, h_my_z);

        uint8_t k_a_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE]; // H(Z_B) || ID_A || ID_B || Nonce_A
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

        // Recover K_A_actual = M_A ^ H(Z_B)
        uint8_t actual_K_A[SHA256_HASH_LEN];
        xor_32_bytes(received_M_A, h_my_z, actual_K_A);

        if (memcmp(actual_K_A, expected_K_A, SHA256_HASH_LEN) == 0)
        { // CRITICAL FIX: Used actual_K_A
            LOG_INFO("Node %u: Initiator Node %u successfully authenticated to me!\n", my_node_id, initiator_ID_A);

            // --- Prepare and send Message 2 (M_B, Nonce_B, ID_B) ---
            nonce_t my_nonce_B; // This node's Nonce_B
            generate_nonce(&my_nonce_B);

            // K_B_prime = H(H(Z_B) || ID_B || ID_A || Nonce_B || Nonce_A)
            uint8_t k_b_prime_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE + NONCE_SIZE];
            p_offset = 0;
            memcpy(k_b_prime_hash_input + p_offset, h_my_z, SHA256_HASH_LEN);
            p_offset += SHA256_HASH_LEN;                                 // H(Z_B)
            k_b_prime_hash_input[p_offset++] = (my_node_id >> 8) & 0xFF; // ID_B (me)
            k_b_prime_hash_input[p_offset++] = my_node_id & 0xFF;
            k_b_prime_hash_input[p_offset++] = (initiator_ID_A >> 8) & 0xFF; // ID_A (peer)
            k_b_prime_hash_input[p_offset++] = initiator_ID_A & 0xFF;
            serialize_nonce(&my_nonce_B, k_b_prime_hash_input + p_offset);
            p_offset += NONCE_SIZE;                                              // Nonce_B
            serialize_nonce(&received_nonce_A, k_b_prime_hash_input + p_offset); // Nonce_A

            uint8_t K_B_prime[SHA256_HASH_LEN]; // CRITICAL FIX: Used K_B_prime
            compute_sha256_hash(k_b_prime_hash_input, sizeof(k_b_prime_hash_input), K_B_prime);

            // M_B = K_B_prime ^ H(Z_B)
            uint8_t M_B[M_SIZE];
            xor_32_bytes(K_B_prime, h_my_z, M_B); // CRITICAL FIX: Used K_B_prime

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

    /*---------------------------------------------------------------------------*/
    /* Responder: Handles Message 3 (ACK) from Initiator */
    static void res_mutual_auth_msg3_ack_handler(coap_message_t *request, coap_message_t *response,
                                                uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
    {
        LOG_INFO("Node %u (Responder): Received CoAP on /auth/mutual/msg3_ack from ", my_node_id);
        LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
        LOG_INFO_("\n");

        if (auth_state != AUTH_STATE_MUTUAL_AUTH_READY && auth_state != AUTH_STATE_MUTUAL_AUTH_COMPLETE)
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
        auth_state = AUTH_STATE_MUTUAL_AUTH_COMPLETE;

        coap_set_status_code(response, CHANGED_2_04);
        coap_set_payload(response, (uint8_t *)"ACK_OF_ACK", strlen("ACK_OF_ACK"));
    }

    /*---------------------------------------------------------------------------*/
    /* Registration response handler */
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

    /*---------------------------------------------------------------------------*/
    /* Verification response handler */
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

    /*---------------------------------------------------------------------------*/
    /* Initiator: Handles Message 2 (M_B, Nonce_B, ID_B) from Responder */
    void mutual_auth_msg2_response_handler(coap_message_t *response_from_peer)
    {
        if (auth_state != AUTH_STATE_WAITING_MUTUAL_RESPONSE)
        {
            LOG_WARN("Node %u: Received M2 response in unexpected state %d\n", my_node_id, auth_state);
            return;
        }

        const uint8_t *payload;
        if (response_from_peer == NULL)
        {
            LOG_WARN("Node %u (Initiator): Mutual auth M1 request timed out (no M2 received).\n", my_node_id);
            auth_state = AUTH_STATE_MUTUAL_AUTH_READY;
            return;
        }

        LOG_INFO("Node %u (Initiator): Received M2 response from peer, code %d\n", my_node_id, response_from_peer->code);

        if (response_from_peer->code != CHANGED_2_04)
        {
            LOG_WARN("Node %u: Peer responded to M1 with error %d.\n", my_node_id, response_from_peer->code);
            auth_state = AUTH_STATE_MUTUAL_AUTH_READY;
            return;
        }

        int len = coap_get_payload(response_from_peer, &payload);
        if (len != MSG2_PAYLOAD_SIZE)
        {
            LOG_WARN("Node %u: Invalid M2 payload length %d, expected %d.\n", my_node_id, len, MSG2_PAYLOAD_SIZE);
            auth_state = AUTH_STATE_MUTUAL_AUTH_READY;
            return;
        }

        uint8_t received_M_B[M_SIZE];
        uint16_t responder_ID_B;

        int p_offset = 0;
        memcpy(received_M_B, payload + p_offset, M_SIZE);
        p_offset += M_SIZE;
        deserialize_nonce(payload + p_offset, &current_auth_session.peer_nonce);
        p_offset += NONCE_SIZE; // Corrected variable
        responder_ID_B = (payload[p_offset] << 8) | payload[p_offset + 1];

        LOG_INFO("Node %u: Parsed M2 from Node %u. Nonce_B(rand=%lu, ts=%lu)\n",
                my_node_id, responder_ID_B, (unsigned long)current_auth_session.peer_nonce.random_value, (unsigned long)current_auth_session.peer_nonce.timestamp);

        if (responder_ID_B != current_auth_session.peer_node_id)
        {
            LOG_WARN("Node %u: M2 is from unexpected peer %u, expected %u.\n", my_node_id, responder_ID_B, current_auth_session.peer_node_id);
            auth_state = AUTH_STATE_MUTUAL_AUTH_READY;
            return;
        }
        if (!is_nonce_fresh(&current_auth_session.peer_nonce))
        { // Corrected variable
            LOG_WARN("Node %u: Nonce_B from Node %u is not fresh.\n", my_node_id, responder_ID_B);
            auth_state = AUTH_STATE_MUTUAL_AUTH_READY;
            return;
        }

        // --- Verify Responder (Node B) ---
        // K_B_prime_expected = H(H(Z_A) || ID_B || ID_A || Nonce_B || Nonce_A)
        uint8_t my_z_bytes[4];
        serialize_z(my_computed_z, my_z_bytes);
        uint8_t h_my_z[SHA256_HASH_LEN]; // H(Z_A)
        compute_sha256_hash(my_z_bytes, 4, h_my_z);

        uint8_t k_b_prime_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE + NONCE_SIZE];
        p_offset = 0;
        memcpy(k_b_prime_hash_input + p_offset, h_my_z, SHA256_HASH_LEN);
        p_offset += SHA256_HASH_LEN;                                     // H(Z_A)
        k_b_prime_hash_input[p_offset++] = (responder_ID_B >> 8) & 0xFF; // ID_B (peer)
        k_b_prime_hash_input[p_offset++] = responder_ID_B & 0xFF;
        k_b_prime_hash_input[p_offset++] = (my_node_id >> 8) & 0xFF; // ID_A (me)
        k_b_prime_hash_input[p_offset++] = my_node_id & 0xFF;
        serialize_nonce(&current_auth_session.peer_nonce, k_b_prime_hash_input + p_offset);
        p_offset += NONCE_SIZE;                                                     // Nonce_B (received)
        serialize_nonce(&current_auth_session.my_nonce, k_b_prime_hash_input + p_offset); // Nonce_A (original Nonce_A I sent)

        uint8_t expected_K_B_prime[SHA256_HASH_LEN];
        compute_sha256_hash(k_b_prime_hash_input, sizeof(k_b_prime_hash_input), expected_K_B_prime);

        // Recover K_B_prime_actual = M_B ^ H(Z_A)
        uint8_t actual_K_B_prime[SHA256_HASH_LEN]; // CRITICAL FIX: Used actual_K_B_prime
        xor_32_bytes(received_M_B, h_my_z, actual_K_B_prime);

        if (memcmp(actual_K_B_prime, expected_K_B_prime, SHA256_HASH_LEN) == 0)
        { // CRITICAL FIX
            LOG_INFO("Node %u: Responder Node %u successfully authenticated to me!\n", my_node_id, responder_ID_B);
            auth_state = AUTH_STATE_SENDING_MUTUAL_ACK;
            process_poll(&client_auth_process);
        }
        else
        {
            LOG_WARN("Node %u: Responder Node %u FAILED authentication (K_B' mismatch).\n", my_node_id, responder_ID_B);
            auth_state = AUTH_STATE_MUTUAL_AUTH_READY;
        }
    }

    /*---------------------------------------------------------------------------*/
    /* Initiator: Handles CoAP ACK for Message 3 (our mutual auth ACK) */
    void mutual_auth_msg3_ack_final_response_handler(coap_message_t *response_from_peer)
    {
        if (auth_state != AUTH_STATE_SENDING_MUTUAL_ACK && auth_state != AUTH_STATE_MUTUAL_AUTH_COMPLETE)
        {
            LOG_WARN("Node %u: Received final ACK response in unexpected state %d\n", my_node_id, auth_state);
        }
        if (response_from_peer == NULL)
        {
            LOG_WARN("Node %u (Initiator): Timeout waiting for CoAP ACK for our M3 (mutual auth ACK).\n", my_node_id);
        }
        else
        {
            LOG_INFO("Node %u (Initiator): Received CoAP ACK (code %d) for our M3.\n", my_node_id, response_from_peer->code);
        }
        LOG_INFO("Node %u: Mutual authentication with peer %u completed successfully (I am Initiator).\n", my_node_id, current_auth_session.peer_node_id);
        auth_state = AUTH_STATE_MUTUAL_AUTH_COMPLETE;
    }

    /*---------------------------------------------------------------------------*/
    PROCESS_THREAD(client_auth_process, ev, data)
    {
        static struct etimer general_timer; // Used for various timed operations
        static coap_message_t coap_req[1];  // General CoAP request message

        PROCESS_BEGIN();

        my_node_id = node_id;
        my_secret_x = (random_rand() % 100) + 10; // Example: 10-109

        LOG_INFO("=== CLIENT NODE %u STARTING === Secret X=%lu\n", my_node_id, (unsigned long)my_secret_x);

        coap_activate_resource(&res_receive_witness, "auth/receive_witness");
        coap_activate_resource(&res_mutual_auth_msg1, "auth/mutual/msg1");
        coap_activate_resource(&res_mutual_auth_msg3_ack, "auth/mutual/msg3_ack");
        LOG_INFO("Node %u: CoAP resources activated.\n", my_node_id);

        auth_state = AUTH_STATE_DISCOVERING_CA;
        etimer_set(&general_timer, CLOCK_SECOND * 2);

        while (1)
        {
            PROCESS_WAIT_EVENT();

            if (ev == PROCESS_EVENT_TIMER && data == &general_timer)
            {
                // --- CA Registration Phase ---
                if (auth_state == AUTH_STATE_DISCOVERING_CA)
                {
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
                    LOG_INFO("Node %u: Still waiting for witness from CA...\n", my_node_id);
                    etimer_set(&general_timer, CLOCK_SECOND * 5);
                }
                else if (auth_state == AUTH_STATE_RECEIVED_WITNESS)
                {
                    LOG_INFO("Node %u: Witness received, proceeding to CA verification...\n", my_node_id);
                    auth_state = AUTH_STATE_VERIFYING;
                    etimer_set(&general_timer, CLOCK_SECOND / 2);
                }
                else if (auth_state == AUTH_STATE_VERIFYING)
                {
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
                        etimer_set(&general_timer, MUTUAL_AUTH_INIT_DELAY);
                    }
                    else
                    {
                        etimer_set(&general_timer, VERIFICATION_INTERVAL);
                    }
                }
                // --- Mutual Authentication Phase ---
                else if (auth_state == AUTH_STATE_VERIFIED_AND_REGISTERED)
                {
                    LOG_INFO("Node %u: Registration complete. Moving to Mutual Auth Ready.\n", my_node_id);
                    auth_state = AUTH_STATE_MUTUAL_AUTH_READY;
                    if (my_node_id == 2)
                    {
                        etimer_set(&general_timer, CLOCK_SECOND);
                    }
                    else
                    {
                        LOG_INFO("Node %u (Responder): Ready for mutual authentication requests.\n", my_node_id);
                        etimer_set(&general_timer, CLOCK_SECOND * 600);
                    }
                }
                else if (auth_state == AUTH_STATE_MUTUAL_AUTH_READY)
                {
                    if (my_node_id == 2)
                    {
                        LOG_INFO("Node %u (Initiator): Attempting to discover peer for mutual auth.\n", my_node_id);
                        if (discover_peer_to_authenticate_with())
                        {
                            auth_state = AUTH_STATE_INITIATING_MUTUAL_AUTH;
                            LOG_INFO("Node %u: Peer discovered. Will initiate M1.\n", my_node_id);
                            etimer_set(&general_timer, CLOCK_SECOND / 2);
                        }
                        else
                        {
                            LOG_INFO("Node %u: No peer found to initiate with yet.\n", my_node_id);
                            etimer_set(&general_timer, NEIGHBOR_DISCOVERY_INTERVAL);
                        }
                    }
                    else
                    {
                        LOG_INFO("Node %u (Responder): In MUTUAL_AUTH_READY, waiting...\n", my_node_id);
                        etimer_set(&general_timer, CLOCK_SECOND * 600);
                    }
                }
                else if (auth_state == AUTH_STATE_INITIATING_MUTUAL_AUTH)
                {
                    if (my_node_id == 2)
                    {
                        LOG_INFO("Node %u (Initiator): Sending M1 to Node %u\n", my_node_id, current_auth_session.peer_node_id);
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

                        uint8_t K_A[SHA256_HASH_LEN]; // CRITICAL FIX: Used K_A
                        compute_sha256_hash(k_a_hash_input, sizeof(k_a_hash_input), K_A);

                        uint8_t M_A[M_SIZE];
                        xor_32_bytes(K_A, h_my_z, M_A); // CRITICAL FIX: Used K_A

                        uint8_t m1_payload[MSG1_PAYLOAD_SIZE];
                        p_offset = 0;
                        memcpy(m1_payload + p_offset, M_A, M_SIZE);
                        p_offset += M_SIZE;
                        serialize_nonce(&current_auth_session.my_nonce, m1_payload + p_offset);
                        p_offset += NONCE_SIZE; // Corrected variable
                        m1_payload[p_offset++] = (my_node_id >> 8) & 0xFF;
                        m1_payload[p_offset++] = my_node_id & 0xFF;

                        coap_init_message(coap_req, COAP_TYPE_CON, COAP_POST, 0);
                        coap_set_header_uri_path(coap_req, "auth/mutual/msg1");
                        coap_set_payload(coap_req, m1_payload, sizeof(m1_payload));

                        LOG_INFO("Node %u: Nonce_A(rand=%lu, ts=%lu) for M1\n", my_node_id,
                                (unsigned long)current_auth_session.my_nonce.random_value, (unsigned long)current_auth_session.my_nonce.timestamp);

                        auth_state = AUTH_STATE_WAITING_MUTUAL_RESPONSE;
                        COAP_BLOCKING_REQUEST(&peer_endpoint, coap_req, mutual_auth_msg2_response_handler);
                        if (auth_state == AUTH_STATE_WAITING_MUTUAL_RESPONSE || auth_state == AUTH_STATE_MUTUAL_AUTH_READY)
                        {
                            LOG_WARN("Node %u: M1 to M2 sequence failed or timed out. Will retry later.\n", my_node_id);
                            auth_state = AUTH_STATE_MUTUAL_AUTH_READY;
                            etimer_set(&general_timer, MUTUAL_AUTH_RETRY_INTERVAL);
                        }
                        else if (auth_state == AUTH_STATE_SENDING_MUTUAL_ACK)
                        {
                            etimer_set(&general_timer, CLOCK_SECOND / 4);
                        }
                        else if (auth_state == AUTH_STATE_MUTUAL_AUTH_COMPLETE)
                        {
                            etimer_set(&general_timer, CLOCK_SECOND * 600);
                        }
                    }
                }
                else if (auth_state == AUTH_STATE_WAITING_MUTUAL_RESPONSE)
                {
                    LOG_WARN("Node %u: Unexpected timer expiry in AUTH_STATE_WAITING_MUTUAL_RESPONSE.\n", my_node_id);
                    auth_state = AUTH_STATE_MUTUAL_AUTH_READY;
                    etimer_set(&general_timer, MUTUAL_AUTH_RETRY_INTERVAL);
                }
                // --- Failure State ---
                else if (auth_state == AUTH_STATE_FAILED)
                {
                    LOG_WARN("Node %u: Authentication process failed. Resetting to CA discovery.\n", my_node_id);
                    auth_state = AUTH_STATE_DISCOVERING_CA;
                    ca_discovered = false;
                    my_witness_w = 0;
                    my_computed_z = 0;
                    etimer_set(&general_timer, REGISTRATION_INTERVAL * 2);
                }
                // --- Completion State ---
                else if (auth_state == AUTH_STATE_MUTUAL_AUTH_COMPLETE)
                {
                    LOG_INFO("Node %u: Mutual authentication is complete. No further actions scheduled by this timer.\n", my_node_id);
                    etimer_set(&general_timer, CLOCK_SECOND * 600);
                }
            }

            if (ev == PROCESS_EVENT_POLL && auth_state == AUTH_STATE_SENDING_MUTUAL_ACK)
            {
                if (my_node_id == 2)
                {
                    LOG_INFO("Node %u (Initiator): Sending M3 (ACK) to Node %u\n", my_node_id, current_auth_session.peer_node_id);
                    static coap_message_t ack_to_peer_req[1];
                    coap_init_message(ack_to_peer_req, COAP_TYPE_CON, COAP_POST, 0);
                    coap_set_header_uri_path(ack_to_peer_req, "auth/mutual/msg3_ack");
                    coap_set_payload(ack_to_peer_req, (uint8_t *)"M_ACK_OK", strlen("M_ACK_OK"));

                    COAP_BLOCKING_REQUEST(&peer_endpoint, ack_to_peer_req, mutual_auth_msg3_ack_final_response_handler);
                    if (auth_state != AUTH_STATE_MUTUAL_AUTH_COMPLETE)
                    {
                        LOG_WARN("Node %u: M3 ACK sending might have issues. Check final handler.\n", my_node_id);
                        auth_state = AUTH_STATE_MUTUAL_AUTH_READY;
                    }
                    etimer_set(&general_timer, CLOCK_SECOND * 600);
                }
            }
        }
        PROCESS_END();
    }