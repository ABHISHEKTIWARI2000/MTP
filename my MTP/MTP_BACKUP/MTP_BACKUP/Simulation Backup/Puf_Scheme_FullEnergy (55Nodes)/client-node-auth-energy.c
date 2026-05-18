// OUR SCHEME

#include "contiki.h"
#include "net/routing/routing.h"
#include "random.h"
#include "net/netstack.h"
#include "net/ipv6/uip-ds6.h"
#include "net/routing/rpl-lite/rpl.h"
#include "net/ipv6/uip-ds6-route.h"
#include "node-id.h"
#include "sys/clock.h"
#include "sys/rtimer.h"   // For RTIMER_NOW()
#include "sys/energest.h" // For Energest

/* CoAP specific includes */
#include "coap-engine.h"
#include "coap-blocking-api.h"

/* SHA256 for hashing */
#include "sha256.h"

#include "sys/log.h"
#define LOG_MODULE "Client-Node"
#define LOG_LEVEL LOG_LEVEL_INFO // Change to LOG_LEVEL_DBG for more CoAP details

/* --- [Keep existing DEFINES for RSA_N, Intervals, NONCE_TIMEOUT, HASH_LEN, Payload Sizes] --- */
#define RSA_N 187
#define RSA_P_CLIENT 11 // Or whatever P is on CA
#define RSA_Q_CLIENT 17 // Or whatever Q is on CA
#define PHI_N_CLIENT ((RSA_P_CLIENT - 1) * (RSA_Q_CLIENT - 1)) /

#define REGISTRATION_INTERVAL (20 * CLOCK_SECOND)
#define VERIFICATION_INTERVAL (5 * CLOCK_SECOND)
#define MUTUAL_AUTH_INIT_DELAY (CLOCK_SECOND * 1)
#define MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL (CLOCK_SECOND * 2)
#define MUTUAL_AUTH_ATTEMPT_INTERVAL (CLOCK_SECOND * 2)
#define MUTUAL_AUTH_RETRY_MAX 3
#define NONCE_TIMEOUT_SECONDS (60)
#define SHA256_HASH_LEN 32
#define M_SIZE SHA256_HASH_LEN
#define NONCE_SIZE 8
#define ID_SIZE 2
#define MSG1_PAYLOAD_SIZE (M_SIZE + NONCE_SIZE + ID_SIZE)
#define MSG2_PAYLOAD_SIZE (M_SIZE + NONCE_SIZE + ID_SIZE)
#define MSG3_ACK_MAX_PAYLOAD_SIZE 10

#define PLATFORM_VOLTAGE (3.0f)
#define PLATFORM_CURRENT_CPU (0.0018f)      // Amperes (1.8 mA)
#define PLATFORM_CURRENT_LPM (0.00002f)     // Amperes (0.02 mA / 20 uA)
#define PLATFORM_CURRENT_RADIO_TX (0.0174f) // Amperes (17.4 mA)
#define PLATFORM_CURRENT_RADIO_RX (0.0188f) // Amperes (18.8 mA)

// Critical: RTIMER_ARCH_SECOND is usually the most accurate for Energest ticks.
// If not defined by your platform, RTIMER_SECOND is often the fallback.
// Ensure this reflects the actual frequency of your Rtimer.

#define APUF_STAGES 64          // K, number of stages in the APUF path (Paper Listing 1)
#define L_RAW_RESPONSE_BITS 256 // L, size of the raw PUF response string R_i (Paper Listing 3)
#define L_RAW_RESPONSE_BYTES (L_RAW_RESPONSE_BITS / 8)
// X_I_SECRET_BYTES will be SHA256_HASH_LEN because paper says x_i = H(R_i)
#define MASTER_CHALLENGE_LEN_BYTES (APUF_STAGES / 8) // Assuming a K-bit master challenge C_i

#ifndef RTIMER_ARCH_SECOND
#warning "RTIMER_ARCH_SECOND not defined, using RTIMER_SECOND as fallback for Energest ticks. Verify!"
#define RTIMER_ARCH_SECOND RTIMER_SECOND
#endif

// Define these based on RTIMER_ARCH_SECOND for consistency.
#define MY_ENERGEST_CPU_LPM_TICKS_PER_SECOND ((float)RTIMER_ARCH_SECOND)
#define MY_ENERGEST_RADIO_TICKS_PER_SECOND ((float)RTIMER_ARCH_SECOND)

#define MAX_CLIENT_NODE_ID 55 // Assuming client nodes are 2 through 55
#define MIN_CLIENT_NODE_ID 2
/* UPDATED Client authentication state */
typedef enum
{
    AUTH_STATE_INIT,
    AUTH_STATE_DISCOVERING_CA,
    AUTH_STATE_REGISTERING,
    AUTH_STATE_WAITING_WITNESS,
    AUTH_STATE_RECEIVED_WITNESS,
    AUTH_STATE_VERIFYING,
    AUTH_STATE_VERIFIED_AND_REGISTERED,
    AUTH_STATE_MUTUAL_AUTH_IDLE,
    AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER,
    AUTH_STATE_MUTUAL_AUTH_INITIATE_M1,
    AUTH_STATE_MUTUAL_AUTH_WAIT_M2,
    AUTH_STATE_MUTUAL_AUTH_SEND_M3,
    AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED, // New state: MA done, now idle
    AUTH_STATE_FAILED
} auth_state_t;

/* --- [Keep nonce_t struct] --- */
typedef struct
{
    uint32_t random_value;
    uint32_t timestamp;
} nonce_t;

// /* UPDATED active_mutual_auth_t struct for energy/CPU measurement start times */
typedef struct
{
    uint16_t peer_node_id;
    uip_ipaddr_t peer_ipaddr;
    nonce_t my_nonce;
    nonce_t peer_nonce;
    uint8_t M1_send_retries;
    // rtimer_clock_t auth_phase_start_rtimer; // For CPU ticks
    // uint32_t energest_cpu_start;            // For Energest CPU
    // uint32_t energest_lpm_start;
    // uint32_t energest_transmit_start;
    // uint32_t energest_listen_start;
} active_mutual_auth_t;

static rtimer_clock_t s2_auth_phase_start_rtimer_val;
static uint32_t s2_energest_cpu_start_val;
static uint32_t s2_energest_lpm_start_val;
static uint32_t s2_energest_transmit_start_val;
static uint32_t s2_energest_listen_start_val;
static uint8_t s2_auth_measurement_active = 0;

static rtimer_clock_t fs_scheme_start_rtimer_val;
static uint32_t fs_energest_cpu_start_val;
static uint32_t fs_energest_lpm_start_val;
static uint32_t fs_energest_transmit_start_val;
static uint32_t fs_energest_listen_start_val;
static uint8_t fs_measurement_active = 0;

static uint8_t proposed_scheme_one_cycle_done = 0;

static auth_state_t auth_state = AUTH_STATE_INIT;
/* --- [Keep other static globals: ca_ipaddr, ..., peer_endpoint] --- */
static uip_ipaddr_t ca_ipaddr;
static bool ca_discovered = false;
static coap_endpoint_t ca_endpoint;
// static uint32_t my_secret_x = 0;
static uint32_t my_witness_w = 0;
static uint32_t my_computed_z = 0;
static uint16_t my_node_id = 0;
static active_mutual_auth_t current_auth_session;
static coap_endpoint_t peer_endpoint;
static uint8_t overall_mutual_auth_partner_search_retries = 0;

static int32_t node_puf_weights[APUF_STAGES];                       // Per-node unique PUF weights
static uint8_t my_master_puf_challenge[MASTER_CHALLENGE_LEN_BYTES]; // Node's stored master PUF challenge C_i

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

/* --- [Keep CoAP RESOURCE definitions] --- */
/* CoAP Resources */
// Assuming these handlers are for POST requests.
// The order of handlers in the macro is: GET, POST, PUT, DELETE
RESOURCE(res_receive_witness,
         "title=\"Receive Witness\";rt=\"AuthReg\"",
         NULL,                        // GET handler
         res_receive_witness_handler, // POST handler
         NULL,                        // PUT handler
         NULL                         // DELETE handler
);

RESOURCE(res_mutual_auth_msg1,
         "title=\"Mutual Auth Message1\";rt=\"AuthMutual\"",
         NULL,                         // GET
         res_mutual_auth_msg1_handler, // POST
         NULL,                         // PUT
         NULL                          // DELETE
);

RESOURCE(res_mutual_auth_msg3_ack,
         "title=\"Mutual Auth Message3 ACK\";rt=\"AuthMutual\"",
         NULL,                             // GET
         res_mutual_auth_msg3_ack_handler, // POST
         NULL,                             // PUT
         NULL                              // DELETE
);
/*---------------------------------------------------------------------------*/
/* Helper function to start measurements */
static void start_auth_measurements(void) // Renamed
{
    if (s2_auth_measurement_active)
    {
        LOG_WARN("Scheme2: Auth measurement already active. Not restarting.\n");
        return;
    }
    LOG_INFO("Scheme2: MA Phase Measurement START (Node %u, Peer %u)\n",
             my_node_id, current_auth_session.peer_node_id); // Assuming these vars exist
    energest_flush();
    s2_auth_phase_start_rtimer_val = RTIMER_NOW();
    s2_energest_cpu_start_val = energest_type_time(ENERGEST_TYPE_CPU);
    s2_energest_lpm_start_val = energest_type_time(ENERGEST_TYPE_LPM);
    s2_energest_transmit_start_val = energest_type_time(ENERGEST_TYPE_TRANSMIT);
    s2_energest_listen_start_val = energest_type_time(ENERGEST_TYPE_LISTEN);
    s2_auth_measurement_active = 1;
}

static void start_full_scheme_measurements(void)
{
    if (fs_measurement_active)
    {
        LOG_WARN("FullScheme: Measurement already active. Not restarting.\n");
        return;
    }
    LOG_INFO("FullScheme: OVERALL SCHEME MEASUREMENT START (Node %u)\n", my_node_id);
    energest_flush(); // Update energest counters before reading
    fs_scheme_start_rtimer_val = RTIMER_NOW();
    fs_energest_cpu_start_val = energest_type_time(ENERGEST_TYPE_CPU);
    fs_energest_lpm_start_val = energest_type_time(ENERGEST_TYPE_LPM);
    fs_energest_transmit_start_val = energest_type_time(ENERGEST_TYPE_TRANSMIT);
    fs_energest_listen_start_val = energest_type_time(ENERGEST_TYPE_LISTEN);
    fs_measurement_active = 1;
}
/*---------------------------------------------------------------------------*/
/* Helper function to stop and print measurements */
static void stop_and_print_auth_measurements(const char *role_label) // Renamed
{
    if (!s2_auth_measurement_active)
    {
        LOG_WARN("Scheme2: Auth measurement was not active. Cannot stop.\n");
        return;
    }

    rtimer_clock_t auth_phase_end_rtimer = RTIMER_NOW();
    energest_flush();

    rtimer_clock_t rtimer_duration_ticks = auth_phase_end_rtimer - s2_auth_phase_start_rtimer_val;
    uint32_t cpu_duration_ticks = energest_type_time(ENERGEST_TYPE_CPU) - s2_energest_cpu_start_val;
    uint32_t lpm_duration_ticks = energest_type_time(ENERGEST_TYPE_LPM) - s2_energest_lpm_start_val;
    uint32_t transmit_duration_ticks = energest_type_time(ENERGEST_TYPE_TRANSMIT) - s2_energest_transmit_start_val;
    uint32_t listen_duration_ticks = energest_type_time(ENERGEST_TYPE_LISTEN) - s2_energest_listen_start_val;

    float time_cpu_sec = (float)cpu_duration_ticks / MY_ENERGEST_CPU_LPM_TICKS_PER_SECOND;
    float time_lpm_sec = (float)lpm_duration_ticks / MY_ENERGEST_CPU_LPM_TICKS_PER_SECOND;
    float time_transmit_sec = (float)transmit_duration_ticks / MY_ENERGEST_RADIO_TICKS_PER_SECOND;
    float time_listen_sec = (float)listen_duration_ticks / MY_ENERGEST_RADIO_TICKS_PER_SECOND;

    double energy_cpu_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_CPU * time_cpu_sec;
    double energy_lpm_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_LPM * time_lpm_sec;
    double energy_transmit_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_RADIO_TX * time_transmit_sec;
    double energy_listen_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_RADIO_RX * time_listen_sec;
    double total_energy_J = energy_cpu_J + energy_lpm_J + energy_transmit_J + energy_listen_J;

    char buf[64]; // For float to string conversion

    LOG_INFO("----------------------------------------------------------\n");
    LOG_INFO("Scheme2 MUTUAL AUTHENTICATION PHASE - ENERGY METRICS\n");
    LOG_INFO("Role: %s, Node ID: %u, Peer ID: %u\n",
             role_label, my_node_id, current_auth_session.peer_node_id);
    LOG_INFO("----------------------------------------------------------\n");
    LOG_INFO("  Total MA Phase Duration (RTimer): %lu ticks (~%lu us)\n",
             (unsigned long)rtimer_duration_ticks,
             (unsigned long)((uint64_t)rtimer_duration_ticks * 1000000 / RTIMER_ARCH_SECOND));

    LOG_INFO("  Time CPU: %lu ms, LPM: %lu ms, TX: %lu ms, RX: %lu ms\n",
             (unsigned long)(time_cpu_sec * 1000.0f),
             (unsigned long)(time_lpm_sec * 1000.0f),
             (unsigned long)(time_transmit_sec * 1000.0f),
             (unsigned long)(time_listen_sec * 1000.0f));

    snprintf(buf, sizeof(buf), "%.3f", energy_cpu_J * 1000.0);
    LOG_INFO("  Energy CPU: %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_lpm_J * 1000.0);
    LOG_INFO("  Energy LPM: %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_transmit_J * 1000.0);
    LOG_INFO("  Energy TX:  %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_listen_J * 1000.0);
    LOG_INFO("  Energy RX:  %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", total_energy_J * 1000.0);
    LOG_INFO("  Mutual Total Energy Consumed: %s mJ\n", buf);
    LOG_INFO("----------------------------------------------------------\n");

    s2_auth_measurement_active = 0;
}

/*---------------------------------------------------------------------------*/
/* Helper function to stop and print measurements for the full scheme */
static void stop_and_print_full_scheme_measurements(const char *reason_for_stop)
{
    if (!fs_measurement_active)
    {
        LOG_WARN("FullScheme: Measurement was not active. Cannot stop.\n");
        return;
    }

    rtimer_clock_t scheme_end_rtimer = RTIMER_NOW();
    energest_flush(); // Update energest counters before reading

    rtimer_clock_t rtimer_duration_ticks = scheme_end_rtimer - fs_scheme_start_rtimer_val;
    uint32_t cpu_duration_ticks = energest_type_time(ENERGEST_TYPE_CPU) - fs_energest_cpu_start_val;
    uint32_t lpm_duration_ticks = energest_type_time(ENERGEST_TYPE_LPM) - fs_energest_lpm_start_val;
    uint32_t transmit_duration_ticks = energest_type_time(ENERGEST_TYPE_TRANSMIT) - fs_energest_transmit_start_val;
    uint32_t listen_duration_ticks = energest_type_time(ENERGEST_TYPE_LISTEN) - fs_energest_listen_start_val;

    // Convert durations from ticks to seconds
    float time_cpu_sec = (float)cpu_duration_ticks / MY_ENERGEST_CPU_LPM_TICKS_PER_SECOND;
    float time_lpm_sec = (float)lpm_duration_ticks / MY_ENERGEST_CPU_LPM_TICKS_PER_SECOND;
    float time_transmit_sec = (float)transmit_duration_ticks / MY_ENERGEST_RADIO_TICKS_PER_SECOND;
    float time_listen_sec = (float)listen_duration_ticks / MY_ENERGEST_RADIO_TICKS_PER_SECOND;

    // Calculate energy consumption for each state
    double energy_cpu_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_CPU * time_cpu_sec;
    double energy_lpm_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_LPM * time_lpm_sec;
    double energy_transmit_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_RADIO_TX * time_transmit_sec;
    double energy_listen_J = PLATFORM_VOLTAGE * PLATFORM_CURRENT_RADIO_RX * time_listen_sec;
    double total_energy_J = energy_cpu_J + energy_lpm_J + energy_transmit_J + energy_listen_J;

    char buf[64]; // Buffer for float to string conversion

    LOG_INFO("----------------------------------------------------------\n");
    LOG_INFO("FULL SCHEME (Registration + MA) - ENERGY METRICS\n");
    LOG_INFO("Node ID: %u, Stopped because: %s\n", my_node_id, reason_for_stop);
    LOG_INFO("----------------------------------------------------------\n");
    LOG_INFO("  Total Scheme Duration (RTimer): %lu ticks (~%lu us)\n",
             (unsigned long)rtimer_duration_ticks,
             (unsigned long)((uint64_t)rtimer_duration_ticks * 1000000 / RTIMER_ARCH_SECOND));

    LOG_INFO("  Time CPU: %lu ms, LPM: %lu ms, TX: %lu ms, RX: %lu ms\n",
             (unsigned long)(time_cpu_sec * 1000.0f),
             (unsigned long)(time_lpm_sec * 1000.0f),
             (unsigned long)(time_transmit_sec * 1000.0f),
             (unsigned long)(time_listen_sec * 1000.0f));

    snprintf(buf, sizeof(buf), "%.3f", energy_cpu_J * 1000.0);
    LOG_INFO("  Energy CPU: %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_lpm_J * 1000.0);
    LOG_INFO("  Energy LPM: %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_transmit_J * 1000.0);
    LOG_INFO("  Energy TX:  %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", energy_listen_J * 1000.0);
    LOG_INFO("  Energy RX:  %s mJ\n", buf);
    snprintf(buf, sizeof(buf), "%.3f", total_energy_J * 1000.0);
    LOG_INFO("  Full Total Energy Consumed: %s mJ\n", buf);
    LOG_INFO("----------------------------------------------------------\n");

    fs_measurement_active = 0; // Mark measurement as stopped
}

/*---------------------------------------------------------------------------*/
/* Helper functions (mod_exp, generate_nonce, is_nonce_fresh, serializers, hash, xor, print_route_info) */
/* ... Keep all these helper functions as they were ... */
static uint32_t mod_exp(uint32_t base, uint32_t exp, uint32_t mod)
{ /* ... Same ... */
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
{ /* ... Same ... */
    nonce->random_value = random_rand();
    nonce->timestamp = clock_seconds();
}
static bool is_nonce_fresh(const nonce_t *nonce)
{ /* ... Same ... */
    uint32_t current_time = clock_seconds();
    if (current_time < nonce->timestamp)
        return false;
    return (current_time - nonce->timestamp) <= NONCE_TIMEOUT_SECONDS;
}
static void serialize_nonce(const nonce_t *nonce, uint8_t *buf)
{ /* ... Same ... */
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
{ /* ... Same ... */
    nonce->random_value = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
                          ((uint32_t)buf[2] << 8) | buf[3];
    nonce->timestamp = ((uint32_t)buf[4] << 24) | ((uint32_t)buf[5] << 16) |
                       ((uint32_t)buf[6] << 8) | buf[7];
}
static void compute_sha256_hash(const uint8_t *data, size_t len, uint8_t *hash_output_32bytes)
{ /* ... Same ... */
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, hash_output_32bytes);
}
static void xor_32_bytes(const uint8_t *a, const uint8_t *b, uint8_t *result)
{ /* ... Same ... */
    for (size_t i = 0; i < SHA256_HASH_LEN; i++)
    {
        result[i] = a[i] ^ b[i];
    }
}
static void serialize_z(uint32_t z_val, uint8_t *z_bytes)
{ /* ... Same ... */
    z_bytes[0] = (z_val >> 24) & 0xFF;
    z_bytes[1] = (z_val >> 16) & 0xFF;
    z_bytes[2] = (z_val >> 8) & 0xFF;
    z_bytes[3] = z_val & 0xFF;
}
static void print_route_info(void)
{ /* ... Same ... */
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

static void init_apuf_simulation(uint16_t node_id_seed)
{
    // In Contiki, random_init seeds srand with MAC address related value or node_id.
    // If you need more control or ensure it's seeded by node_id specifically:
    // random_init(node_id_seed); // Or use the existing random_rand() if already well-seeded.

    LOG_INFO("Node %u: Initializing APUF weights (APUF_STAGES=%d)\n", my_node_id, APUF_STAGES);
    for (int k = 0; k < APUF_STAGES; k++)
    {
        // Generate weights e.g., in [-5, 5] as per paper
        node_puf_weights[k] = (random_rand() % 11) - 5;
    }
}

static uint8_t get_apuf_response_bit(const uint8_t *sub_challenge_K_bits)
{
    int32_t delay_sum = 0;
    // Assuming sub_challenge_K_bits is a byte array representing K bits.
    // We need to extract individual bits for each stage.
    for (int k = 0; k < APUF_STAGES; k++)
    {
        // Get the k-th bit from sub_challenge_K_bits
        // (sub_challenge_K_bits[k/8] >> (7 - (k%8))) & 1; // For MSB first in byte
        uint8_t challenge_bit_k = (sub_challenge_K_bits[k / 8] >> (k % 8)) & 1; // For LSB first in byte (adjust if needed)

        // Paper: "If challenge bit is 1, add weight; if 0, subtract weight."
        // This is slightly ambiguous. A common model:
        // delay_sum += challenge_bit_k ? node_puf_weights[k] : -node_puf_weights[k];
        // OR, if challenge bit selects one of two paths, and weights define difference:
        // If sub_challenge_K_bits[k] refers to the k-th bit directly (0 or 1)
        if (challenge_bit_k == 1)
        { // Path A
            delay_sum += node_puf_weights[k];
        }
        else
        {                                     // Path B
            delay_sum -= node_puf_weights[k]; // Or some other transformation
        }
        // The paper's Listing 2 seems simpler:
        // delay_sum += (sub_challenge_K_bits[k] == 1) ? node_puf_weights[k] : (-node_puf_weights[k]);
        // Let's stick to the paper's Listing 2 logic carefully:
        // It implies sub_challenge_K_bits[k] is the k-th challenge bit (0 or 1).
        // And `node_puf_weights[k]` is the weight for that stage.
        // We need to ensure sub_challenge_K_bits is correctly formatted as K distinct bits.
    }
    // The Listing 2 in paper directly uses:
    // delay_sum += (sub_challenge_K_bits[k] == 1) ? node_puf_weights[k] : (-node_puf_weights[k]);
    // This implies sub_challenge_K_bits is an array of K bits (0 or 1 values), not bytes.
    // For our implementation where sub_challenge_K_bits is likely byte array:
    for (int k = 0; k < APUF_STAGES; k++)
    {
        uint8_t c_k = (sub_challenge_K_bits[k / 8] >> (k % 8)) & 1; // LSB first bit access
        delay_sum += (c_k == 1) ? node_puf_weights[k] : (-node_puf_weights[k]);
    }

    return (delay_sum >= 0) ? 1 : 0; // Output bit determined by sign of sum
}

static void regenerate_secret_x_i(
    const uint8_t *stored_master_challenge_C_i, // K-bit master challenge
    int master_challenge_len_k_bits,            // Length of C_i in bits (e.g., APUF_STAGES)
    uint8_t *output_secret_x_i_buffer           // Buffer for final SHA-256 hash (x_i)
)
{
    uint8_t raw_response_R_i_bits[L_RAW_RESPONSE_BITS];
    uint8_t raw_response_R_i_bytes[L_RAW_RESPONSE_BYTES];
    uint8_t current_sub_challenge_K_bits[APUF_STAGES / 8]; // K-bit sub-challenge (K = APUF_STAGES)

    // Ensure master_challenge_len_k_bits is APUF_STAGES
    if (master_challenge_len_k_bits != APUF_STAGES)
    {
        LOG_ERR("Master challenge length (%d bits) must match APUF_STAGES (%d)\n",
                master_challenge_len_k_bits, APUF_STAGES);
        return; // Or handle error appropriately
    }

    for (int j = 0; j < L_RAW_RESPONSE_BITS; j++)
    {
        // Step 1: Deterministically derive the j-th K-bit sub-challenge
        // from stored_master_challenge_C_i and j.
        // Paper's example: XOR bytes of C_i with j to form the sub-challenge bytes.
        // C_i is APUF_STAGES bits long. current_sub_challenge_K_bits is APUF_STAGES/8 bytes.
        for (int k_byte = 0; k_byte < (APUF_STAGES / 8); ++k_byte)
        {
            // The paper example: current_sub_challenge[k_byte] = stored_master_challenge_C_i[k_byte % master_challenge_len_bytes] ^ (uint8_t)(j);
            // This implies master_challenge_C_i is byte array.
            // And master_challenge_len_bytes is its length.
            // Let's assume stored_master_challenge_C_i is APUF_STAGES/8 bytes long.
            current_sub_challenge_K_bits[k_byte] =
                stored_master_challenge_C_i[k_byte] ^ (uint8_t)(j); // Simple derivation for simulation
        }
        // (Ensure current_sub_challenge is correctly formatted as K bits for get_apuf_response_bit)
        // get_apuf_response_bit expects a byte array where each bit is a challenge bit.
        // The current_sub_challenge_K_bits is already a byte array that will be interpreted bit by bit.

        raw_response_R_i_bits[j] = get_apuf_response_bit(current_sub_challenge_K_bits);
    }

    // Step 2: Pack the L_RAW_RESPONSE_BITS into a byte array raw_response_R_i_bytes
    memset(raw_response_R_i_bytes, 0, L_RAW_RESPONSE_BYTES);
    for (int i_byte = 0; i_byte < L_RAW_RESPONSE_BYTES; ++i_byte)
    {
        for (int i_bit = 0; i_bit < 8; ++i_bit)
        {
            if (raw_response_R_i_bits[i_byte * 8 + i_bit] == 1)
            {
                // Paper Listing 3 uses MSB first: (1 << (7 - i_bit))
                // Let's be consistent: if get_apuf_response_bit uses LSB first for challenge,
                // we can use LSB first for packing too, or stick to MSB.
                // Sticking to paper's MSB first for packing R_i:
                raw_response_R_i_bytes[i_byte] |= (1 << (7 - i_bit));
            }
        }
    }

    // Step 3: Hash the L-bit raw response R_i to get the final x_i.
    // Paper: "x_i is typically H(PUF_i(C_i))" which means H(R_i)
    compute_sha256_hash(raw_response_R_i_bytes, L_RAW_RESPONSE_BYTES, output_secret_x_i_buffer);
    // The paper's memcpy was a placeholder. We use our actual hash function.
}

static uint32_t derive_exponent_from_puf_hash(const uint8_t *puf_hash_buffer)
{
    // puf_hash_buffer is SHA256_HASH_LEN (32 bytes) long.
    // We need to convert some part of it to a uint32_t and then make it suitable for PHI_N.
    uint32_t temp_val;

    // Take the first 4 bytes of the hash as a uint32_t (ensure network byte order if it mattered, but it's local)
    temp_val = ((uint32_t)puf_hash_buffer[0] << 24) |
               ((uint32_t)puf_hash_buffer[1] << 16) |
               ((uint32_t)puf_hash_buffer[2] << 8) |
               ((uint32_t)puf_hash_buffer[3]);

    // Ensure the exponent is in [1, PHI_N-1]
    // PHI_N is ((RSA_P - 1) * (RSA_Q - 1)) // 160
    uint32_t exponent = (temp_val % (PHI_N_CLIENT - 1)) + 1;
    return exponent;
}

/*---------------------------------------------------------------------------*/
/* discover_peer_to_authenticate_with: Remains the same, selects one peer. */
static bool discover_peer_to_authenticate_with(void)
{
    uint16_t target_peer_id = 0;

    // Even nodes initiate with the next odd node
    if (my_node_id >= MIN_CLIENT_NODE_ID && my_node_id < MAX_CLIENT_NODE_ID && (my_node_id % 2 == 0))
    {
        target_peer_id = my_node_id + 1;
        // Ensure the target is also a valid client node
        if (target_peer_id > MAX_CLIENT_NODE_ID)
        {
            LOG_WARN("Node %u: Calculated target peer %u is out of client range.\n", my_node_id, target_peer_id);
            return false;
        }
    }
    else
    {
        // Odd nodes or nodes outside the initiating range (e.g. node 55 cannot initiate with 56 if 56 doesn't exist)
        return false;
    }

    current_auth_session.peer_node_id = target_peer_id;

    uint8_t iid_field1 = 0x02;
    uint8_t iid_field2 = (uint8_t)target_peer_id; // For IDs < 256, this works for the first byte part

    uip_ip6addr_u8(&current_auth_session.peer_ipaddr,
                   0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Prefix fd00::
                   iid_field1, iid_field2, 0x00, iid_field2,       // Example: fd00::02<id>:00<id>:00<id>:00<id>
                   0x00, iid_field2, 0x00, iid_field2);

    uip_ipaddr_copy(&peer_endpoint.ipaddr, &current_auth_session.peer_ipaddr);
    peer_endpoint.port = UIP_HTONS(COAP_DEFAULT_PORT);
    peer_endpoint.secure = 0;

    LOG_INFO("Node %u: Selected peer Node %u for mutual auth at ",
             my_node_id, current_auth_session.peer_node_id);
    LOG_INFO_6ADDR(&current_auth_session.peer_ipaddr);
    LOG_INFO_("\n");
    current_auth_session.M1_send_retries = 0;
    return true;
}

// static bool discover_peer_to_authenticate_with(void)
// {
//     uint16_t potential_peers[MAX_CLIENT_NODE_ID - MIN_CLIENT_NODE_ID]; // Max possible other clients
//     int num_potential_peers = 0;

//     // Populate list of potential peers (all other valid client nodes)
//     for (uint16_t id = MIN_CLIENT_NODE_ID; id <= MAX_CLIENT_NODE_ID; ++id)
//     {
//         if (id == my_node_id)
//         {
//             continue; // Don't select self
//         }
//         // Optional: Add further filtering here if you have a list of known bad/offline nodes
//         // or nodes you've recently authenticated with.
//         if (num_potential_peers < (MAX_CLIENT_NODE_ID - MIN_CLIENT_NODE_ID))
//         {
//             potential_peers[num_potential_peers++] = id;
//         }
//         else
//         {
//             break; // Should not happen if array is sized correctly
//         }
//     }

//     if (num_potential_peers == 0)
//     {
//         LOG_WARN("Node %u: No potential peers found to authenticate with.\n", my_node_id);
//         return false;
//     }

//     // Select a random peer from the list
//     uint16_t random_index = random_rand() % num_potential_peers;
//     uint16_t target_peer_id = potential_peers[random_index];

//     current_auth_session.peer_node_id = target_peer_id;

//     // Construct peer's IP address (same logic as before, using target_peer_id)
//     uint8_t iid_field1 = 0x02;
//     uint8_t iid_field2 = (uint8_t)target_peer_id;
//     uip_ip6addr_u8(&current_auth_session.peer_ipaddr,
//                    0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
//                    iid_field1, iid_field2, 0x00, iid_field2,
//                    0x00, iid_field2, 0x00, iid_field2);

//     uip_ipaddr_copy(&peer_endpoint.ipaddr, &current_auth_session.peer_ipaddr);
//     peer_endpoint.port = UIP_HTONS(COAP_DEFAULT_PORT);
//     peer_endpoint.secure = 0;

//     LOG_INFO("Node %u: Randomly selected peer Node %u for mutual auth at ",
//              my_node_id, current_auth_session.peer_node_id);
//     LOG_INFO_6ADDR(&current_auth_session.peer_ipaddr);
//     LOG_INFO_("\n");
//     current_auth_session.M1_send_retries = 0;
//     return true;
// }

/*---------------------------------------------------------------------------*/
/* CoAP Resource Handlers */
/* res_receive_witness_handler: Remains the same */
static void res_receive_witness_handler(coap_message_t *request, coap_message_t *response,
                                        uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{ /* ... Same ... */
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

        uint8_t puf_hash_for_z[SHA256_HASH_LEN];
        regenerate_secret_x_i(my_master_puf_challenge, APUF_STAGES, puf_hash_for_z);
        uint32_t current_x_exponent = derive_exponent_from_puf_hash(puf_hash_for_z);

        my_computed_z = mod_exp(my_witness_w, current_x_exponent, RSA_N);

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

/* res_mutual_auth_msg1_handler: UPDATED for measurement and state */
static void res_mutual_auth_msg1_handler(coap_message_t *request, coap_message_t *response,
                                         uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);

    // Store peer info for this session (even if we don't explicitly use current_auth_session for responder role globally)
    uip_ipaddr_copy(&current_auth_session.peer_ipaddr, &UIP_IP_BUF->srcipaddr);
    // Peer ID will be parsed from payload

    LOG_INFO("Node %u (Responder): Received CoAP on /auth/mutual/msg1 from ", my_node_id);
    LOG_INFO_6ADDR(&current_auth_session.peer_ipaddr);
    LOG_INFO_("\n");

    if (auth_state != AUTH_STATE_MUTUAL_AUTH_IDLE && auth_state != AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED)
    {
        // If already established MA with someone, or not in IDLE, might be an issue or a new attempt.
        // For one-shot MA, if AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED, we should ideally not process new M1s.
        if (auth_state == AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED)
        {
            LOG_WARN("Node %u: Already completed MA. Ignoring new M1 from ", my_node_id);
            LOG_INFO_6ADDR(&current_auth_session.peer_ipaddr);
            LOG_INFO_("\n");
            response->code = SERVICE_UNAVAILABLE_5_03; // Or FORBIDDEN_4_03
            coap_set_payload(response, (uint8_t *)"ALREADY_AUTH", strlen("ALREADY_AUTH"));
            return;
        }
        LOG_WARN("Node %u: Received M1 in unexpected state %d\n", my_node_id, auth_state);
        response->code = SERVICE_UNAVAILABLE_5_03;
        return;
    }
    // ... (rest of the handler is the same as before, up to sending M2)
    // ... but ADD measurement start:
    // We need to parse initiator_ID_A first to log it with measurements
    if (len != MSG1_PAYLOAD_SIZE)
    { /* ... same error handling ... */
        response->code = BAD_REQUEST_4_00;
        LOG_WARN("Node %u: Invalid M1 payload length %d, expected %d\n", my_node_id, len, MSG1_PAYLOAD_SIZE);
        return;
    }
    uint8_t received_M_A[M_SIZE];
    // nonce_t received_nonce_A; // will be stored in current_auth_session.peer_nonce for responder
    uint16_t initiator_ID_A;

    int p_offset = 0;
    memcpy(received_M_A, payload + p_offset, M_SIZE);
    p_offset += M_SIZE;
    deserialize_nonce(payload + p_offset, &current_auth_session.peer_nonce);
    p_offset += NONCE_SIZE; // Store as peer's nonce
    initiator_ID_A = (payload[p_offset] << 8) | payload[p_offset + 1];
    current_auth_session.peer_node_id = initiator_ID_A; // Store peer ID for logging measurements

    start_auth_measurements(); // START MEASUREMENT (Responder)

    LOG_INFO("Node %u: Parsed M1 from Node %u. Nonce_A(rand=%lu, ts=%lu)\n",
             my_node_id, initiator_ID_A, (unsigned long)current_auth_session.peer_nonce.random_value, (unsigned long)current_auth_session.peer_nonce.timestamp);

    uint32_t current_responder_time = clock_seconds();
    LOG_INFO("Node %u: Nonce_A check: Current Responder Time=%lu, Received Nonce_A ts=%lu, Diff=%ld\n",
             my_node_id,
             (unsigned long)current_responder_time,
             (unsigned long)current_auth_session.peer_nonce.timestamp,
             (long)current_responder_time - (long)current_auth_session.peer_nonce.timestamp);

    if (!is_nonce_fresh(&current_auth_session.peer_nonce))
    {
        response->code = PRECONDITION_FAILED_4_12;
        LOG_WARN("Node %u: Nonce_A from Node %u is not fresh.\n", my_node_id, initiator_ID_A);
        coap_set_payload(response, (uint8_t *)"NONCE_A_STALE", strlen("NONCE_A_STALE"));
        // No measurement stop here as it's an early abort
        return;
    }
    // ... (rest of K_A verification, K_B' and M_B generation same as before)
    uint8_t my_z_bytes[4];
    // serialize_z(my_computed_z, my_z_bytes);

    // my_computed_z = mod_exp(my_witness_w, my_secret_x, RSA_N); // Recompute Z_B
    // // LOG_INFO("Node %u: Recomputed Z_B = %lu for MA\n", my_node_id, (unsigned long)my_computed_z);

    // serialize_z(my_computed_z, my_z_bytes);

    uint8_t puf_hash_for_ma_z_b[SHA256_HASH_LEN];
    regenerate_secret_x_i(my_master_puf_challenge, APUF_STAGES, puf_hash_for_ma_z_b);
    uint32_t current_x_exp_for_ma_b = derive_exponent_from_puf_hash(puf_hash_for_ma_z_b);
    // Assuming my_witness_w and RSA_N are available and correct for this node
    uint32_t z_b_local = mod_exp(my_witness_w, current_x_exp_for_ma_b, RSA_N);
    LOG_INFO("Node %u: Recomputed Z_B = %lu using PUF for MA\n", my_node_id, (unsigned long)z_b_local);

    // uint8_t my_z_bytes[4]; // For H(Z_B)
    serialize_z(z_b_local, my_z_bytes);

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
    serialize_nonce(&current_auth_session.peer_nonce, k_a_hash_input + p_offset); // Use peer_nonce which is Nonce_A

    uint8_t expected_K_A[SHA256_HASH_LEN];
    compute_sha256_hash(k_a_hash_input, sizeof(k_a_hash_input), expected_K_A);

    uint8_t actual_K_A[SHA256_HASH_LEN];
    xor_32_bytes(received_M_A, h_my_z, actual_K_A);

    if (memcmp(actual_K_A, expected_K_A, SHA256_HASH_LEN) == 0)
    {
        LOG_INFO("Node %u: Initiator Node %u successfully authenticated to me!\n", my_node_id, initiator_ID_A);

        // nonce_t my_nonce_B; // Will be current_auth_session.my_nonce for responder when sending M2
        generate_nonce(&current_auth_session.my_nonce); // This node's Nonce_B

        uint8_t k_b_prime_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE + NONCE_SIZE];
        p_offset = 0;
        memcpy(k_b_prime_hash_input + p_offset, h_my_z, SHA256_HASH_LEN);
        p_offset += SHA256_HASH_LEN;
        k_b_prime_hash_input[p_offset++] = (my_node_id >> 8) & 0xFF;
        k_b_prime_hash_input[p_offset++] = my_node_id & 0xFF;
        k_b_prime_hash_input[p_offset++] = (initiator_ID_A >> 8) & 0xFF;
        k_b_prime_hash_input[p_offset++] = initiator_ID_A & 0xFF;
        serialize_nonce(&current_auth_session.my_nonce, k_b_prime_hash_input + p_offset);
        p_offset += NONCE_SIZE;                                                             // My Nonce_B
        serialize_nonce(&current_auth_session.peer_nonce, k_b_prime_hash_input + p_offset); // Received Nonce_A

        uint8_t K_B_prime[SHA256_HASH_LEN];
        compute_sha256_hash(k_b_prime_hash_input, sizeof(k_b_prime_hash_input), K_B_prime);

        uint8_t M_B[M_SIZE];
        xor_32_bytes(K_B_prime, h_my_z, M_B);

        uint8_t response_payload[MSG2_PAYLOAD_SIZE];
        p_offset = 0;
        memcpy(response_payload + p_offset, M_B, M_SIZE);
        p_offset += M_SIZE;
        serialize_nonce(&current_auth_session.my_nonce, response_payload + p_offset);
        p_offset += NONCE_SIZE;
        response_payload[p_offset++] = (my_node_id >> 8) & 0xFF;
        response_payload[p_offset++] = my_node_id & 0xFF;

        coap_set_status_code(response, CHANGED_2_04);
        coap_set_payload(response, response_payload, sizeof(response_payload));
        LOG_INFO("Node %u: Sent M2 (auth response) to Node %u. Nonce_B(rand=%lu, ts=%lu)\n",
                 my_node_id, initiator_ID_A, (unsigned long)current_auth_session.my_nonce.random_value, (unsigned long)current_auth_session.my_nonce.timestamp);
        // Responder doesn't stop measurements yet, waits for M3 ACK
    }
    else
    { /* ... same error handling ... */
        LOG_WARN("Node %u: Initiator Node %u FAILED authentication (K_A mismatch).\n", my_node_id, initiator_ID_A);
        response->code = UNAUTHORIZED_4_01;
        coap_set_payload(response, (uint8_t *)"AUTH_A_FAIL", strlen("AUTH_A_FAIL"));
    }
}

/* res_mutual_auth_msg3_ack_handler: UPDATED for measurement and state */
static void res_mutual_auth_msg3_ack_handler(coap_message_t *request, coap_message_t *response,
                                             uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    LOG_INFO("Node %u (Responder): Received CoAP on /auth/mutual/msg3_ack from ", my_node_id);
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    // If we were in IDLE and got an M3, it implies we just sent M2.
    // If we are already SESSION_ESTABLISHED, this is a duplicate M3 or late, just ACK.
    if (auth_state != AUTH_STATE_MUTUAL_AUTH_IDLE && auth_state != AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED)
    {
        LOG_WARN("Node %u: Received mutual auth ACK in unexpected state %d\n", my_node_id, auth_state);
        // Still process it if it's a valid ACK from a known peer context if needed
    }

    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);
    if (len > 0)
    {
        LOG_INFO("Node %u: ACK payload from initiator: %.*s\n", my_node_id, len, (char *)payload);
    }

    if (auth_state != AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED)
    {
        // Peer Node ID for logging was set when M1 was handled by this responder.
        stop_and_print_auth_measurements("Responder"); // STOP MEASUREMENT (Responder)
        LOG_INFO("Node %u: Mutual authentication with peer %u completed successfully (I am Responder).\n",
                 my_node_id, current_auth_session.peer_node_id); // Use stored peer_node_id
        auth_state = AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED; // Session established, now idle
        proposed_scheme_one_cycle_done = 1;
        process_poll(&client_auth_process); // To update timer in main loop
    }
    else
    {
        LOG_INFO("Node %u: Received duplicate/late M3 ACK. Already in SESSION_ESTABLISHED.\n", my_node_id);
    }

    coap_set_status_code(response, CHANGED_2_04);
    coap_set_payload(response, (uint8_t *)"M3_ACK_RECEIVED", strlen("M3_ACK_RECEIVED"));
}

/*---------------------------------------------------------------------------*/
/* CoAP Client Callback Handlers */
/* registration_response_handler & verification_response_handler: Remain the same */
void registration_response_handler(coap_message_t *response_from_ca)
{ /* ... Same ... */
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
{ /* ... Same ... */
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

/* mutual_auth_msg2_response_handler: UPDATED for state and measurement */
void mutual_auth_msg2_response_handler(coap_message_t *response_from_peer)
{
    // Expected state for initiator receiving M2
    if (auth_state != AUTH_STATE_MUTUAL_AUTH_WAIT_M2)
    { /* ... same ... */
        LOG_WARN("Node %u: Received M2 response in unexpected state %d\n", my_node_id, auth_state);
        return;
    }
    // ... (rest of initial checks for NULL response, error codes, payload length same as before) ...
    const uint8_t *payload;
    if (response_from_peer == NULL)
    {
        LOG_WARN("Node %u (Initiator): M1 request to Node %u timed out (no M2 received).\n",
                 my_node_id, current_auth_session.peer_node_id);
        current_auth_session.M1_send_retries++;
        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER; // Or _INITIATE_M1 to retry with same peer if M1_send_retries not maxed
        // No measurement stop here if M1 timed out, as M2 wasn't processed.
        return;
    }
    // ... (parsing M2 payload, Nonce_B freshness check, same as before) ...
    // ... (K_B' verification same as before) ...
    LOG_INFO("Node %u (Initiator): Received M2 response from peer Node %u, code %d\n",
             my_node_id, current_auth_session.peer_node_id, response_from_peer->code);

    if (response_from_peer->code != CHANGED_2_04)
    {
        LOG_WARN("Node %u: Peer Node %u responded to M1 with error %d.\n",
                 my_node_id, current_auth_session.peer_node_id, response_from_peer->code);
        current_auth_session.M1_send_retries++;
        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER; // Re-evaluate peer choice or retry M1
        return;
    }
    // ... (payload length check, parsing, nonce freshness etc. same as before)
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
    { /* ... */
        return;
    }
    if (!is_nonce_fresh(&current_auth_session.peer_nonce))
    { /* ... */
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
        auth_state = AUTH_STATE_MUTUAL_AUTH_SEND_M3; // Trigger sending M3
        process_poll(&client_auth_process);
    }
    else
    { /* ... failed verification ... */
        LOG_WARN("Node %u: Responder Node %u FAILED authentication (K_B' mismatch).\n", my_node_id, responder_ID_B);
        current_auth_session.M1_send_retries++;
        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER; // Try new peer or retry this one if policy allows
    }
}

/* mutual_auth_msg3_ack_final_response_handler: UPDATED for measurement and state */
void mutual_auth_msg3_ack_final_response_handler(coap_message_t *response_from_peer)
{
    bool success = false;
    // We are in SEND_M3 if we initiated this.
    if (auth_state != AUTH_STATE_MUTUAL_AUTH_SEND_M3)
    {
        LOG_WARN("Node %u: Received final M3 ACK CoAP response in unexpected state %d\n", my_node_id, auth_state);
    }

    if (response_from_peer == NULL)
    {
        LOG_WARN("Node %u (Initiator): Timeout waiting for CoAP ACK for M3 sent to Node %u.\n",
                 my_node_id, current_auth_session.peer_node_id);
        // If M3's CoAP ACK times out, we might still consider the protocol "mostly" complete
        success = true; // Let's consider it a success for one-shot MA.
    }
    else
    {
        LOG_INFO("Node %u (Initiator): Received CoAP ACK (code %d) for M3 sent to Node %u. Payload: %.*s\n",
                 my_node_id, response_from_peer->code, current_auth_session.peer_node_id,
                 response_from_peer->payload_len, response_from_peer->payload);
        if (response_from_peer->code == CHANGED_2_04)
        { // Expecting 2.04 from responder's M3 handler
            success = true;
        }
        else
        {
            LOG_WARN("Node %u: M3 CoAP ACK from Node %u had unexpected code %d\n",
                     my_node_id, current_auth_session.peer_node_id, response_from_peer->code);
        }
    }

    if (success)
    {
        stop_and_print_auth_measurements("Initiator"); // STOP MEASUREMENT (Initiator)
        LOG_INFO("Node %u: Mutual authentication with peer %u completed successfully (I am Initiator).\n",
                 my_node_id, current_auth_session.peer_node_id);
        if (fs_measurement_active)
        {
            stop_and_print_full_scheme_measurements("Initiator MA Success");
        }
        auth_state = AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED; // Session established, now idle
        proposed_scheme_one_cycle_done = 1;
        overall_mutual_auth_partner_search_retries = 0;
    }
    else
    {
        // If M3 ACK fails, initiator might retry M1 with same/new peer after a delay.
        LOG_WARN("Node %u: M3 ACK process with Node %u did not fully succeed. Returning to peer discovery.\n",
                 my_node_id, current_auth_session.peer_node_id);
        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER;
        current_auth_session.M1_send_retries = MUTUAL_AUTH_RETRY_MAX; // Mark this peer attempt as fully failed
        overall_mutual_auth_partner_search_retries++;
    }
    process_poll(&client_auth_process); // To update timer based on new state
}

/*---------------------------------------------------------------------------*/
PROCESS_THREAD(client_auth_process, ev, data)
{
    static struct etimer general_timer;
    static coap_message_t coap_req[1];

    PROCESS_BEGIN();

    start_full_scheme_measurements();

    my_node_id = node_id;

    init_apuf_simulation(my_node_id);

    LOG_INFO("Node %u: Initializing master PUF challenge (C_i, %d bytes)\n", my_node_id, MASTER_CHALLENGE_LEN_BYTES);
    for (int i = 0; i < MASTER_CHALLENGE_LEN_BYTES; i++)
    {
        my_master_puf_challenge[i] = (uint8_t)(my_node_id + i * 3); // Just an example
    }

    // Generate a slightly larger secret to reduce collisions for Z_common=1 if many X_i are small
    // my_secret_x = (random_rand() % 150) + 20; // e.g., 20-169

    // LOG_INFO("=== CLIENT NODE %u STARTING === Secret X=%lu\n", my_node_id, (unsigned long)my_secret_x);

    // CORRECTED ACTIVATION: Pass the address of the resource variable

    uint8_t temp_puf_hash[SHA256_HASH_LEN];
    regenerate_secret_x_i(my_master_puf_challenge, APUF_STAGES, temp_puf_hash);
    uint32_t initial_exponent_for_log = derive_exponent_from_puf_hash(temp_puf_hash);
    LOG_INFO("=== CLIENT NODE %u STARTING === PUF-derived exponent for registration (approx) X=%lu\n",
             my_node_id, (unsigned long)initial_exponent_for_log);

    coap_activate_resource(&res_receive_witness, "auth/receive_witness");
    coap_activate_resource(&res_mutual_auth_msg1, "auth/mutual/msg1");
    coap_activate_resource(&res_mutual_auth_msg3_ack, "auth/mutual/msg3_ack");
    LOG_INFO("Node %u: CoAP resources activated.\n", my_node_id);

    auth_state = AUTH_STATE_DISCOVERING_CA;
    // Stagger initial CA discovery attempts to reduce simultaneous network load
    etimer_set(&general_timer, (random_rand() % (CLOCK_SECOND * 5)) + CLOCK_SECOND * 2);

    while (1)
    {
        PROCESS_WAIT_EVENT();

        if (ev == PROCESS_EVENT_TIMER && data == &general_timer)
        {
            if (proposed_scheme_one_cycle_done)
            {
                if (fs_measurement_active)
                { // fs_ from your full scheme measurement
                    stop_and_print_full_scheme_measurements("One Full Cycle Completed");
                }
                etimer_stop(&general_timer); // Or set to very long
                continue;                    // Skip further state processing
            }
            // --- CA Registration Phase ---
            if (auth_state == AUTH_STATE_DISCOVERING_CA)
            { /* ... same ... */
                if (NETSTACK_ROUTING.node_is_reachable() && NETSTACK_ROUTING.get_root_ipaddr(&ca_ipaddr))
                {
                    LOG_INFO("Node %u: Discovered CA at: ", my_node_id);
                    LOG_INFO_6ADDR(&ca_ipaddr);
                    LOG_INFO_("\n");
                    uip_ipaddr_copy(&ca_endpoint.ipaddr, &ca_ipaddr);
                    ca_endpoint.port = UIP_HTONS(COAP_DEFAULT_PORT);
                    ca_discovered = true;
                    auth_state = AUTH_STATE_REGISTERING;
                    etimer_set(&general_timer, CLOCK_SECOND / 4);
                }
                else
                {
                    LOG_INFO("Node %u: Still discovering CA...\n", my_node_id);
                    print_route_info();
                    etimer_set(&general_timer, REGISTRATION_INTERVAL / 4);
                }
            }
            else if (auth_state == AUTH_STATE_REGISTERING)
            { /* ... same ... */
                if (ca_discovered)
                {
                    uint8_t puf_derived_hash_for_reg[SHA256_HASH_LEN];
                    regenerate_secret_x_i(my_master_puf_challenge, APUF_STAGES, puf_derived_hash_for_reg);
                    uint32_t secret_x_for_ca_payload = derive_exponent_from_puf_hash(puf_derived_hash_for_reg);

                    LOG_INFO("Node %u: Sending registration (PUF-derived X=%lu) to CA...\n",
                             my_node_id, (unsigned long)secret_x_for_ca_payload);
                    uint8_t reg_payload[6]; // node_id(2) + secret_x(4)
                    reg_payload[0] = (my_node_id >> 8) & 0xFF;
                    reg_payload[1] = my_node_id & 0xFF;

                    serialize_z(secret_x_for_ca_payload, reg_payload + 2);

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
            { /* ... same ... */
                LOG_INFO("Node %u: Still waiting for witness from CA...\n", my_node_id);
                etimer_set(&general_timer, CLOCK_SECOND * 5);
            }
            else if (auth_state == AUTH_STATE_RECEIVED_WITNESS)
            { /* ... same ... */
                LOG_INFO("Node %u: Witness received, proceeding to CA verification...\n", my_node_id);
                auth_state = AUTH_STATE_VERIFYING;
                etimer_set(&general_timer, CLOCK_SECOND / 2);
            }
            else if (auth_state == AUTH_STATE_VERIFYING)
            { /* ... same ... */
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
                    etimer_set(&general_timer, MUTUAL_AUTH_INIT_DELAY + (random_rand() % (CLOCK_SECOND * 3))); // Stagger start of MA phase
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
                overall_mutual_auth_partner_search_retries = 0;
                etimer_set(&general_timer, (random_rand() % (CLOCK_SECOND * 1)) + CLOCK_SECOND / 4); // Stagger next action
            }
            else if (auth_state == AUTH_STATE_MUTUAL_AUTH_IDLE)
            {
                // Check if this node should be an initiator
                // Even nodes (2, 4, ..., 54) will try to initiate
                if (my_node_id >= MIN_CLIENT_NODE_ID && my_node_id < MAX_CLIENT_NODE_ID && (my_node_id % 2 == 0))
                { // Initiator
                    if (overall_mutual_auth_partner_search_retries < MUTUAL_AUTH_RETRY_MAX)
                    {
                        LOG_INFO("Node %u (Initiator): Is an initiator. Moving to discover peer (Overall attempt %u).\n",
                                 my_node_id, overall_mutual_auth_partner_search_retries + 1);
                        auth_state = AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER;
                        // Stagger peer discovery slightly too
                        etimer_set(&general_timer, (random_rand() % (CLOCK_SECOND / 2)) + CLOCK_SECOND / 4);
                    }
                    else
                    {
                        LOG_WARN("Node %u: Max overall MA partner search retries reached. Stopping MA attempts.\n", my_node_id);
                        if (fs_measurement_active)
                        {
                            stop_and_print_full_scheme_measurements("MA Retries Exhausted");
                        }
                        auth_state = AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED;
                        etimer_stop(&general_timer);
                    }
                }
                else
                { // Odd nodes (3, 5, ..., 55) or nodes out of initiator range are responders
                    LOG_INFO("Node %u (Responder): Is a responder or not an initiator. Idling and waiting for M1.\n", my_node_id);
                    etimer_set(&general_timer, CLOCK_SECOND * 30 + (random_rand() % (CLOCK_SECOND * 5))); // Long random idle
                }
            }
            else if (auth_state == AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER)
            {
                LOG_INFO("Node %u (Initiator): Attempting to discover/select peer.\n", my_node_id);
                if (discover_peer_to_authenticate_with())
                { // Resets M1_send_retries
                    auth_state = AUTH_STATE_MUTUAL_AUTH_INITIATE_M1;
                    LOG_INFO("Node %u: Peer Node %u selected. Will initiate M1.\n", my_node_id, current_auth_session.peer_node_id);
                    etimer_set(&general_timer, CLOCK_SECOND / 2);
                }
                else
                {
                    LOG_WARN("Node %u: Could not select a peer this time. Will retry discovery later.\n", my_node_id);
                    overall_mutual_auth_partner_search_retries++;
                    auth_state = AUTH_STATE_MUTUAL_AUTH_IDLE;
                    etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL);
                }
            }
            else if (auth_state == AUTH_STATE_MUTUAL_AUTH_INITIATE_M1)
            {
                if (current_auth_session.M1_send_retries < MUTUAL_AUTH_RETRY_MAX)
                {
                    LOG_INFO("Node %u (Initiator): Sending M1 to Node %u (Attempt %u/%u)\n",
                             my_node_id, current_auth_session.peer_node_id,
                             current_auth_session.M1_send_retries + 1, MUTUAL_AUTH_RETRY_MAX);

                    if (current_auth_session.M1_send_retries == 0)
                    {                              // First attempt for this M1 session
                        start_auth_measurements(); // START MEASUREMENT (Initiator)
                    }
                    generate_nonce(&current_auth_session.my_nonce);
                    // ... (K_A, M_A calculation and M1 payload prep same as before) ...
                    uint8_t my_z_bytes[4];

                    // my_computed_z = mod_exp(my_witness_w, my_secret_x, RSA_N); // Recompute Z_A

                    uint8_t puf_hash_for_ma_z_a[SHA256_HASH_LEN];
                    regenerate_secret_x_i(my_master_puf_challenge, APUF_STAGES, puf_hash_for_ma_z_a);
                    uint32_t current_x_exp_for_ma = derive_exponent_from_puf_hash(puf_hash_for_ma_z_a);
                    my_computed_z = mod_exp(my_witness_w, current_x_exp_for_ma, RSA_N); // Recompute Z_A

                    LOG_INFO("Node %u: Recomputed Z_A = %lu using PUF for MA\n", my_node_id, (unsigned long)my_computed_z);

                    // LOG_INFO("Node %u: Recomputed Z_A = %lu for MA\n", my_node_id, (unsigned long)my_computed_z);
                    serialize_z(my_computed_z, my_z_bytes);
                    // ... rest of M1 prep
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
                    COAP_BLOCKING_REQUEST(&peer_endpoint, coap_req, mutual_auth_msg2_response_handler);

                    // After blocking call, state is updated by handler.
                    // If still in WAIT_M2, it means timeout happened in handler.
                    if (auth_state == AUTH_STATE_MUTUAL_AUTH_WAIT_M2)
                    {
                        // M1_send_retries was already incremented by handler.
                        if (current_auth_session.M1_send_retries < MUTUAL_AUTH_RETRY_MAX)
                        {
                            auth_state = AUTH_STATE_MUTUAL_AUTH_INITIATE_M1; // Setup to retry M1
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
                    {
                        etimer_set(&general_timer, CLOCK_SECOND / 4); // Send M3 quickly via poll
                    }
                    else if (auth_state == AUTH_STATE_MUTUAL_AUTH_DISCOVER_PEER || auth_state == AUTH_STATE_MUTUAL_AUTH_IDLE)
                    {
                        etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL); // Problem with M2, try finding peer again
                    }
                    else if (auth_state == AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED)
                    {
                        etimer_stop(&general_timer); // MA successful and done
                    }
                }
                else
                { // Max M1 retries for current peer reached
                    LOG_WARN("Node %u: Max M1 retries exhausted for peer %u. Finding new peer.\n",
                             my_node_id, current_auth_session.peer_node_id);
                    overall_mutual_auth_partner_search_retries++;
                    auth_state = AUTH_STATE_MUTUAL_AUTH_IDLE;
                    etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL);
                }
            }
            else if (auth_state == AUTH_STATE_MUTUAL_AUTH_WAIT_M2)
            { /* ... same as before ... */
                LOG_WARN("Node %u: Unexpected timer expiry in AUTH_STATE_MUTUAL_AUTH_WAIT_M2 for peer %u.\n",
                         my_node_id, current_auth_session.peer_node_id);
                current_auth_session.M1_send_retries++;
                auth_state = AUTH_STATE_MUTUAL_AUTH_INITIATE_M1;
                etimer_set(&general_timer, MUTUAL_AUTH_ATTEMPT_INTERVAL);
            }
            else if (auth_state == AUTH_STATE_FAILED)
            { /* ... same ... */
                LOG_WARN("Node %u: Authentication process failed. Resetting to CA discovery.\n", my_node_id);
                auth_state = AUTH_STATE_DISCOVERING_CA;
                ca_discovered = false;
                my_witness_w = 0;
                my_computed_z = 0;
                etimer_set(&general_timer, REGISTRATION_INTERVAL * 2);
            }
            else if (auth_state == AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED)
            {

                LOG_INFO("Node %u: Mutual authentication session previously established. Idling permanently for this run.\n", my_node_id);

                if (fs_measurement_active)
                { // Check flag to prevent stopping twice
                    stop_and_print_full_scheme_measurements("MA Session Established/Concluded");
                }

                etimer_stop(&general_timer); // Stop the timer, all MA for this node is done.
            }
        } // End of Timer Event

        if (ev == PROCESS_EVENT_POLL && auth_state == AUTH_STATE_MUTUAL_AUTH_SEND_M3)
        {
            // Check if this node should be an initiator
            if (my_node_id >= MIN_CLIENT_NODE_ID && my_node_id < MAX_CLIENT_NODE_ID && (my_node_id % 2 == 0))
            { // Initiator
                // ... (M3 sending logic remains the same) ...
                LOG_INFO("Node %u (Initiator): Sending M3 (ACK) to Node %u\n", my_node_id, current_auth_session.peer_node_id);
                static coap_message_t ack_to_peer_req[1];
                coap_init_message(ack_to_peer_req, COAP_TYPE_CON, COAP_POST, 0);
                coap_set_header_uri_path(ack_to_peer_req, "auth/mutual/msg3_ack");
                coap_set_payload(ack_to_peer_req, (uint8_t *)"M_ACK_OK", strlen("M_ACK_OK"));

                COAP_BLOCKING_REQUEST(&peer_endpoint, ack_to_peer_req, mutual_auth_msg3_ack_final_response_handler);

                if (auth_state == AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED)
                { // Set by handler on success
                    LOG_INFO("Node %u: M3 sequence complete. Stopping timer.\n", my_node_id);
                    etimer_stop(&general_timer);
                }
                else
                { // M3 ACK process failed, handler would have reset state
                    LOG_WARN("Node %u: M3 ACK process failed. Will retry MA later from IDLE.\n", my_node_id);
                    etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL);
                }
            }
        }
    } // End of while(1)
    PROCESS_END();
}