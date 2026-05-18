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
#include "sys/rtimer.h"
#include "sys/energest.h"

/* CoAP specific includes */
#include "coap-engine.h"
#include "coap-blocking-api.h"

/* SHA256 for hashing */
#include "sha256.h"
#define SHA256_HASH_LEN 32

#include "sys/log.h"
#define LOG_MODULE "Client-Node"
#define LOG_LEVEL LOG_LEVEL_INFO // Change to LOG_LEVEL_DBG for more CoAP details

/* --- [Keep existing DEFINES for RSA_N, Intervals, NONCE_TIMEOUT, HASH_LEN, Payload Sizes] --- */
// #define RSA_N 187
#define REGISTRATION_INTERVAL (10 * CLOCK_SECOND) // For retrying ID send
#define MUTUAL_AUTH_INIT_DELAY (CLOCK_SECOND * 2)
#define MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL (CLOCK_SECOND * 3)
#define MUTUAL_AUTH_ATTEMPT_INTERVAL (CLOCK_SECOND * 3)
#define MUTUAL_AUTH_RETRY_MAX 3
#define NONCE_TIMEOUT_SECONDS (120) // Increased for simulation flexibility
#define M_SIZE SHA256_HASH_LEN
#define NONCE_SIZE 8
#define ID_SIZE 2
#define MSG1_PAYLOAD_SIZE (M_SIZE + NONCE_SIZE + ID_SIZE)
#define MSG2_PAYLOAD_SIZE (M_SIZE + NONCE_SIZE + ID_SIZE)
// #define MSG3_ACK_MAX_PAYLOAD_SIZE 10

#define PLATFORM_VOLTAGE (3.0f)
#define PLATFORM_CURRENT_CPU (0.0018f)      // Amperes (1.8 mA)
#define PLATFORM_CURRENT_LPM (0.00002f)     // Amperes (0.02 mA / 20 uA)
#define PLATFORM_CURRENT_RADIO_TX (0.0174f) // Amperes (17.4 mA)
#define PLATFORM_CURRENT_RADIO_RX (0.0188f) // Amperes (18.8 mA)

// Critical: RTIMER_ARCH_SECOND is usually the most accurate for Energest ticks.
// If not defined by your platform, RTIMER_SECOND is often the fallback.
// Ensure this reflects the actual frequency of your Rtimer.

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
    AUTH_STATE_SENDING_ID_TO_CA,       // Node sends its ID to CA
    AUTH_STATE_WAITING_INITIAL_SECRET, // Waiting for (Xi, Wi(0), N, epoch, Zglob) from CA
    AUTH_STATE_OPERATIONAL_IDLE,       // Registered, has params, ready for MA or updates
    // Mutual Auth states (prefixed for clarity)
    AUTH_STATE_MA_DISCOVER_PEER,
    AUTH_STATE_MA_INITIATE_M1,
    AUTH_STATE_MA_WAIT_M2,
    AUTH_STATE_MA_SEND_M3,
    AUTH_STATE_MA_SESSION_ESTABLISHED, // MA done, now idle (back to OPERATIONAL_IDLE effectively)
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
} active_mutual_auth_t;

// For MA Phase (Scheme 2 style) energy measurement
static rtimer_clock_t s2_auth_phase_start_rtimer_val;
static uint32_t s2_energest_cpu_start_val, s2_energest_lpm_start_val;
static uint32_t s2_energest_transmit_start_val, s2_energest_listen_start_val;
static uint8_t s2_auth_measurement_active = 0;

// For Full Scheme (Registration + MA) energy measurement
static rtimer_clock_t fs_scheme_start_rtimer_val;
static uint32_t fs_energest_cpu_start_val, fs_energest_lpm_start_val;
static uint32_t fs_energest_transmit_start_val, fs_energest_listen_start_val;
static uint8_t fs_measurement_active = 0;

// For Witness Update processing energy measurement
static rtimer_clock_t wu_phase_start_rtimer_val;
static uint32_t wu_energest_cpu_start_val, wu_energest_lpm_start_val;
static uint32_t wu_energest_transmit_start_val, wu_energest_listen_start_val; // Listen for update, transmit for ACK
static uint8_t wu_measurement_active = 0;
static bool wu_measurement_pending = false;
// static uint8_t proposed_scheme_one_cycle_done = 0;

static auth_state_t auth_state = AUTH_STATE_INIT;
static uip_ipaddr_t ca_ipaddr;
static bool ca_discovered = false;
static coap_endpoint_t ca_endpoint;

// Node's parameters (received from CA or updated)
static uint16_t my_node_id = 0;
static uint32_t my_secret_x_ca = 0;           // X_i provided by CA
static uint32_t my_witness_w = 0;             // W_i for current epoch
static uint32_t current_rsa_n = 0;            // N from CA
static uint8_t current_epoch_num = 0;         // Current epoch number
static uint32_t current_z_global_from_ca = 0; // Z_global for current epoch (from CA)

static active_mutual_auth_t current_auth_session;
static coap_endpoint_t peer_endpoint;
static uint8_t overall_mutual_auth_partner_search_retries = 0;
static bool initial_registration_complete = false; // To track if first MA can proceed
static bool one_ma_cycle_done = false;             // To ensure MA happens only once if desired for simulation

/* --- Forward declarations for CoAP resource handlers --- */
/* Forward declarations for CoAP resource handlers */
static void res_receive_initial_secret_handler(coap_message_t *request, coap_message_t *response,
                                               uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void res_receive_witness_update_handler(coap_message_t *request, coap_message_t *response,
                                               uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void res_mutual_auth_msg1_handler(coap_message_t *request, coap_message_t *response,
                                         uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
static void res_mutual_auth_msg3_ack_handler(coap_message_t *request, coap_message_t *response, // <-- ADD THIS LINE
                                             uint8_t *buffer, uint16_t preferred_size, int32_t *offset);
/* --- End of Forward declarations --- */

PROCESS(client_auth_process, "Adaptive Client Authentication Process");
AUTOSTART_PROCESSES(&client_auth_process);

/* --- [Keep CoAP RESOURCE definitions] --- */
/* CoAP Resources */
// Assuming these handlers are for POST requests.
// The order of handlers in the macro is: GET, POST, PUT, DELETE
RESOURCE(res_initial_secret, "title=\"Receive Initial Secret\";rt=\"AuthReg\"",
         NULL, res_receive_initial_secret_handler, NULL, NULL);
RESOURCE(res_witness_update, "title=\"Receive Witness Update\";rt=\"AuthReg\"",
         NULL, res_receive_witness_update_handler, NULL, NULL);
RESOURCE(res_mutual_auth_msg1, "title=\"Mutual Auth Message1\";rt=\"AuthMutual\"",
         NULL, res_mutual_auth_msg1_handler, NULL, NULL);
RESOURCE(res_mutual_auth_msg3_ack, "title=\"Mutual Auth M3 ACK (Responder Rcv)\";rt=\"AuthMutual\"", // Corrected this line
         NULL, res_mutual_auth_msg3_ack_handler, NULL, NULL);                                        // Handler for POST
/*---------------------------------------------------------------------------*/
/* Helper function to start measurements */

static void arm_witness_update_measurement(void)
{
    if (!wu_measurement_active && !wu_measurement_pending)
    { // Don't re-arm if already active/pending
        LOG_INFO("Client %u: Arming for WITNESS UPDATE Event Measurement.\n", my_node_id);
        // Do NOT start Energest counters here. We start them *just before* the potential receive window.
        // The actual start will be in the main loop when the node is truly idle and listening.
        wu_measurement_pending = true;
    }
}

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

static bool stop_wu_measurement_now = false;
static struct etimer wu_stop_delay_timer;
static bool ack_tx_delay_pending = false; // To ensure timer event is for the correct stop action

static void start_witness_update_measurements(void)
{
    if (wu_measurement_active)
        return;
    LOG_INFO("Client %u: WITNESS UPDATE Processing Measurement START (Epoch %u -> %u)\n", my_node_id, current_epoch_num, current_epoch_num + 1); // Approx

    energest_flush();

    wu_energest_cpu_start_val = energest_type_time(ENERGEST_TYPE_CPU);
    wu_energest_lpm_start_val = energest_type_time(ENERGEST_TYPE_LPM);
    wu_energest_transmit_start_val = energest_type_time(ENERGEST_TYPE_TRANSMIT); // For CoAP ACK
    wu_energest_listen_start_val = energest_type_time(ENERGEST_TYPE_LISTEN);     // For receiving update
    
    wu_phase_start_rtimer_val = RTIMER_NOW();
    LOG_INFO("Client %u: WU Start RTIMER_NOW() = %lu\n", my_node_id, wu_phase_start_rtimer_val);

    wu_measurement_active = 1;
    wu_measurement_pending = false; // Measurement is now active, no longer just pending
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

    LOG_INFO(" (RTimer): %lu\n",
             RTIMER_ARCH_SECOND);

    LOG_INFO("  Mutual Time CPU: %lu ms, LPM: %lu ms, TX: %lu ms, RX: %lu ms\n",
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

    LOG_INFO("  Full Time CPU: %lu ms, LPM: %lu ms, TX: %lu ms, RX: %lu ms\n",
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

// stop_and_print_witness_update_measurements (wu_)


static void stop_and_print_witness_update_measurements(const char *status)
{
    if (!wu_measurement_active)
        return;

    // RTIMER_BUSYWAIT(RTIMER_ARCH_SECOND / 1000);
    rtimer_clock_t wu_end_rtimer = RTIMER_NOW();
    LOG_INFO("Client %u: WU End RTIMER_NOW() = %lu\n", my_node_id, wu_end_rtimer); // ADD THIS

    energest_flush(); // Update energest counters before reading

    LOG_INFO("  Witness Update Phase End(RTimer): %lu ticks\n",
             (unsigned long)wu_end_rtimer);

    rtimer_clock_t rtimer_duration_ticks = wu_end_rtimer - wu_phase_start_rtimer_val;

    LOG_INFO("Client %u: WU Rtimer duration ticks = %lu\n", my_node_id, rtimer_duration_ticks);
    uint32_t cpu_duration_ticks = energest_type_time(ENERGEST_TYPE_CPU) - wu_energest_cpu_start_val;
    uint32_t lpm_duration_ticks = energest_type_time(ENERGEST_TYPE_LPM) - wu_energest_lpm_start_val;
    uint32_t transmit_duration_ticks = energest_type_time(ENERGEST_TYPE_TRANSMIT) - wu_energest_transmit_start_val;
    uint32_t listen_duration_ticks = energest_type_time(ENERGEST_TYPE_LISTEN) - wu_energest_listen_start_val;

    LOG_INFO("Client %u: WU RAW TICKS - Rtimer: %lu, CPU: %lu, LPM: %lu, TX: %lu, RX: %lu\n",
             my_node_id,
             (unsigned long)rtimer_duration_ticks,
             (unsigned long)cpu_duration_ticks,
             (unsigned long)lpm_duration_ticks,
             (unsigned long)transmit_duration_ticks,
             (unsigned long)listen_duration_ticks);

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
    LOG_INFO("WITNESS UPDATE PROCESSING - ENERGY METRICS (Node %u, Epoch %u, Status: %s)\n", my_node_id, current_epoch_num, status);
    LOG_INFO("----------------------------------------------------------\n");
    LOG_INFO("  Witness Update Phase Duration (RTimer): %lu ticks (~%lu us)\n",
             (unsigned long)rtimer_duration_ticks,
             (unsigned long)((uint64_t)rtimer_duration_ticks * 1000000 / RTIMER_ARCH_SECOND));

    LOG_INFO(" Witness Update Phase Time CPU: %lu ms, LPM: %lu ms, TX: %lu ms, RX: %lu ms\n",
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
    LOG_INFO(" Witness Update Phase Total Energy Consumed: %s mJ\n", buf);
    LOG_INFO("----------------------------------------------------------\n");

    wu_measurement_active = 0; // Mark measurement as stopped
}

/*---------------------------------------------------------------------------*/
/* Helper functions (mod_exp, generate_nonce, is_nonce_fresh, serializers, hash, xor, print_route_info) */
/* ... Keep all these helper functions as they were ... */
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
static void generate_nonce(nonce_t *nonce)
{
    nonce->random_value = random_rand();
    nonce->timestamp = clock_seconds();
}
static bool is_nonce_fresh(const nonce_t *nonce)
{
    uint32_t current_time = clock_seconds();
    if (current_time < nonce->timestamp && (nonce->timestamp - current_time) > NONCE_TIMEOUT_SECONDS)
        return false; // Handle wrap-around with very stale nonce
    if (current_time >= nonce->timestamp)
        return (current_time - nonce->timestamp) <= NONCE_TIMEOUT_SECONDS;
    return false; // current_time < nonce->timestamp significantly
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
    nonce->random_value = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) | ((uint32_t)buf[2] << 8) | buf[3];
    nonce->timestamp = ((uint32_t)buf[4] << 24) | ((uint32_t)buf[5] << 16) | ((uint32_t)buf[6] << 8) | buf[7];
}
static void compute_sha256_hash(const uint8_t *data, size_t len, uint8_t *hash_output)
{
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, hash_output);
}
static void xor_32_bytes(const uint8_t *a, const uint8_t *b, uint8_t *result)
{
    for (size_t i = 0; i < SHA256_HASH_LEN; i++)
        result[i] = a[i] ^ b[i];
}
static void serialize_u32(uint32_t val, uint8_t *buf)
{ // Renamed from serialize_z
    buf[0] = (val >> 24) & 0xFF;
    buf[1] = (val >> 16) & 0xFF;
    buf[2] = (val >> 8) & 0xFF;
    buf[3] = val & 0xFF;
}
static uint32_t deserialize_u32(const uint8_t *buf)
{
    return ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) | ((uint32_t)buf[2] << 8) | buf[3];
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
static void res_receive_initial_secret_handler(coap_message_t *request, coap_message_t *response,
                                               uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);
    LOG_INFO("Client %u: Received CoAP on /auth/receive_initial_secret from ", my_node_id);
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_(" (len %d)\n", len);

    // Expected payload: [node_id(2)][secret_x(4)][witness(4)][N(4)][epoch(1)][Zglob(4)] = 19 bytes
    if (len != (2 + 4 + 4 + 4 + 1 + 4))
    {
        LOG_WARN("Client %u: Invalid initial secret payload length %d, expected 19\n", my_node_id, len);
        coap_set_status_code(response, BAD_REQUEST_4_00);
        return;
    }

    uint16_t recv_node_id = deserialize_u32(payload) >> 16; // Hack if first 2 bytes are ID
    recv_node_id = (payload[0] << 8) | payload[1];
    uint32_t recv_x = deserialize_u32(payload + 2);
    uint32_t recv_w = deserialize_u32(payload + 6);
    uint32_t recv_n = deserialize_u32(payload + 10);
    uint8_t recv_epoch = payload[14];
    uint32_t recv_zglob = deserialize_u32(payload + 15);

    if (recv_node_id != my_node_id)
    {
        LOG_WARN("Client %u: Initial secret for wrong node %u\n", my_node_id, recv_node_id);
        coap_set_status_code(response, BAD_REQUEST_4_00);
        return;
    }

    if (auth_state == AUTH_STATE_WAITING_INITIAL_SECRET || auth_state == AUTH_STATE_OPERATIONAL_IDLE /*re-keying/update*/)
    {
        my_secret_x_ca = recv_x;
        my_witness_w = recv_w;
        current_rsa_n = recv_n;
        current_epoch_num = recv_epoch;
        current_z_global_from_ca = recv_zglob;
        initial_registration_complete = true; // Mark that we have initial parameters

        LOG_INFO("Client %u: Initial params received. X=%lu, W=%lu, N=%lu, Epoch=%u, Zglob=%lu\n",
                 my_node_id, (unsigned long)my_secret_x_ca, (unsigned long)my_witness_w,
                 (unsigned long)current_rsa_n, current_epoch_num, (unsigned long)current_z_global_from_ca);

        auth_state = AUTH_STATE_OPERATIONAL_IDLE;
        coap_set_status_code(response, CHANGED_2_04);
        coap_set_payload(response, "INITIAL_SECRET_OK", strlen("INITIAL_SECRET_OK"));
        process_poll(&client_auth_process); // Wake up main process
    }
    else
    {
        LOG_WARN("Client %u: Received initial secret in unexpected state %d\n", my_node_id, auth_state);
        coap_set_status_code(response, FORBIDDEN_4_03);
    }
}

static void res_receive_witness_update_handler(coap_message_t *request, coap_message_t *response,
                                               uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    start_witness_update_measurements(); // START WU MEASUREMENT
    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);

    LOG_INFO("Client %u: Received CoAP on /auth/receive_witness_update from ", my_node_id);
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_(" (len %d)\n", len);

    // Expected: [node_id(2)][C_i(4)][N(4)][epoch_new(1)][Zglob_new(4)][Zglob_prev(4)] = 19 bytes
    if (len != (2 + 4 + 4 + 4 + 1 + 4))
    {
        LOG_WARN("Client %u: Invalid witness update payload length %d, expected 19\n", my_node_id, len);
        coap_set_status_code(response, BAD_REQUEST_4_00);
        stop_and_print_witness_update_measurements("Error: Bad Payload Len");
        return;
    }

    uint16_t recv_node_id = (payload[0] << 8) | payload[1];
    uint32_t recv_c_i = deserialize_u32(payload + 2);
    uint32_t recv_n = deserialize_u32(payload + 6);
    uint8_t recv_epoch_new = payload[10];
    uint32_t recv_zglob_new = deserialize_u32(payload + 11);
    uint32_t recv_zglob_prev = deserialize_u32(payload + 15);

    if (recv_node_id != my_node_id)
    {
        LOG_WARN("Client %u: Witness update for wrong node %u\n", my_node_id, recv_node_id);
        coap_set_status_code(response, BAD_REQUEST_4_00);
        stop_and_print_witness_update_measurements("Error: Wrong Node ID");
        return;
    }
    if (recv_epoch_new <= current_epoch_num && initial_registration_complete)
    { // initial_reg_complete to allow first update if epoch 0 was fast
        LOG_WARN("Client %u: Stale witness update. Recv epoch %u, current %u\n", my_node_id, recv_epoch_new, current_epoch_num);
        coap_set_status_code(response, BAD_REQUEST_4_00); // Or just ignore and send 2.04
        coap_set_payload(response, "UPDATE_STALE", strlen("UPDATE_STALE"));
        stop_and_print_witness_update_measurements("Error: Stale Epoch");
        return;
    }

    // Recover W_i^(e)
    uint8_t pmask_input[4 + 4]; // my_secret_x_ca || Z_global_previous
    serialize_u32(my_secret_x_ca, pmask_input);
    serialize_u32(recv_zglob_prev, pmask_input + 4); // Use Z_glob_prev from CA for mask

    uint8_t pmask_hash_full[SHA256_HASH_LEN];
    compute_sha256_hash(pmask_input, sizeof(pmask_input), pmask_hash_full);
    uint32_t k_mask_truncated = (pmask_hash_full[0] << 24) | (pmask_hash_full[1] << 16) |
                                (pmask_hash_full[2] << 8) | pmask_hash_full[3];

    uint32_t new_witness_w = recv_c_i ^ k_mask_truncated;

    // Verify if Z_local_prev (computed with old W, old X) matches Z_glob_prev from CA
    uint32_t z_local_prev_check = mod_exp(my_witness_w, my_secret_x_ca, current_rsa_n);

    if (z_local_prev_check != recv_zglob_prev && initial_registration_complete)
    { // Check only if we had prior valid state
        LOG_WARN("Client %u: Z_local_prev (%lu) mismatch with Z_glob_prev from CA (%lu)!\n",
                 my_node_id, (unsigned long)z_local_prev_check, (unsigned long)recv_zglob_prev);
        // This is a significant issue, might indicate compromised X or W, or CA error
    }

    my_witness_w = new_witness_w;
    current_rsa_n = recv_n;
    current_epoch_num = recv_epoch_new;
    current_z_global_from_ca = recv_zglob_new;

    LOG_INFO("Client %u: Witness updated. W=%lu, N=%lu, Epoch=%u, ZglobCur=%lu (from ZglobPrev=%lu, C_i=%lu, Kmask_trunc=%lx)\n",
             my_node_id, (unsigned long)my_witness_w, (unsigned long)current_rsa_n, current_epoch_num,
             (unsigned long)current_z_global_from_ca, (unsigned long)recv_zglob_prev,
             (unsigned long)recv_c_i, (unsigned long)k_mask_truncated);

    auth_state = AUTH_STATE_OPERATIONAL_IDLE;
    coap_set_status_code(response, CHANGED_2_04);
    coap_set_payload(response, "UPDATE_OK", strlen("UPDATE_OK"));
    // stop_and_print_witness_update_measurements("Success");

    if (wu_measurement_active)
    {                                   // Only set flag if a measurement was indeed running
        stop_wu_measurement_now = true; // This flag will trigger delayed stop in main loop
    }
    process_poll(&client_auth_process); // Wake up main process
}

/* res_mutual_auth_msg1_handler: UPDATED for measurement and state */
static void res_mutual_auth_msg1_handler(coap_message_t *request, coap_message_t *response,
                                         uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{

    // Check if initial registration is complete
    if (!initial_registration_complete)
    {
        LOG_WARN("Client %u (Responder): MA attempt before initial registration complete.\n", my_node_id);
        coap_set_status_code(response, SERVICE_UNAVAILABLE_5_03);
        return;
    }
    // If already in an MA session or just completed one for this simulation run (one_ma_cycle_done)
    if (auth_state == AUTH_STATE_MA_SESSION_ESTABLISHED && one_ma_cycle_done)
    {
        LOG_WARN("Client %u: MA already completed one cycle. Ignoring new M1.\n", my_node_id);
        coap_set_status_code(response, FORBIDDEN_4_03);
        return;
    }

    const uint8_t *payload;
    int len = coap_get_payload(request, &payload);

    // Store peer info for this session (even if we don't explicitly use current_auth_session for responder role globally)
    uip_ipaddr_copy(&current_auth_session.peer_ipaddr, &UIP_IP_BUF->srcipaddr);
    // Peer ID will be parsed from payload

    LOG_INFO("Node %u (Responder): Received CoAP on /auth/mutual/msg1 from ", my_node_id);
    LOG_INFO_6ADDR(&current_auth_session.peer_ipaddr);
    LOG_INFO_("\n");

    // if (auth_state != AUTH_STATE_MUTUAL_AUTH_IDLE && auth_state != AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED)
    // {
    //     // If already established MA with someone, or not in IDLE, might be an issue or a new attempt.
    //     // For one-shot MA, if AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED, we should ideally not process new M1s.
    //     if (auth_state == AUTH_STATE_MUTUAL_AUTH_SESSION_ESTABLISHED)
    //     {
    //         LOG_WARN("Node %u: Already completed MA. Ignoring new M1 from ", my_node_id);
    //         LOG_INFO_6ADDR(&current_auth_session.peer_ipaddr);
    //         LOG_INFO_("\n");
    //         response->code = SERVICE_UNAVAILABLE_5_03; // Or FORBIDDEN_4_03
    //         coap_set_payload(response, (uint8_t *)"ALREADY_AUTH", strlen("ALREADY_AUTH"));
    //         return;
    //     }
    //     LOG_WARN("Node %u: Received M1 in unexpected state %d\n", my_node_id, auth_state);
    //     response->code = SERVICE_UNAVAILABLE_5_03;
    //     return;
    // }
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
    // uint8_t my_z_bytes[4];
    // serialize_z(my_computed_z, my_z_bytes);
    // LOG_INFO("Node %u: Recomputed Z_B = %lu for MA\n", my_node_id, (unsigned long)my_computed_z);

    uint32_t my_z_b = mod_exp(my_witness_w, my_secret_x_ca, current_rsa_n); // Recompute Z_B

    uint8_t z_b_bytes[4];
    serialize_u32(my_z_b, z_b_bytes);
    uint8_t h_my_z_b[SHA256_HASH_LEN];
    compute_sha256_hash(z_b_bytes, 4, h_my_z_b);

    uint8_t k_a_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE];
    p_offset = 0;
    memcpy(k_a_hash_input, h_my_z_b, SHA256_HASH_LEN);
    p_offset += SHA256_HASH_LEN;
    k_a_hash_input[p_offset++] = (initiator_ID_A >> 8) & 0xFF;
    k_a_hash_input[p_offset++] = initiator_ID_A & 0xFF;
    k_a_hash_input[p_offset++] = (my_node_id >> 8) & 0xFF;
    k_a_hash_input[p_offset++] = my_node_id & 0xFF;
    serialize_nonce(&current_auth_session.peer_nonce, k_a_hash_input + p_offset);

    uint8_t expected_K_A[SHA256_HASH_LEN];
    compute_sha256_hash(k_a_hash_input, sizeof(k_a_hash_input), expected_K_A);
    uint8_t actual_K_A[SHA256_HASH_LEN];
    xor_32_bytes(received_M_A, h_my_z_b, actual_K_A);

    if (memcmp(actual_K_A, expected_K_A, SHA256_HASH_LEN) == 0)
    {
        LOG_INFO("Client %u: Initiator %u authenticated!\n", my_node_id, initiator_ID_A);
        generate_nonce(&current_auth_session.my_nonce); // My Nonce_B

        // Compute K_B' and M_B
        uint8_t k_b_prime_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE + NONCE_SIZE];
        p_offset = 0;
        memcpy(k_b_prime_hash_input, h_my_z_b, SHA256_HASH_LEN);
        p_offset += SHA256_HASH_LEN;
        k_b_prime_hash_input[p_offset++] = (my_node_id >> 8) & 0xFF;
        k_b_prime_hash_input[p_offset++] = my_node_id & 0xFF;
        k_b_prime_hash_input[p_offset++] = (initiator_ID_A >> 8) & 0xFF;
        k_b_prime_hash_input[p_offset++] = initiator_ID_A & 0xFF;
        serialize_nonce(&current_auth_session.my_nonce, k_b_prime_hash_input + p_offset);
        p_offset += NONCE_SIZE;
        serialize_nonce(&current_auth_session.peer_nonce, k_b_prime_hash_input + p_offset);

        uint8_t K_B_prime[SHA256_HASH_LEN];
        compute_sha256_hash(k_b_prime_hash_input, sizeof(k_b_prime_hash_input), K_B_prime);
        uint8_t M_B[M_SIZE];
        xor_32_bytes(K_B_prime, h_my_z_b, M_B);

        uint8_t resp_payload[MSG2_PAYLOAD_SIZE];
        p_offset = 0;
        memcpy(resp_payload, M_B, M_SIZE);
        p_offset += M_SIZE;
        serialize_nonce(&current_auth_session.my_nonce, resp_payload + p_offset);
        p_offset += NONCE_SIZE;
        resp_payload[p_offset++] = (my_node_id >> 8) & 0xFF;
        resp_payload[p_offset++] = my_node_id & 0xFF;

        coap_set_status_code(response, CHANGED_2_04);
        coap_set_payload(response, resp_payload, sizeof(resp_payload));

        auth_state = AUTH_STATE_MA_SESSION_ESTABLISHED; // Responder is authenticated, awaiting M3 to confirm full protocol.
                                                        // For simulation, if responder sends M2, it's done its MA part.
        // The actual measurement stop for responder will be after M3 ACK.
        // However, the scheme document implies M3 is just A verifying B.
        // The provided code has M3 as an explicit message POST from A to B.
    }
    else
    {
        LOG_WARN("Client %u: Initiator %u FAILED auth (K_A mismatch).\n", my_node_id, initiator_ID_A);
        coap_set_status_code(response, UNAUTHORIZED_4_01);
        stop_and_print_auth_measurements("Responder - AuthFail M1"); // Stop on failure
    }
}

static void res_mutual_auth_msg3_ack_handler(coap_message_t *request, coap_message_t *response,
                                             uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
    LOG_INFO("Client %u (Responder): Received M3 (ACK) from Initiator ", my_node_id);
    LOG_INFO_6ADDR(&UIP_IP_BUF->srcipaddr);
    LOG_INFO_("\n");

    // Peer ID for logging was set when M1 was handled by this responder.
    stop_and_print_auth_measurements("Responder - M3 Rcvd");
    LOG_INFO("Client %u: Mutual auth with peer %u completed (I am Responder).\n", my_node_id, current_auth_session.peer_node_id);

    auth_state = AUTH_STATE_MA_SESSION_ESTABLISHED; // Session established
    one_ma_cycle_done = true;
    if (fs_measurement_active && initial_registration_complete && one_ma_cycle_done)
    {
        stop_and_print_full_scheme_measurements("Responder MA Success");
    }
    coap_set_status_code(response, CHANGED_2_04); // ACK the M3 POST
    coap_set_payload(response, (uint8_t *)"M3_ACK_OK_BY_RESPONDER", strlen("M3_ACK_OK_BY_RESPONDER"));
    process_poll(&client_auth_process);
}

/*---------------------------------------------------------------------------*/
/* CoAP Client Callback Handlers */
/* registration_response_handler & verification_response_handler: Remain the same */

void id_submission_response_handler(coap_message_t *response_from_ca)
{
    if (response_from_ca == NULL)
    {
        LOG_WARN("Client %u: CA ID submission timed out\n", my_node_id);
        auth_state = AUTH_STATE_FAILED; // Or retry
        return;
    }
    LOG_INFO("Client %u: CA response to ID submission: Code %d\n", my_node_id, response_from_ca->code);
    if (response_from_ca->code == CHANGED_2_04 || response_from_ca->code == CREATED_2_01)
    {
        LOG_INFO("Client %u: CA acknowledged ID. Waiting for initial secret.\n", my_node_id);
        auth_state = AUTH_STATE_WAITING_INITIAL_SECRET;
    }
    else
    {
        LOG_WARN("Client %u: CA ID submission failed or unexpected response.\n", my_node_id);
        auth_state = AUTH_STATE_FAILED; // Or retry
    }
}

/* mutual_auth_msg2_response_handler: UPDATED for state and measurement */
void mutual_auth_msg2_response_handler(coap_message_t *response_from_peer)
{
    if (auth_state != AUTH_STATE_MA_WAIT_M2)
    { /* ... */
        return;
    }
    const uint8_t *payload;
    if (response_from_peer == NULL)
    {                                                               /* ... M1 timeout handling ... */
        stop_and_print_auth_measurements("Initiator - M1 Timeout"); // Stop on failure
        current_auth_session.M1_send_retries++;
        auth_state = AUTH_STATE_MA_INITIATE_M1; // Retry M1
        process_poll(&client_auth_process);
        return;
    }
    if (response_from_peer->code != CHANGED_2_04)
    {                                                                /* ... M1 error handling ... */
        stop_and_print_auth_measurements("Initiator - M1 ErrorRsp"); // Stop on failure
        current_auth_session.M1_send_retries++;
        auth_state = AUTH_STATE_MA_INITIATE_M1; // Retry M1
        process_poll(&client_auth_process);
        return;
    }
    int len = coap_get_payload(response_from_peer, &payload);
    if (len != MSG2_PAYLOAD_SIZE)
    {                                                              /* ... M2 payload error ... */
        stop_and_print_auth_measurements("Initiator - M2 BadLen"); // Stop on failure
        auth_state = AUTH_STATE_MA_DISCOVER_PEER;
        process_poll(&client_auth_process);
        return;
    }

    uint8_t received_M_B[M_SIZE];
    uint16_t responder_ID_B;
    int p_offset = 0;
    memcpy(received_M_B, payload, M_SIZE);
    p_offset += M_SIZE;
    deserialize_nonce(payload + p_offset, &current_auth_session.peer_nonce);
    p_offset += NONCE_SIZE; // Peer's Nonce_B
    responder_ID_B = (payload[p_offset] << 8) | payload[p_offset + 1];

    if (responder_ID_B != current_auth_session.peer_node_id)
    { /* ... ID mismatch ... */
        stop_and_print_auth_measurements("Initiator - M2 IDMismatch");
        auth_state = AUTH_STATE_MA_DISCOVER_PEER;
        process_poll(&client_auth_process);
        return;
    }
    if (!is_nonce_fresh(&current_auth_session.peer_nonce))
    { /* ... stale Nonce_B ... */
        stop_and_print_auth_measurements("Initiator - M2 NonceStale");
        auth_state = AUTH_STATE_MA_DISCOVER_PEER;
        process_poll(&client_auth_process);
        return;
    }

    // Node A computes its Z_A
    uint32_t my_z_a = mod_exp(my_witness_w, my_secret_x_ca, current_rsa_n);
    // LOG_INFO("Client %u (Initiator): My Z_A = %lu for MA (W=%lu, Xca=%lu, N=%lu)\n", my_node_id, my_z_a, my_witness_w, my_secret_x_ca, current_rsa_n);
    if (my_z_a != current_z_global_from_ca && initial_registration_complete)
    {
        LOG_WARN("Client %u (Initiator): My computed Z_A (%lu) != CA's Z_glob (%lu) for MA!\n",
                 my_node_id,
                 (unsigned long)my_z_a,
                 (unsigned long)current_z_global_from_ca);
    }

    uint8_t z_a_bytes[4];
    serialize_u32(my_z_a, z_a_bytes);
    uint8_t h_my_z_a[SHA256_HASH_LEN];
    compute_sha256_hash(z_a_bytes, 4, h_my_z_a);

    // Verify K_B'
    uint8_t k_b_prime_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE + NONCE_SIZE];
    p_offset = 0;
    memcpy(k_b_prime_hash_input, h_my_z_a, SHA256_HASH_LEN);
    p_offset += SHA256_HASH_LEN;
    k_b_prime_hash_input[p_offset++] = (responder_ID_B >> 8) & 0xFF;
    k_b_prime_hash_input[p_offset++] = responder_ID_B & 0xFF;
    k_b_prime_hash_input[p_offset++] = (my_node_id >> 8) & 0xFF;
    k_b_prime_hash_input[p_offset++] = my_node_id & 0xFF;
    serialize_nonce(&current_auth_session.peer_nonce, k_b_prime_hash_input + p_offset);
    p_offset += NONCE_SIZE;                                                           // Nonce_B
    serialize_nonce(&current_auth_session.my_nonce, k_b_prime_hash_input + p_offset); // My Nonce_A

    uint8_t expected_K_B_prime[SHA256_HASH_LEN];
    compute_sha256_hash(k_b_prime_hash_input, sizeof(k_b_prime_hash_input), expected_K_B_prime);
    uint8_t actual_K_B_prime[SHA256_HASH_LEN];
    xor_32_bytes(received_M_B, h_my_z_a, actual_K_B_prime);

    if (memcmp(actual_K_B_prime, expected_K_B_prime, SHA256_HASH_LEN) == 0)
    {
        LOG_INFO("Client %u: Responder %u authenticated!\n", my_node_id, responder_ID_B);
        auth_state = AUTH_STATE_MA_SEND_M3; // Trigger sending M3 (POST)
    }
    else
    {
        LOG_WARN("Client %u: Responder %u FAILED auth (K_B' mismatch).\n", my_node_id, responder_ID_B);
        stop_and_print_auth_measurements("Initiator - M2 VerifyFail"); // Stop on failure
        current_auth_session.M1_send_retries++;
        auth_state = AUTH_STATE_MA_INITIATE_M1; // Retry M1
    }
    process_poll(&client_auth_process);
}

/* mutual_auth_msg3_ack_final_response_handler: UPDATED for measurement and state */
void mutual_auth_msg3_final_ack_handler(coap_message_t *response_from_peer_m3_ack)
{
    if (auth_state != AUTH_STATE_MA_SEND_M3)
    { /* ... unexpected state ... */
        return;
    }

    bool success = false;
    if (response_from_peer_m3_ack == NULL)
    {
        LOG_WARN("Client %u (Initiator): M3 POST to Node %u timed out.\n", my_node_id, current_auth_session.peer_node_id);
        success = true; // Protocol "mostly" complete from initiator's crypto view
    }
    else
    {
        LOG_INFO("Client %u (Initiator): CoAP ACK for M3 from Node %u: Code %d\n", my_node_id, current_auth_session.peer_node_id, response_from_peer_m3_ack->code);
        if (response_from_peer_m3_ack->code == CHANGED_2_04)
            success = true;
    }

    if (success)
    {
        stop_and_print_auth_measurements("Initiator - M3 ACK Rcvd/Timeout");
        LOG_INFO("Client %u: Mutual auth with peer %u completed (I am Initiator).\n", my_node_id, current_auth_session.peer_node_id);
        auth_state = AUTH_STATE_MA_SESSION_ESTABLISHED;
        one_ma_cycle_done = true;
        if (fs_measurement_active && initial_registration_complete && one_ma_cycle_done)
        {
            stop_and_print_full_scheme_measurements("Initiator MA Success");
        }
    }
    else
    {
        // M3 ACK process failed more severely, might retry MA
        LOG_WARN("Client %u: M3 ACK process with Node %u had issues.\n", my_node_id, current_auth_session.peer_node_id);
        auth_state = AUTH_STATE_MA_DISCOVER_PEER; // Back to finding a peer
    }
    process_poll(&client_auth_process);
}

/*---------------------------------------------------------------------------*/
PROCESS_THREAD(client_auth_process, ev, data)
{
    static struct etimer general_timer;
    static coap_message_t coap_req[1];

    PROCESS_BEGIN();

    my_node_id = node_id;
    auth_state = AUTH_STATE_INIT;
    LOG_INFO("=== ADAPTIVE CLIENT NODE %u STARTING ===\n", my_node_id);
    start_full_scheme_measurements(); // Start FS measurement at the very beginning

    // Activate CoAP resources
    coap_activate_resource(&res_initial_secret, "auth/receive_initial_secret");
    coap_activate_resource(&res_witness_update, "auth/receive_witness_update");
    coap_activate_resource(&res_mutual_auth_msg1, "auth/mutual/msg1");
    coap_activate_resource(&res_mutual_auth_msg3_ack, "auth/mutual/msg3_ack"); // Responder receives M3 here

    auth_state = AUTH_STATE_DISCOVERING_CA;
    etimer_set(&general_timer, (random_rand() % (CLOCK_SECOND * 2)) + CLOCK_SECOND * 1);

    while (1)
    {
        PROCESS_WAIT_EVENT();

        if (ev == PROCESS_EVENT_TIMER && data == &general_timer)
        {
            if (initial_registration_complete && one_ma_cycle_done && auth_state == AUTH_STATE_MA_SESSION_ESTABLISHED)
            {
                LOG_INFO("Client %u: Initial reg and one MA cycle complete. Idling for updates.\n", my_node_id);
                auth_state = AUTH_STATE_OPERATIONAL_IDLE; // Stay operational for updates
                // Full scheme measurement might have already stopped. Or stop it here if it hasn't.
                if (fs_measurement_active)
                {
                    stop_and_print_full_scheme_measurements("Reg+MA Cycle Done, Idling");
                }
                // Set a long timer to keep process alive for updates, or rely on CoAP server
                etimer_set(&general_timer, CLOCK_SECOND * 300); // Long idle
                continue;
            }

            if (auth_state == AUTH_STATE_DISCOVERING_CA)
            {
                if (NETSTACK_ROUTING.node_is_reachable() && NETSTACK_ROUTING.get_root_ipaddr(&ca_ipaddr))
                {
                    LOG_INFO("Client %u: Discovered CA: ", my_node_id);
                    print_route_info();
                    LOG_INFO_6ADDR(&ca_ipaddr);
                    LOG_INFO_("\n");
                    uip_ipaddr_copy(&ca_endpoint.ipaddr, &ca_ipaddr);
                    ca_endpoint.port = UIP_HTONS(COAP_DEFAULT_PORT);
                    ca_endpoint.secure = 0;
                    ca_discovered = true;
                    auth_state = AUTH_STATE_SENDING_ID_TO_CA;
                    etimer_set(&general_timer, CLOCK_SECOND / 10);
                }
                else
                {
                    LOG_INFO("Client %u: Discovering CA...\n", my_node_id);
                    etimer_set(&general_timer, REGISTRATION_INTERVAL / 2);
                }
            }
            else if (auth_state == AUTH_STATE_SENDING_ID_TO_CA)
            {
                if (ca_discovered)
                {
                    LOG_INFO("Client %u: Sending ID to CA...\n", my_node_id);
                    uint8_t id_payload[2];
                    id_payload[0] = (my_node_id >> 8) & 0xFF;
                    id_payload[1] = my_node_id & 0xFF;

                    coap_init_message(coap_req, COAP_TYPE_CON, COAP_POST, 0);
                    coap_set_header_uri_path(coap_req, "auth/register");
                    coap_set_payload(coap_req, id_payload, sizeof(id_payload));
                    COAP_BLOCKING_REQUEST(&ca_endpoint, coap_req, id_submission_response_handler);
                    // Handler updates state to WAITING_INITIAL_SECRET or FAILED
                    if (auth_state == AUTH_STATE_WAITING_INITIAL_SECRET)
                    {
                        etimer_set(&general_timer, CLOCK_SECOND * 2); // Wait for CA to send params
                    }
                    else
                    {
                        etimer_set(&general_timer, REGISTRATION_INTERVAL); // Retry sending ID
                    }
                }
                else
                {
                    auth_state = AUTH_STATE_DISCOVERING_CA;
                    etimer_restart(&general_timer);
                }
            }
            else if (auth_state == AUTH_STATE_WAITING_INITIAL_SECRET)
            {
                LOG_INFO("Client %u: Still waiting for initial secret from CA...\n", my_node_id);
                etimer_set(&general_timer, CLOCK_SECOND * 5); // Keep waiting
            }
            else if (auth_state == AUTH_STATE_OPERATIONAL_IDLE)
            {
                if (wu_measurement_pending && !wu_measurement_active)
                {
                    // Only start if we are truly idle and expecting an update
                    // And if CA has actually performed an update (e.g. after node 56 joins or node 15 deleted)
                    // This requires some knowledge/synchronization or a trigger from CA.
                    // For simplicity here, we'll assume if it's pending, we start.
                    // A more robust way would be to only start if you know an update is imminent.
                    // start_witness_update_measurements();
                }
                else if (!wu_measurement_active && initial_registration_complete)
                {
                    // If not measuring WU, and initial setup done, consider arming for next WU
                    // This logic depends on how many WUs you want to measure.
                    // For measuring just the *first* WU after a certain event:
                    arm_witness_update_measurement(); // Arm for the *next* one
                }

                if (initial_registration_complete && one_ma_cycle_done && !wu_measurement_active && !wu_measurement_pending)
                {
                    // Example: Arm after first MA cycle is done and no WU measurement is active/pending
                    // This ensures you capture the WU that happens due to node 56 addition or node 15 deletion
                    if (my_node_id != 15 && my_node_id != 56)
                    { // Nodes being added/deleted don't measure their *own* update event this way
                        arm_witness_update_measurement();
                    }
                }
                if (initial_registration_complete && !one_ma_cycle_done)
                { // Ready for first MA
                    // Even nodes initiate
                    if (my_node_id >= MIN_CLIENT_NODE_ID && my_node_id <= MAX_CLIENT_NODE_ID && (my_node_id % 2 == 0))
                    {
                        LOG_INFO("Client %u: Initiator. Moving to discover peer for MA.\n", my_node_id);
                        auth_state = AUTH_STATE_MA_DISCOVER_PEER;
                        overall_mutual_auth_partner_search_retries = 0;
                        etimer_set(&general_timer, MUTUAL_AUTH_INIT_DELAY + (random_rand() % CLOCK_SECOND));
                    }
                    else
                    {
                        LOG_INFO("Client %u: Responder. Idling for M1 or CA updates.\n", my_node_id);
                        etimer_set(&general_timer, CLOCK_SECOND * 300); // Long idle for responders
                    }
                }
                else
                { // MA done or not an initiator, just idle for CA updates
                    LOG_INFO("Client %u: Operational Idle. Waiting for CA updates or MA requests.\n", my_node_id);
                    etimer_set(&general_timer, CLOCK_SECOND * 300); // Long idle
                }
            }
            else if (auth_state == AUTH_STATE_MA_DISCOVER_PEER)
            {
                if (overall_mutual_auth_partner_search_retries >= MUTUAL_AUTH_RETRY_MAX * 2)
                { // Overall limit
                    LOG_WARN("Client %u: Max overall MA peer search retries. Stopping MA.\n", my_node_id);
                    one_ma_cycle_done = true; // Mark as done to prevent further attempts
                    auth_state = AUTH_STATE_OPERATIONAL_IDLE;
                    if (fs_measurement_active)
                        stop_and_print_full_scheme_measurements("MA Retries Exhausted");
                    etimer_set(&general_timer, CLOCK_SECOND * 300);
                    continue;
                }
                if (discover_peer_to_authenticate_with())
                {
                    auth_state = AUTH_STATE_MA_INITIATE_M1;
                    etimer_set(&general_timer, CLOCK_SECOND / 2);
                }
                else
                {
                    overall_mutual_auth_partner_search_retries++;
                    auth_state = AUTH_STATE_OPERATIONAL_IDLE; // Back to idle to re-evaluate
                    etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL);
                }
            }
            else if (auth_state == AUTH_STATE_MA_INITIATE_M1)
            {

                if (!initial_registration_complete)
                {
                    auth_state = AUTH_STATE_OPERATIONAL_IDLE;
                    etimer_restart(&general_timer);
                    continue;
                }
                if (current_auth_session.M1_send_retries < MUTUAL_AUTH_RETRY_MAX)
                {
                    if (current_auth_session.M1_send_retries == 0)
                        start_auth_measurements(); // START MA (Initiator)

                    LOG_INFO("Client %u (Initiator): Sending M1 to %u (attempt %u)\n", my_node_id, current_auth_session.peer_node_id, current_auth_session.M1_send_retries + 1);
                    generate_nonce(&current_auth_session.my_nonce);
                    uint32_t my_z_a = mod_exp(my_witness_w, my_secret_x_ca, current_rsa_n);
                    // ... (rest of M1 prep: H(Z_A), K_A, M_A, payload) ...
                    uint8_t z_a_bytes[4];
                    serialize_u32(my_z_a, z_a_bytes);
                    uint8_t h_my_z_a[SHA256_HASH_LEN];
                    compute_sha256_hash(z_a_bytes, 4, h_my_z_a);
                    uint8_t k_a_hash_input[SHA256_HASH_LEN + ID_SIZE + ID_SIZE + NONCE_SIZE];
                    int p = 0;
                    memcpy(k_a_hash_input, h_my_z_a, SHA256_HASH_LEN);
                    p += SHA256_HASH_LEN;
                    k_a_hash_input[p++] = (my_node_id >> 8) & 0xFF;
                    k_a_hash_input[p++] = my_node_id & 0xFF;
                    k_a_hash_input[p++] = (current_auth_session.peer_node_id >> 8) & 0xFF;
                    k_a_hash_input[p++] = current_auth_session.peer_node_id & 0xFF;
                    serialize_nonce(&current_auth_session.my_nonce, k_a_hash_input + p);
                    uint8_t K_A[SHA256_HASH_LEN];
                    compute_sha256_hash(k_a_hash_input, sizeof(k_a_hash_input), K_A);
                    uint8_t M_A[M_SIZE];
                    xor_32_bytes(K_A, h_my_z_a, M_A);
                    uint8_t m1_payload[MSG1_PAYLOAD_SIZE];
                    p = 0;
                    memcpy(m1_payload, M_A, M_SIZE);
                    p += M_SIZE;
                    serialize_nonce(&current_auth_session.my_nonce, m1_payload + p);
                    p += NONCE_SIZE;
                    m1_payload[p++] = (my_node_id >> 8) & 0xFF;
                    m1_payload[p++] = my_node_id & 0xFF;

                    coap_init_message(coap_req, COAP_TYPE_CON, COAP_POST, 0);
                    coap_set_header_uri_path(coap_req, "auth/mutual/msg1");
                    coap_set_payload(coap_req, m1_payload, sizeof(m1_payload));
                    auth_state = AUTH_STATE_MA_WAIT_M2;
                    COAP_BLOCKING_REQUEST(&peer_endpoint, coap_req, mutual_auth_msg2_response_handler);
                    // Handler updates state. If still WAIT_M2 -> timeout.
                    if (auth_state == AUTH_STATE_MA_WAIT_M2)
                    {                                                             // Timeout occurred in handler
                        etimer_set(&general_timer, MUTUAL_AUTH_ATTEMPT_INTERVAL); // Will re-enter INITIATE_M1 and retry
                    }
                    else if (auth_state == AUTH_STATE_MA_SEND_M3 || auth_state == AUTH_STATE_MA_SESSION_ESTABLISHED)
                    {
                        etimer_set(&general_timer, CLOCK_SECOND / 4); // Process M3 send or completion quickly
                    }
                    else
                    { // Other failure, back to peer discovery
                        etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL);
                    }
                }
                else
                { // Max M1 retries for this peer
                    LOG_WARN("Client %u: Max M1 retries to %u. Discover new peer.\n", my_node_id, current_auth_session.peer_node_id);
                    overall_mutual_auth_partner_search_retries++;
                    auth_state = AUTH_STATE_MA_DISCOVER_PEER;
                    etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL);
                }
            }
            // AUTH_STATE_MA_WAIT_M2 timer logic: Handled by COAP_BLOCKING_REQUEST timeout path in M1
            else if (auth_state == AUTH_STATE_MA_SESSION_ESTABLISHED)
            {
                LOG_INFO("Client %u: MA Session Established. Idling.\n", my_node_id);
                auth_state = AUTH_STATE_OPERATIONAL_IDLE;       // Go back to operational idle
                etimer_set(&general_timer, CLOCK_SECOND * 300); // Long idle
            }
            else if (auth_state == AUTH_STATE_FAILED)
            {
                LOG_WARN("Client %u: Auth process failed. Resetting.\n", my_node_id);
                initial_registration_complete = false;
                ca_discovered = false;
                one_ma_cycle_done = false;
                // Potentially stop full scheme measurement if it was running and failed early
                if (fs_measurement_active)
                    stop_and_print_full_scheme_measurements("Auth Process Failed");
                auth_state = AUTH_STATE_DISCOVERING_CA;
                etimer_set(&general_timer, REGISTRATION_INTERVAL * 2);
            }
        } // End Timer Event

        else if (ev == PROCESS_EVENT_TIMER && data == &wu_stop_delay_timer)
        {
            if (stop_wu_measurement_now && ack_tx_delay_pending)
            {
                LOG_INFO("Client %u: Short delay for ACK TX complete. Stopping WU event measurement.\n", my_node_id);
                stop_and_print_witness_update_measurements("Success - WU Event (incl. ACK delay)");
                stop_wu_measurement_now = false;
                ack_tx_delay_pending = false;
                // No re-arming here, measurement will start again on next WU received in handler
            }
        }

        if (ev == PROCESS_EVENT_POLL)
        {

            if (stop_wu_measurement_now && !ack_tx_delay_pending)
            { // Check specific flag
                LOG_INFO("Client %u: WU Handler finished. Setting short delay to capture ACK TX.\n", my_node_id);
                
                etimer_set(&wu_stop_delay_timer, CLOCK_SECOND / 25); // ~10ms, should be ample
                ack_tx_delay_pending = true;
                // stop_wu_measurement_now remains true until timer fires
            }

            // if (wu_measurement_active && auth_state == AUTH_STATE_OPERATIONAL_IDLE)
            // {
            //     // Check if the poll is because a WU was just processed
            //     // We infer this because the handler polls and sets state to OPERATIONAL_IDLE.
            //     // A more explicit flag from the handler might be cleaner.
            //     LOG_INFO("Client %u: WU Handler finished, stopping WU event measurement.\n", my_node_id);
            //     stop_and_print_witness_update_measurements("Success - Event Complete");
            //     // Optionally, re-arm for the next one if you want to measure multiple WU events
            //     arm_witness_update_measurement();
            // }
            if (auth_state == AUTH_STATE_MA_SEND_M3)
            {
                LOG_INFO("Client %u (Initiator): Sending M3 (POST ACK) to Node %u\n", my_node_id, current_auth_session.peer_node_id);
                static coap_message_t m3_post_req[1];                          // Make static if used across polls, or re-init
                coap_init_message(m3_post_req, COAP_TYPE_CON, COAP_POST, 0);   // CON for reliability of M3
                coap_set_header_uri_path(m3_post_req, "auth/mutual/msg3_ack"); // Responder listens here
                char *m3_payload_str = "M3_FROM_INITIATOR_OK";
                coap_set_payload(m3_post_req, (uint8_t *)m3_payload_str, strlen(m3_payload_str));
                COAP_BLOCKING_REQUEST(&peer_endpoint, m3_post_req, mutual_auth_msg3_final_ack_handler);
                // Handler updates state to SESSION_ESTABLISHED or DISCOVER_PEER
                if (auth_state == AUTH_STATE_MA_SESSION_ESTABLISHED)
                {
                    etimer_set(&general_timer, CLOCK_SECOND / 4); // Quickly process completion
                }
                else
                {
                    etimer_set(&general_timer, MUTUAL_AUTH_PEER_DISCOVERY_INTERVAL);
                }
            }
        } // End Poll Event
    } // End while(1)
    PROCESS_END();
}