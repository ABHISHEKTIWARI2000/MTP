/*
 * coap-client.c  –  Nodes 81-90  (authenticated by Auth-Server Node 2)
 *
 * FIXES applied
 * ─────────────
 * FIX 3 – Auth reply is now 35 bytes (was 34).  Byte [34] carries
 *          R_d_prime from the AS so both sides derive K_GW-D using the
 *          same value: K_GW-D = H(R_d_prime || m_new).
 *          client_auth_handler updated accordingly.
 *
 * FIX 4 – The key-exchange + data phase (else-if auth==1) is now
 *          uncommented and active.  After auth=1 is set the next timer
 *          tick sends keyupdate to the GW followed by sensor data,
 *          using K_GW_D_16 (the established session key).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "contiki.h"
#include "contiki-net.h"
#include "coap-engine.h"
#include "aes.h"
#include "lib/sha256.h"
#include "coap-blocking-api.h"
#include "net/mac/tsch/tsch.h"
#include "sys/node-id.h"
#include "net/ipv6/uip-debug.h"
#include "net/ipv6/uiplib.h"
#include "net/ipv6/uip-ds6.h"
#include "sys/energest.h"
#include "net/routing/routing.h"
#include "net/routing/rpl-lite/rpl.h"

#define LOG_MODULE "client-81-90"
#define LOG_LEVEL  LOG_LEVEL_INFO
#include "sys/log.h"

#define CURRENT_CPU    1.8e-3
#define CURRENT_LPM    0.0545e-3
#define CURRENT_TX     17.4e-3
#define CURRENT_RX     18.8e-3
#define SUPPLY_VOLTAGE 3.0

/* ════════════════════════════════════════════════════════════
 * BAPUF  –  Device-side
 * ════════════════════════════════════════════════════════════ */
static uint8_t W1_d[64];
static uint8_t W2_d[64];

static void init_bapuf_weights_device(void)
{
    int i;
    for(i = 0; i < 64; i++) {
        W1_d[i] = (uint8_t)((random_rand() % 9) + 1);
        W2_d[i] = (uint8_t)((random_rand() % 9) + 1);
    }
    LOG_DBG("Node %u: device BAPUF weights initialised\n", node_id);
}

static uint8_t arbiter_puf_bit_d(uint8_t challenge, uint8_t weight[64])
{
    int i, total_delay = 0;
    for(i = 0; i < 64; i++) {
        total_delay += (challenge == 1) ? weight[i] : (10 - weight[i]);
    }
    return (total_delay > (64 * 5)) ? 1 : 0;
}

static uint8_t BAPUF_D(uint8_t challenge, uint8_t SEL)
{
    return arbiter_puf_bit_d(challenge, (SEL == 0) ? W1_d : W2_d);
}

/* ── Protocol state ── */
static uint8_t id_d;
static uint8_t id_as = 3;        /* Auth-Server = Node 2 */

static uint8_t y_d    = 2;
static uint8_t c_as_d = 3;
static uint8_t c_d;
static uint8_t SEL_d;
static uint8_t m_d;
static uint8_t R_d;
static uint8_t R_d_prime;        /* FIX 3: received from AS in auth reply */
static uint8_t ts_1 = 0;

static uint8_t K_GW_D_full[32];
static uint8_t K_GW_D_16[16];

uint8_t k_as_d[16] = {
    0x67, 0x61, 0x74, 0x73, 0x20, 0x6D, 0x79, 0x20,
    0x4B, 0x75, 0x6F, 0x67, 0x20, 0x46, 0x75, 0x00
};

/* DH key-update parameters (must match coap-gateway.c) */
static uint8_t g = 5, p = 23, a = 5;

/* Recovery trigger for motes 81-85 */
static uint8_t force_recovery = 0;

static uint8_t reg   = 0;
static uint8_t auth  = 0;
static uint8_t count = 0;

static uint8_t payload[16], hpayload[35]; /* FIX 3: 35 bytes */

static coap_endpoint_t server_ep1;   /* AS Node 2 */
static coap_endpoint_t server_ep2;   /* GW Node 1 */

double cpu_reg, energy_reg, cpu_auth, energy_auth;

static void print_energest(double *cpu, double *energy)
{
    energest_flush();
    unsigned long ct = energest_type_time(ENERGEST_TYPE_CPU);
    unsigned long lt = energest_type_time(ENERGEST_TYPE_LPM);
    unsigned long tt = energest_type_time(ENERGEST_TYPE_TRANSMIT);
    unsigned long rt = energest_type_time(ENERGEST_TYPE_LISTEN);
    *cpu    = ct / (double)ENERGEST_SECOND;
    *energy = (*cpu)                       * CURRENT_CPU * SUPPLY_VOLTAGE
            + (lt/(double)ENERGEST_SECOND) * CURRENT_LPM * SUPPLY_VOLTAGE
            + (tt/(double)ENERGEST_SECOND) * CURRENT_TX  * SUPPLY_VOLTAGE
            + (rt/(double)ENERGEST_SECOND) * CURRENT_RX  * SUPPLY_VOLTAGE;
}

static void setup_endpoints(void)
{
    uip_ipaddr_t a1, a2;
    uip_ip6addr_u8(&a1,                         /* AS Node 2 */
                   0xfd,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
                   0x02,0x03,0x00,0x03,0x00,0x03,0x00,0x03);
    uip_ipaddr_copy(&server_ep1.ipaddr, &a1);
    server_ep1.port = UIP_HTONS(COAP_DEFAULT_PORT);
    server_ep1.secure = 0;

    uip_ip6addr_u8(&a2,                         /* GW Node 1 */
                   0xfd,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
                   0x02,0x01,0x00,0x01,0x00,0x01,0x00,0x01);
    uip_ipaddr_copy(&server_ep2.ipaddr, &a2);
    server_ep2.port = UIP_HTONS(COAP_DEFAULT_PORT);
    server_ep2.secure = 0;
}

static void client_reg_handler(coap_message_t *response)
{
    const uint8_t *chunk;
    if(!response || coap_get_payload(response, &chunk) != 16) return;
    memcpy(payload, chunk, 16);
    printf("\n[%u] reg: challenge payload received", id_d);
}

static void client_reg1_handler(coap_message_t *response)
{
    const uint8_t *chunk;
    if(coap_get_payload(response, &chunk)) {
        reg = 1;
        printf("\n[%u] reg1: %s", id_d, chunk);
    }
}

/*
 * FIX 3 – Auth reply is now 35 bytes:
 *   [0]    = ID_AS  (ACK marker)
 *   [1-32] = m^H    (masked new session random)
 *   [33]   = ts2
 *   [34]   = R_d_prime  ← NEW: agreed R value for K_GW-D derivation
 */
static void client_auth_handler(coap_message_t *response)
{
    const uint8_t *chunk;
    if(!response || coap_get_payload(response, &chunk) != 35) {
        printf("\n[%u] auth: bad/no response (expected 35 bytes)", id_d);
        return;
    }
    memcpy(hpayload, chunk, 35);
    printf("\n[%u] auth: Ack=%u ts2=%u R_d_prime=%u",
           id_d, hpayload[0], hpayload[33], hpayload[34]);
}

static void client_key_update_handler(coap_message_t *response)
{
    const uint8_t *chunk;
    if(!response || coap_get_payload(response, &chunk) != 16) {
        printf("\n[%u] keyupdate: no/bad response", id_d); return;
    }
    memcpy(payload, chunk, 16);
    struct AES_ctx ctx;
    AES_init_ctx(&ctx, K_GW_D_16);
    AES_ECB_decrypt(&ctx, payload);
    uint8_t beta = payload[0];
    K_GW_D_full[0] = (beta ^ a) % p;
    memcpy(K_GW_D_16, K_GW_D_full, 16);
    printf("\n[%u] keyupdate: beta=%u new_K[0]=%u", id_d, beta, K_GW_D_full[0]);
}

static void client_data_handler(coap_message_t *response)
{
    const uint8_t *chunk;
    int len = coap_get_payload(response, &chunk);
    if(!response || len == 0) printf("\n[%u] data: no ACK", id_d);
    else                       printf("\n[%u] data: GW ACK=%u", id_d, chunk[0]);
}

PROCESS(er_example_client, "CoAP Client 81-90");
AUTOSTART_PROCESSES(&er_example_client);

static struct etimer et;
static coap_message_t request[1];

PROCESS_THREAD(er_example_client, ev, data)
{
    PROCESS_BEGIN();

    init_bapuf_weights_device();

    NETSTACK_ROUTING.init();

    rpl_dag_t *dag = rpl_get_any_dag();
    if(dag) {
        char buf[UIPLIB_IPV6_MAX_STR_LEN];
        uiplib_ipaddr_snprint(buf, sizeof(buf), &dag->prefix_info.prefix);
        LOG_DBG("DAG %s\n", buf);
    }
    for(int i = 0; i < UIP_DS6_ADDR_NB; i++) {
        if(uip_ds6_if.addr_list[i].isused &&
           uip_ds6_if.addr_list[i].state == ADDR_PREFERRED) {
            LOG_INFO("Node %u addr: ", node_id);
            LOG_INFO_6ADDR(&uip_ds6_if.addr_list[i].ipaddr);
            LOG_INFO_("\n"); break;
        }
    }

    setup_endpoints();
    etimer_set(&et, CLOCK_SECOND * 5);

    while(1) {
        PROCESS_YIELD();
        if(!etimer_expired(&et)) continue;

        id_d = (uint8_t)node_id;

        /* ═══ PHASE 1: ENROLLMENT ════════════════════════════════ */
        if(reg == 0) {
            print_energest(&cpu_reg, &energy_reg);

            memset(payload, 0, 16);
            payload[0] = id_d;
            struct AES_ctx ctx;
            AES_init_ctx(&ctx, k_as_d);
            AES_ECB_encrypt(&ctx, payload);

            coap_init_message(request, COAP_TYPE_CON, COAP_GET, 0);
            coap_set_header_uri_path(request, "test/reg");
            coap_set_payload(request, payload, 16);
            printf("\n[%u] sending reg → AS-2", id_d);
            COAP_BLOCKING_REQUEST(&server_ep1, request, client_reg_handler);

            AES_init_ctx(&ctx, k_as_d);
            AES_ECB_decrypt(&ctx, payload);
            c_d   = payload[0];
            m_d   = payload[1];
            SEL_d = payload[2];
            printf("\n[%u] reg decoded: c_d=%u m_d=%u SEL=%u", id_d, c_d, m_d, SEL_d);

            R_d = BAPUF_D(c_d, SEL_d);
            printf("\n[%u] R_d=%u", id_d, R_d);

            memset(payload, 0, 16);
            payload[0] = id_d;
            payload[1] = y_d;
            payload[2] = R_d;
            payload[3] = c_as_d;
            AES_init_ctx(&ctx, k_as_d);
            AES_ECB_encrypt(&ctx, payload);

            coap_init_message(request, COAP_TYPE_CON, COAP_GET, 1);
            coap_set_header_uri_path(request, "test/reg1");
            coap_set_payload(request, payload, 16);
            printf("\n[%u] sending reg1 → AS-2", id_d);
            COAP_BLOCKING_REQUEST(&server_ep1, request, client_reg1_handler);

            print_energest(&cpu_reg, &energy_reg);
             printf("\n The CPU time and energy at the end of registration %u for client %u are %f and %f",count,id_d,(cpu_reg),(energy_reg));

        /* ═══ PHASE 2: AUTHENTICATION + KEY EXCHANGE ════════════ */
        } else if(auth == 0 && count < 1) {
            print_energest(&cpu_reg, &energy_reg);

            /* Nodes 81-85 intentionally corrupt auth response to trigger recovery */
            force_recovery = 1;

            R_d = BAPUF_D(c_d, SEL_d);

            uint8_t R_d_auth = R_d;
            if(force_recovery) {
                printf("\n[%u] FORCING RECOVERY (corrupting R_d_auth)", id_d);
                R_d_auth ^= 1;
            }

            uint8_t Y_d_H[32];
            SHA256_CTX sha;
            sha256_init(&sha);
            sha256_update(&sha, &y_d, 1);
            sha256_final(&sha, Y_d_H);

            uint8_t inner[35];
            memset(inner, 0, 35);
            inner[0] = R_d_auth;
            inner[1] = m_d;
            inner[2] = id_d;
            inner[3] = ts_1;

            uint8_t h_inner[32];
            sha256_init(&sha);
            sha256_update(&sha, inner, 35);
            sha256_final(&sha, h_inner);

            uint8_t Y_AS_H[32];
            for(int i = 0; i < 32; i++) Y_AS_H[i] = Y_d_H[i] ^ h_inner[i];

            hpayload[0] = id_d;
            memcpy(hpayload + 1, Y_AS_H, 32);
            hpayload[33] = ts_1;

            coap_init_message(request, COAP_TYPE_CON, COAP_POST, 2);
            coap_set_header_uri_path(request, "test/auth");
            coap_set_payload(request, hpayload, 34);
            printf("\n[%u] sending auth → AS-2", id_d);
            COAP_BLOCKING_REQUEST(&server_ep1, request, client_auth_handler);

            count++;
            print_energest(&cpu_auth, &energy_auth);
             printf("\n The CPU time and energy at the end of authentication %u for client %u are %f and %f",count,id_d,(cpu_auth-cpu_reg),(energy_auth-energy_reg));

            print_energest(&cpu_reg, &energy_reg);

            /* Verify ACK = ID_AS */
            if(hpayload[0] != id_as) {
                printf("\n[%u] auth: unexpected ACK %u", id_d, hpayload[0]);
                etimer_reset(&et); continue;
            }

            /* ── Key derivation ──────────────────────────────────
             *
             * FIX 3: use R_d_prime received from AS (hpayload[34])
             *        instead of the local R_d.  This guarantees both
             *        sides feed the same first byte into H(R_d'||m_new).
             */
            R_d_prime = hpayload[34];           /* FIX 3 */

            uint8_t m_H[32];
            memcpy(m_H, hpayload + 1, 32);
            uint8_t ts2 = hpayload[33];

            sha256_init(&sha);
            sha256_update(&sha, &y_d, 1);
            sha256_final(&sha, Y_d_H);

            uint8_t mask_in[68];
            memset(mask_in, 0, 68);
            memcpy(mask_in, Y_d_H, 32);
            mask_in[32] = m_d;
            mask_in[33] = R_d_prime;            /* FIX 3: use agreed value */
            mask_in[34] = id_as;
            mask_in[35] = id_d;
            mask_in[36] = ts2;

            uint8_t mask[32];
            sha256_init(&sha);
            sha256_update(&sha, mask_in, 68);
            sha256_final(&sha, mask);

            uint8_t m_new[32];
            for(int i = 0; i < 32; i++) m_new[i] = m_H[i] ^ mask[i];
            m_d = m_new[0];

            uint8_t kgwd_in[33];
            kgwd_in[0] = R_d_prime;             /* FIX 3: use agreed value */
            memcpy(kgwd_in + 1, m_new, 32);

            sha256_init(&sha);
            sha256_update(&sha, kgwd_in, 33);
            sha256_final(&sha, K_GW_D_full);
            memcpy(K_GW_D_16, K_GW_D_full, 16);

            auth = 1;

            print_energest(&cpu_auth, &energy_auth);
             printf("\n The CPU time and energy at the end of session key sharing %u for client %u are %f and %f",count,id_d,(cpu_auth-cpu_reg),(energy_auth-energy_reg));

        /* ═══ PHASE 3: KEY UPDATE + DATA  (FIX 4 – uncommented) ══ */
        } else if(auth == 1) {
            print_energest(&cpu_reg, &energy_reg);

            /* DH key-update: send alpha = (g ^ a) % p, encrypted with K_GW-D */
            uint8_t alpha = (g ^ a) % p;
            printf("\n[%u] keyupdate: alpha=%u", id_d, alpha);

            memset(payload, 0, 16);
            payload[1] = alpha;
            struct AES_ctx ctx;
            AES_init_ctx(&ctx, K_GW_D_16);
            AES_ECB_encrypt(&ctx, payload);

            uint8_t p1[17];
            p1[0] = id_d;
            memcpy(p1 + 1, payload, 16);

            coap_init_message(request, COAP_TYPE_CON, COAP_GET, 3);
            coap_set_header_uri_path(request, "test/keyupdate");
            coap_set_payload(request, p1, 17);
            printf("\n[%u] sending keyupdate → GW", id_d);
            COAP_BLOCKING_REQUEST(&server_ep2, request, client_key_update_handler);

            /* After key update, zero high bytes — only [0] carries new value */
            for(int i = 1; i < 32; i++) K_GW_D_full[i] = 0;
            memcpy(K_GW_D_16, K_GW_D_full, 16);

            /* Send encrypted sensor data */
            uint8_t sensor = 9;
            memset(payload, 0, 16);
            payload[0] = sensor;
            AES_init_ctx(&ctx, K_GW_D_16);
            AES_ECB_encrypt(&ctx, payload);

            uint8_t buf[17];
            buf[0] = id_d;
            memcpy(buf + 1, payload, 16);

            coap_init_message(request, COAP_TYPE_CON, COAP_POST, 4);
            coap_set_header_uri_path(request, "test/data");
            coap_set_payload(request, buf, 17);
            printf("\n[%u] sending data → GW", id_d);
            COAP_BLOCKING_REQUEST(&server_ep2, request, client_data_handler);

            print_energest(&cpu_auth, &energy_auth);
             printf("\n The CPU time and energy at the end of session key update %u for client %u are %f and %f",count,id_d,(cpu_auth-cpu_reg),(energy_auth-energy_reg));

            /* Move auth back to 0 so the cycle repeats on next tick
               (remove this line if you want a single key-update + data) */
            auth = 0;
        }

        etimer_reset(&et);
    }

    PROCESS_END();
}
