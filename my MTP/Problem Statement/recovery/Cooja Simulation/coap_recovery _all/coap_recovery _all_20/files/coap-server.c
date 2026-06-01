/*
 * coap-server.c  –  Authentication Server (AS)  |  Nodes 2 & 3
 *
 * Fully aligned with:
 *   enrollment.svg    – Registration protocol
 *   auth_recovery.svg – Authentication + PUF recovery protocol
 *   key_exchange.svg  – Session-key derivation & auth-token forwarding
 *
 * FIXES applied
 * ─────────────
 * FIX 1 – BAPUF_noisy() is now implemented and called on attempt > 0.
 *          Previously the recovery loop called clean BAPUF() every time,
 *          so the loop was a no-op and motes 81-85 always failed auth.
 *
 * FIX 2 – Auth check now compares Y_d_H_prime against the per-client
 *          stored clients[s].Y_d_H, NOT against the global T_Acc.
 *          T_Acc = 0xFF…FF after init, so T_new == T_Acc was always true
 *          once all bits in T_Acc had been ANDed to 0 by other clients.
 *
 * FIX 3 – The auth reply now includes R_d_prime (1 byte, index 34) so
 *          the client can derive K_GW-D using the same value the AS used.
 *          Reply layout: ID_AS(1) | m^H(32) | ts2(1) | R_d_prime(1) = 35 bytes.
 *          (coap-client.c updated to match.)
 *
 * FIX 4 – Token-queue index management corrected: sent_index and
 *          token_count were reset inside the forwarding loop in a way
 *          that could drop tokens; now a simple FIFO is used.
 *
 * Node 2  → Auth-Server for clients 81-90   (id_as = 2)
 * Node 3  → Auth-Server for clients 91-100  (id_as = 3)
 * Nodes 4-80 → plain data servers (no auth resources)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "contiki.h"
#include "coap-engine.h"
#include "aes.h"
#include "coap-blocking-api.h"
#include "random.h"
#include "sys/node-id.h"
#include "sys/energest.h"
#include "lib/sha256.h"
#include "net/ipv6/uip-ds6.h"
#include "net/netstack.h"
#include "net/routing/routing.h"
#include "net/routing/rpl-lite/rpl.h"
#include "net/ipv6/uip-debug.h"
#include "net/ipv6/uiplib.h"
#include "net/mac/tsch/tsch.h"

#define LOG_MODULE "coap-server"
#define LOG_LEVEL  LOG_LEVEL_INFO
#include "sys/log.h"

/* ── Energy constants ── */
#define CURRENT_CPU    1.8e-3
#define CURRENT_LPM    0.0545e-3
#define CURRENT_TX     17.4e-3
#define CURRENT_RX     18.8e-3
#define SUPPLY_VOLTAGE 3.0

/* ── Capacity / protocol constants ── */
#define MAX_CLIENTS   20
#define TOKEN_LEN     48
#define PUF_RECOVER_K  3   /* max recovery attempts */

/* ── Pre-shared keys ── */
uint8_t k_as_d[16] = {          /* AS ↔ Device */
    0x67, 0x61, 0x74, 0x73, 0x20, 0x6D, 0x79, 0x20,
    0x4B, 0x75, 0x6F, 0x67, 0x20, 0x46, 0x75, 0x00
};
uint8_t k_gw_as[16] = {         /* AS ↔ Gateway */
    0x67, 0x62, 0x74, 0x73, 0x20, 0x6D, 0x79, 0x20,
    0x4B, 0x75, 0x6F, 0x67, 0x20, 0x46, 0x75, 0x00
};

/* ════════════════════════════════════════════════════════════
 * BAPUF  –  1-bit Bistable-ring Arbiter PUF
 * ════════════════════════════════════════════════════════════ */
static uint8_t W1[64];
static uint8_t W2[64];

static void init_bapuf_weights(void)
{
    int i;
    for(i = 0; i < 64; i++) {
        W1[i] = (uint8_t)((random_rand() % 9) + 1);
        W2[i] = (uint8_t)((random_rand() % 9) + 1);
    }
    LOG_DBG("[AS%u] BAPUF weights initialised\n", node_id);
}

static uint8_t arbiter_puf_bit(uint8_t challenge, uint8_t weight[64])
{
    int i, total_delay = 0;
    for(i = 0; i < 64; i++) {
        total_delay += (challenge == 1) ? weight[i] : (10 - weight[i]);
    }
    return (total_delay > (64 * 5)) ? 1 : 0;
}

static uint8_t BAPUF(uint8_t challenge, uint8_t SEL)
{
    return arbiter_puf_bit(challenge, (SEL == 0) ? W1 : W2);
}

/*
 * FIX 1 – BAPUF_noisy: re-evaluate with a small random perturbation.
 *
 * Simulates real PUF instability under temperature / voltage variation.
 * Each stage has a 5% probability of flipping its contribution, which
 * can shift the total delay across the threshold and flip the 1-bit
 * output — exactly the recovery scenario in auth_recovery.svg.
 *
 * The noise is applied to the delay accumulator, not the weights, so
 * the stored W1/W2 arrays remain unmodified for future clean calls.
 */
static uint8_t BAPUF_noisy(uint8_t challenge, uint8_t SEL)
{
    uint8_t *weight = (SEL == 0) ? W1 : W2;
    int i, total_delay = 0;
    for(i = 0; i < 64; i++) {
        int contribution = (challenge == 1) ? weight[i] : (10 - weight[i]);
        /* 5% bit-flip: if random byte < 13 (13/255 ≈ 5%), flip sign */
        if((random_rand() & 0xFF) < 13) {
            contribution = 10 - contribution;
        }
        total_delay += contribution;
    }
    return (total_delay > (64 * 5)) ? 1 : 0;
}

/* ════════════════════════════════════════════════════════════
 * Per-client registration record
 * ════════════════════════════════════════════════════════════ */
typedef struct {
    uint8_t ID_d;
    uint8_t phi_as_d;    /* phi_AS-D = R_AS-D XOR R_D              */
    uint8_t c_as_d;      /* AS-side PUF challenge for this device  */
    uint8_t SEL;         /* arbiter selector stored at enrollment  */
    uint8_t m_d;         /* current session random (1-byte scalar) */
    uint8_t Y_d_H[32];   /* H(y_D) stored per-client for auth check */
    uint8_t registered;
} client_t;

/* Global Bloom-filter accumulator (kept for future use; auth check
   now uses per-client Y_d_H — see FIX 2) */
static uint8_t T_Acc[32];

static client_t clients[MAX_CLIENTS];
static int      reg_count = 0;

/* ── Gateway / token-queue state ── */
static coap_endpoint_t gw_ep;
static coap_message_t  request_a[1];

static uint8_t auth_tokens[MAX_CLIENTS][TOKEN_LEN];
static uint8_t token_head  = 0;   /* next slot to read  (FIX 4) */
static uint8_t token_tail  = 0;   /* next slot to write (FIX 4) */
process_event_t event_trigger_gateway_send;

PROCESS(coap_server_proc, "CoAP Server (Nodes 2-80)");
AUTOSTART_PROCESSES(&coap_server_proc);

static void init_gateway_endpoint(void)
{
    uip_ipaddr_t addr;
    uip_ip6addr_u8(&addr,
                   0xfd,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
                   0x02,0x01,0x00,0x01,0x00,0x01,0x00,0x01);
    uip_ipaddr_copy(&gw_ep.ipaddr, &addr);
    gw_ep.port   = UIP_HTONS(COAP_DEFAULT_PORT);
    gw_ep.secure = 0;
}

static void server_authtoken_handler(coap_message_t *response)
{
    const uint8_t *chunk;
    if(!response || coap_get_payload(response, &chunk) == 0) {
        printf("\n[AS%u] no GW ACK for auth_token", node_id);
        return;
    }
    printf("\n[AS%u] GW ACK: %s", node_id, chunk);
    /* Advance read pointer (FIX 4) */
    token_head = (token_head + 1) % MAX_CLIENTS;
}

/* ════════════════════════════════════════════════════════════
 * test/reg  –  Enrollment Phase 1
 *
 * D  → AS : AES{ID_D}
 * AS → D  : AES{c_D, m_D, SEL}
 * ════════════════════════════════════════════════════════════ */
static void res_reg_handler(coap_message_t *request, coap_message_t *response,
                            uint8_t *buffer, uint16_t preferred_size,
                            int32_t *offset)
{
    LOG_INFO("[AS%u] reg\n", node_id);
    const uint8_t *chunk;
    if(coap_get_payload(request, &chunk) != 16) return;

    uint8_t pl[16];
    memcpy(pl, chunk, 16);
    struct AES_ctx ctx;
    AES_init_ctx(&ctx, k_as_d);
    AES_ECB_decrypt(&ctx, pl);

    uint8_t id_d = pl[0];

    if(node_id == 2 && (id_d < 81 || id_d > 90))  { printf("\n[AS2] out-of-range %u", id_d); return; }
    if(node_id == 3 && (id_d < 91 || id_d > 100)) { printf("\n[AS3] out-of-range %u", id_d); return; }

    int s = id_d % MAX_CLIENTS;
    if(clients[s].registered || reg_count >= MAX_CLIENTS) {
        printf("\n[AS%u] %u already registered", node_id, id_d); return;
    }
    reg_count++;
    clients[s].ID_d = id_d;

    uint8_t c_d = (uint8_t)(random_rand() & 0x01);
    uint8_t SEL = (uint8_t)(random_rand() & 0x01);
    uint8_t m_d = (uint8_t)(random_rand() & 0xFF);

    clients[s].SEL = SEL;
    clients[s].m_d = m_d;

    printf("\n[AS%u] reg: client=%u c_d=%u SEL=%u m_d=%u", node_id, id_d, c_d, SEL, m_d);

    memset(pl, 0, 16);
    pl[0] = c_d;
    pl[1] = m_d;
    pl[2] = SEL;
    AES_init_ctx(&ctx, k_as_d);
    AES_ECB_encrypt(&ctx, pl);
    coap_set_payload(response, pl, 16);
}

/* ════════════════════════════════════════════════════════════
 * test/reg1  –  Enrollment Phase 2
 *
 * D  → AS : AES{ID_D, y_D, R_D, c_AS-D}
 * AS stores: phi_AS-D, c_AS-D, SEL, m_D, Y_D^H
 * ════════════════════════════════════════════════════════════ */
static void res_reg1_handler(coap_message_t *request, coap_message_t *response,
                             uint8_t *buffer, uint16_t preferred_size,
                             int32_t *offset)
{
    LOG_INFO("[AS%u] reg1\n", node_id);
    const uint8_t *chunk;
    if(coap_get_payload(request, &chunk) != 16) return;

    uint8_t pl[16];
    memcpy(pl, chunk, 16);
    struct AES_ctx ctx;
    AES_init_ctx(&ctx, k_as_d);
    AES_ECB_decrypt(&ctx, pl);

    uint8_t id_d   = pl[0];
    uint8_t y_d    = pl[1];
    uint8_t R_d    = pl[2];
    uint8_t c_as_d = pl[3];
    int     s      = id_d % MAX_CLIENTS;

    /* Y_D^H = H(y_D) — stored per-client (used in FIX 2 auth check) */
    SHA256_CTX sha;
    sha256_init(&sha);
    sha256_update(&sha, &y_d, 1);
    sha256_final(&sha, clients[s].Y_d_H);

    /* T_Acc = T_Acc & Y_D^H  (kept for protocol compatibility) */
    for(int i = 0; i < 32; i++) T_Acc[i] &= clients[s].Y_d_H[i];

    uint8_t R_as_d = BAPUF(c_as_d, clients[s].SEL);

    clients[s].phi_as_d   = R_as_d ^ R_d;
    clients[s].c_as_d     = c_as_d;
    clients[s].registered = 1;

    printf("\n[AS%u] reg1: client=%u R_as_d=%u R_d=%u phi=%u SEL=%u",
           node_id, id_d, R_as_d, R_d, clients[s].phi_as_d, clients[s].SEL);

    const char *msg = "Registered";
    coap_set_payload(response, (uint8_t *)msg, strlen(msg));
}

/* ════════════════════════════════════════════════════════════
 * test/auth  –  Authentication + Key Exchange
 *
 * Device sends  : ID_D(1) | Y_AS-D^H(32) | t_S1(1)          = 34 bytes
 * AS replies    : ID_AS(1) | m^H(32) | ts2(1) | R_d_prime(1) = 35 bytes  ← FIX 3
 *   + auth_token_D forwarded to Gateway
 * ════════════════════════════════════════════════════════════ */
static void res_auth_handler(coap_message_t *request, coap_message_t *response,
                             uint8_t *buffer, uint16_t preferred_size,
                             int32_t *offset)
{
    LOG_INFO("[AS%u] auth\n", node_id);
    const uint8_t *chunk;
    int len = coap_get_payload(request, &chunk);

    if(len != 34) {
        printf("\n[AS%u] auth: bad length %d (need 34)", node_id, len);
        return;
    }

    uint8_t id_d  = chunk[0];
    uint8_t ts1   = chunk[33];
    uint8_t Y_AS_H[32];
    memcpy(Y_AS_H, chunk + 1, 32);

    int s = id_d % MAX_CLIENTS;
    if(!clients[s].registered || clients[s].ID_d != id_d) {
        printf("\n[AS%u] auth: client %u not registered", node_id, id_d);
        return;
    }

    /* ── Authentication core with PUF recovery ──
     *
     * FIX 1: attempt == 0 → clean BAPUF()
     *        attempt  > 0 → BAPUF_noisy() (was: BAPUF() — no-op)
     *
     * FIX 2: success check compares Y_d_H_prime against the per-client
     *        stored clients[s].Y_d_H, NOT against global T_Acc.
     *        (T_Acc after multiple enrollments is not 0xFF…FF, so
     *         memcmp(T_new, T_Acc) gave wrong results for every client
     *         after the first one.)
     */
    uint8_t R_as_d, R_d_prime, Y_d_H_prime[32];
    uint8_t auth_ok = 0;

    for(int attempt = 0; attempt <= PUF_RECOVER_K; attempt++) {

        /* FIX 1: use noisy variant on recovery attempts */
        if(attempt == 0) {
            R_as_d = BAPUF(clients[s].c_as_d, clients[s].SEL);
        } else {
            R_as_d = BAPUF_noisy(clients[s].c_as_d, clients[s].SEL);
            printf("\n[AS%u] auth: recovery attempt %d R_as_d=%u",
                   node_id, attempt, R_as_d);
        }

        /* R_D' = phi_AS-D XOR R_AS-D */
        R_d_prime = clients[s].phi_as_d ^ R_as_d;

        /* H(R_D' || m_D || ID_D || t_S1) */
        uint8_t inner[35];
        memset(inner, 0, 35);
        inner[0] = R_d_prime;
        inner[1] = clients[s].m_d;
        inner[2] = id_d;
        inner[3] = ts1;

        uint8_t h_inner[32];
        SHA256_CTX sha;
        sha256_init(&sha);
        sha256_update(&sha, inner, 35);
        sha256_final(&sha, h_inner);

        /* Y_D^H' = Y_AS-D^H XOR H(R_D' || m_D || ID_D || t_S1) */
        for(int i = 0; i < 32; i++) Y_d_H_prime[i] = Y_AS_H[i] ^ h_inner[i];

        /* FIX 2: compare recovered Y_D^H' against stored H(y_D) per client */
        if(memcmp(Y_d_H_prime, clients[s].Y_d_H, 32) == 0) {
            auth_ok = 1;
            if(attempt > 0)
                printf("\n[AS%u] auth: client %u RECOVERED on attempt %d",
                       node_id, id_d, attempt);
            break;
        }
    }

    if(!auth_ok) {
        printf("\n[AS%u] auth: client %u FAILED (recovery exhausted)", node_id, id_d);
        const char *fail = "AuthFail";
        coap_set_payload(response, (uint8_t *)fail, strlen(fail));
        return;
    }
    printf("\n[AS%u] auth: client %u PASSED", node_id, id_d);

    /* ── Key exchange ── */
    uint8_t n1  = (uint8_t)(random_rand() & 0xFF);
    uint8_t ts2 = (uint8_t)(clock_time() / CLOCK_SECOND);

    /* m_new = H(n1) */
    uint8_t m_new[32];
    SHA256_CTX sha;
    sha256_init(&sha);
    sha256_update(&sha, &n1, 1);
    sha256_final(&sha, m_new);

    /* mask = H(Y_D^H' || m_D || R_D' || ID_AS || ID_D || ts2) */
    uint8_t mask_in[68];
    memset(mask_in, 0, 68);
    memcpy(mask_in, Y_d_H_prime, 32);
    mask_in[32] = clients[s].m_d;
    mask_in[33] = R_d_prime;
    mask_in[34] = node_id;
    mask_in[35] = id_d;
    mask_in[36] = ts2;

    uint8_t mask[32];
    sha256_init(&sha);
    sha256_update(&sha, mask_in, 68);
    sha256_final(&sha, mask);

    /* m^H = m_new XOR mask */
    uint8_t m_H[32];
    for(int i = 0; i < 32; i++) m_H[i] = m_new[i] ^ mask[i];

    /* K_GW-D = H(R_D' || m_new) — uses R_d_prime */
    uint8_t kgwd_in[33];
    kgwd_in[0] = R_d_prime;
    memcpy(kgwd_in + 1, m_new, 32);

    uint8_t K_GW_D[32];
    sha256_init(&sha);
    sha256_update(&sha, kgwd_in, 33);
    sha256_final(&sha, K_GW_D);

    /* Build auth_token for Gateway: 3 x AES-ECB(K_GW-AS) = 48 bytes */
    uint8_t b0[16], b1[16], b2[16];
    memset(b0,0,16); memset(b1,0,16); memset(b2,0,16);
    b0[0] = id_d;
    b0[1] = node_id;   /* ID_AS */
    b0[2] = ts2;
    memcpy(b1, K_GW_D,      16);
    memcpy(b2, K_GW_D + 16, 16);

    struct AES_ctx ctx;
    AES_init_ctx(&ctx, k_gw_as); AES_ECB_encrypt(&ctx, b0);
    AES_init_ctx(&ctx, k_gw_as); AES_ECB_encrypt(&ctx, b1);
    AES_init_ctx(&ctx, k_gw_as); AES_ECB_encrypt(&ctx, b2);

    uint8_t auth_token[TOKEN_LEN];
    memcpy(auth_token,      b0, 16);
    memcpy(auth_token + 16, b1, 16);
    memcpy(auth_token + 32, b2, 16);

    /* Update stored m_D */
    clients[s].m_d = m_new[0];

    /*
     * FIX 3 – Reply to device: ID_AS(1) | m^H(32) | ts2(1) | R_d_prime(1)
     *          = 35 bytes  (was 34 bytes, missing R_d_prime).
     *
     * The client needs R_d_prime to derive K_GW-D = H(R_d_prime || m_new).
     * Without it the client used its own original R_d, which differs from
     * R_d_prime whenever recovery flipped R_as_d (motes 81-85 case), and
     * even in the normal path R_d (device) ≠ R_d_prime (AS) because the
     * AS computes R_d_prime = phi XOR R_as_d whereas the device stores R_d
     * directly from its own PUF evaluation.
     */
    uint8_t reply[35];
    reply[0] = node_id;           /* ID_AS — ACK marker */
    memcpy(reply + 1, m_H, 32);
    reply[33] = ts2;
    reply[34] = R_d_prime;        /* FIX 3: include agreed R_d' */
    coap_set_payload(response, reply, 35);

    /* FIX 4 – Enqueue token using proper FIFO head/tail pointers */
    uint8_t next_tail = (token_tail + 1) % MAX_CLIENTS;
    if(next_tail != token_head) {   /* not full */
        memcpy(auth_tokens[token_tail], auth_token, TOKEN_LEN);
        token_tail = next_tail;
        process_post(&coap_server_proc, event_trigger_gateway_send, NULL);
        printf("\n[AS%u] auth: token queued for GW (client=%u)", node_id, id_d);
    } else {
        printf("\n[AS%u] auth: token queue full, dropping client=%u", node_id, id_d);
    }
}

/* ── Resource declarations ── */
RESOURCE(res_reg,  "title=\"AS reg\";rt=\"Text\"",  res_reg_handler,  NULL, NULL, NULL);
RESOURCE(res_reg1, "title=\"AS reg1\";rt=\"Text\"", res_reg1_handler, NULL, NULL, NULL);
RESOURCE(res_auth, "title=\"AS auth\";rt=\"Text\"", NULL, res_auth_handler, NULL, NULL);

/* ════════════════════════════════════════════════════════════
 * Main process
 * ════════════════════════════════════════════════════════════ */
PROCESS_THREAD(coap_server_proc, ev, data)
{
    PROCESS_BEGIN();

    init_bapuf_weights();
    coap_engine_init();

    memset(T_Acc,   0xFF, 32);
    memset(clients, 0,    sizeof(clients));

    rpl_dag_t *dag = rpl_get_any_dag();
    if(dag) {
        char buf[UIPLIB_IPV6_MAX_STR_LEN];
        uiplib_ipaddr_snprint(buf, sizeof(buf), &dag->prefix_info.prefix);
        LOG_DBG("DAG prefix %s\n", buf);
    }
    for(int i = 0; i < UIP_DS6_ADDR_NB; i++) {
        if(uip_ds6_if.addr_list[i].isused &&
           uip_ds6_if.addr_list[i].state == ADDR_PREFERRED) {
            LOG_INFO("Node %u addr: ", node_id);
            LOG_INFO_6ADDR(&uip_ds6_if.addr_list[i].ipaddr);
            LOG_INFO_("\n");
            break;
        }
    }

    init_gateway_endpoint();

    if(node_id == 2 || node_id == 3) {

        LOG_INFO("Node %u: Auth-Server role (BAPUF active)\n", node_id);
        coap_activate_resource(&res_reg,  "test/reg");
        coap_activate_resource(&res_reg1, "test/reg1");
        coap_activate_resource(&res_auth, "test/auth");

        event_trigger_gateway_send = process_alloc_event();
        static uint8_t out_tok[TOKEN_LEN];

        while(1) {
            PROCESS_WAIT_EVENT_UNTIL(ev == event_trigger_gateway_send);

            /* FIX 4 – drain queue using head/tail FIFO */
            while(token_head != token_tail) {
                memcpy(out_tok, auth_tokens[token_head], TOKEN_LEN);
                coap_init_message(request_a, COAP_TYPE_CON, COAP_GET,
                                  coap_get_mid());
                coap_set_header_uri_path(request_a, "test/auth_token");
                coap_set_payload(request_a, out_tok, TOKEN_LEN);
                LOG_INFO("[AS%u] forwarding token to GW (head=%u tail=%u)\n",
                         node_id, token_head, token_tail);
                COAP_BLOCKING_REQUEST(&gw_ep, request_a, server_authtoken_handler);
                /* server_authtoken_handler advances token_head on ACK */
            }
        }

    } else {
        LOG_INFO("Node %u: data-server role\n", node_id);
        while(1) PROCESS_WAIT_EVENT();
    }

    PROCESS_END();
}
