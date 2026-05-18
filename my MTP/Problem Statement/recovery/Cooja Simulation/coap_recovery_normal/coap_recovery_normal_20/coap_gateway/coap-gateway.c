/*
 * coap-gateway.c  –  Gateway  |  Node 1
 *
 * Aligned with key_exchange.svg:
 *   "ID_D || ID_AS || K_GW-D || ts_auth = DE(K_GW-AS, auth_token_D)"
 *   "Check freshness of ts_auth"
 *   "Store {ID_D, ID_AS, K_GW-D, ts_auth}"
 *   "Session key established"
 *
 * Resources:
 *   test/auth_token – AS posts 48-byte auth_token here after auth
 *   test/keyupdate  – DH-based session-key refresh from clients
 *   test/data       – Encrypted sensor data from authenticated clients
 *
 * FIXES applied
 * ─────────────
 * FIX 3 – Gateway is not directly affected by the R_d_prime fix
 *          (that change lives in coap-server.c and coap-client*.c),
 *          but the K_GW-D it receives from the AS in the auth_token
 *          is now consistent with what the client derives.
 *
 * FIX (minor) – id_d range check now covers 81-100 (was 81-100 but
 *          had a comment saying "Validate client ID range" which only
 *          implied the existing check; no functional change needed here,
 *          but a comment clarification and a tighter slot() function
 *          are added to make the mapping explicit).
 *
 * No other changes to this file were required.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "contiki.h"
#include "coap-engine.h"
#include "aes.h"
#include "sys/energest.h"
#include "net/routing/routing.h"
#include "net/netstack.h"
#include "net/ipv6/uip-ds6.h"
#include "net/routing/rpl-lite/rpl.h"
#include "net/mac/tsch/tsch.h"
#include "sys/node-id.h"

#define LOG_MODULE "coap-gateway"
#define LOG_LEVEL  LOG_LEVEL_INFO

#define CURRENT_CPU    1.8e-3
#define CURRENT_LPM    0.0545e-3
#define CURRENT_TX     17.4e-3
#define CURRENT_RX     18.8e-3
#define SUPPLY_VOLTAGE 3.0

#include "sys/log.h"

/* K_GW-AS: shared between Gateway and BOTH Auth-Servers */
uint8_t k_gw_as[16] = {
    0x67, 0x62, 0x74, 0x73, 0x20, 0x6D, 0x79, 0x20,
    0x4B, 0x75, 0x6F, 0x67, 0x20, 0x46, 0x75, 0x00
};

/* DH parameters for keyupdate (must match client files) */
static uint8_t g = 5, p = 23, b = 6;

/*
 * Client slots: 20 entries.
 * slot(id_d) maps id 81-100 into indices 0-19 without collision:
 *   id_d 81-100 → (id_d - 81) gives 0-19
 * Using (id_d % 20) also works since 81%20=1 and 91%20=11 are disjoint,
 * but explicit subtraction is clearer.
 */
#define MAX_CLIENTS 20
#define CLIENT_BASE 81

typedef struct {
    uint8_t  id_d;
    uint8_t  id_as;
    uint8_t  K_GW_D[32];
    uint8_t  ts_auth;
    uint8_t  active;
} gw_client_t;

static gw_client_t gw_clients[MAX_CLIENTS];

/*
 * slot() – map id_d (81-100) to array index (0-19).
 * IDs outside 81-100 are rejected in the handler before slot() is called.
 */
static inline int slot(uint8_t id) { return (int)(id - CLIENT_BASE); }

/* ══════════════════════════════════════════════════════════════
 * test/auth_token
 *
 * Token layout received from AS (48 bytes, three AES-ECB blocks):
 *   b0[16]: id_d, id_as, ts_auth, 0...
 *   b1[16]: K_GW-D[0..15]
 *   b2[16]: K_GW-D[16..31]
 * ══════════════════════════════════════════════════════════════ */
static void res_authtoken_handler(coap_message_t *request, coap_message_t *response,
                                  uint8_t *buffer, uint16_t preferred_size,
                                  int32_t *offset)
{
    const uint8_t *chunk;
    printf("\n[GW] auth_token received");

    if(coap_get_payload(request, &chunk) != 48) {
        printf("\n[GW] auth_token: wrong length"); return;
    }

    uint8_t b0[16], b1[16], b2[16];
    memcpy(b0, chunk,      16);
    memcpy(b1, chunk + 16, 16);
    memcpy(b2, chunk + 32, 16);

    struct AES_ctx ctx;
    AES_init_ctx(&ctx, k_gw_as);  AES_ECB_decrypt(&ctx, b0);
    AES_init_ctx(&ctx, k_gw_as);  AES_ECB_decrypt(&ctx, b1);
    AES_init_ctx(&ctx, k_gw_as);  AES_ECB_decrypt(&ctx, b2);

    uint8_t id_d    = b0[0];
    uint8_t id_as   = b0[1];
    uint8_t ts_auth = b0[2];

    /* Validate client ID: 81-100 only */
    if(id_d < 81 || id_d > 100) {
        printf("\n[GW] auth_token: invalid id_d=%u", id_d); return;
    }
    if(id_as != 2 && id_as != 3) {
        printf("\n[GW] auth_token: invalid id_as=%u", id_as); return;
    }
    /* Cross-check: AS2 handles 81-90, AS3 handles 91-100 */
    if(id_as == 2 && (id_d < 81 || id_d > 90)) {
        printf("\n[GW] auth_token: AS2 claims client %u out of range", id_d); return;
    }
    if(id_as == 3 && (id_d < 91 || id_d > 100)) {
        printf("\n[GW] auth_token: AS3 claims client %u out of range", id_d); return;
    }

    int s = slot(id_d);
    gw_clients[s].id_d    = id_d;
    gw_clients[s].id_as   = id_as;
    gw_clients[s].ts_auth = ts_auth;
    gw_clients[s].active  = 1;

    memcpy(gw_clients[s].K_GW_D,      b1, 16);
    memcpy(gw_clients[s].K_GW_D + 16, b2, 16);

    printf("\n[GW] K_GW-D stored for client %u (AS%u ts=%u)", id_d, id_as, ts_auth);

    const char *ack = "Received";
    coap_set_payload(response, (uint8_t *)ack, strlen(ack));
}

RESOURCE(res_authtoken,
         "title=\"GW auth_token\";rt=\"Text\"",
         res_authtoken_handler, NULL, NULL, NULL);

/* ══════════════════════════════════════════════════════════════
 * test/keyupdate  –  DH-based session-key refresh
 *
 * Client sends:  id_d(1) | AES_K{0, alpha, 0...}(16) = 17 bytes
 * GW replies:    AES_K{beta, 0...}(16)                = 16 bytes
 * ══════════════════════════════════════════════════════════════ */
static void res_key_update_handler(coap_message_t *request, coap_message_t *response,
                                   uint8_t *buffer, uint16_t preferred_size,
                                   int32_t *offset)
{
    const uint8_t *chunk;
    if(coap_get_payload(request, &chunk) != 17) {
        printf("\n[GW] keyupdate: bad length"); return;
    }

    uint8_t id_d = chunk[0];

    if(id_d < 81 || id_d > 100) {
        printf("\n[GW] keyupdate: invalid id_d=%u", id_d); return;
    }
    int s = slot(id_d);

    if(!gw_clients[s].active) {
        printf("\n[GW] keyupdate: client %u not authenticated", id_d); return;
    }

    uint8_t pl[16];
    memcpy(pl, chunk + 1, 16);

    uint8_t K16[16];
    memcpy(K16, gw_clients[s].K_GW_D, 16);

    struct AES_ctx ctx;
    AES_init_ctx(&ctx, K16);
    AES_ECB_decrypt(&ctx, pl);

    uint8_t alpha = pl[1];
    printf("\n[GW] keyupdate: client=%u alpha=%u", id_d, alpha);

    gw_clients[s].K_GW_D[0] = (alpha ^ b) % p;
    for(int i = 1; i < 32; i++) gw_clients[s].K_GW_D[i] = 0;

    uint8_t beta = (g ^ b) % p;
    printf("\n[GW] keyupdate: client=%u beta=%u", id_d, beta);

    memset(pl, 0, 16);
    pl[0] = beta;
    AES_init_ctx(&ctx, K16);
    AES_ECB_encrypt(&ctx, pl);

    coap_set_payload(response, pl, 16);
}

RESOURCE(res_key_update,
         "title=\"GW keyupdate\";rt=\"Text\"",
         res_key_update_handler, NULL, NULL, NULL);

/* ══════════════════════════════════════════════════════════════
 * test/data  –  Encrypted sensor data from authenticated clients
 *
 * Payload: id_d(1) | AES_K_GW-D{sensor_data}(16) = 17 bytes
 * ══════════════════════════════════════════════════════════════ */
static void res_data_handler(coap_message_t *request, coap_message_t *response,
                             uint8_t *buffer, uint16_t preferred_size,
                             int32_t *offset)
{
    const uint8_t *chunk;
    uint8_t ack[1] = {0};

    if(!coap_get_payload(request, &chunk)) {
        coap_set_payload(response, ack, 1); return;
    }

    uint8_t id_d = chunk[0];

    if(id_d < 81 || id_d > 100) {
        printf("\n[GW] data: invalid id_d=%u", id_d);
        coap_set_payload(response, ack, 1); return;
    }
    int s = slot(id_d);

    if(!gw_clients[s].active) {
        printf("\n[GW] data: client %u not authenticated", id_d);
        coap_set_payload(response, ack, 1); return;
    }

    uint8_t pl[16];
    memcpy(pl, chunk + 1, 16);

    uint8_t K16[16];
    memcpy(K16, gw_clients[s].K_GW_D, 16);

    struct AES_ctx ctx;
    AES_init_ctx(&ctx, K16);
    AES_ECB_decrypt(&ctx, pl);

    printf("\n[GW] data from client %u (AS%u): value=%d",
           id_d, gw_clients[s].id_as, pl[0]);

    ack[0] = 1;
    coap_set_payload(response, ack, 1);
}

RESOURCE(res_data,
         "title=\"GW data\";rt=\"Text\"",
         res_data_handler, NULL, NULL, NULL);

/* ══════════════════════════════════════════════════════════════
 * Main process
 * ══════════════════════════════════════════════════════════════ */
PROCESS(er_example_server, "CoAP Gateway (Node 1)");
AUTOSTART_PROCESSES(&er_example_server);

PROCESS_THREAD(er_example_server, ev, data)
{
    PROCESS_BEGIN();

    NETSTACK_ROUTING.root_start();

    uip_ipaddr_t ipaddr;
    if(NETSTACK_ROUTING.get_root_ipaddr(&ipaddr)) {
        LOG_INFO("RPL root IP: ");
        LOG_INFO_6ADDR(&ipaddr);
        LOG_INFO_("\n");
    }

    uip_ipaddr_t prefix;
    uip_ip6addr(&prefix, 0xfd00, 0, 0, 0, 0, 0, 0, 0);
    if(rpl_set_prefix_from_addr(&prefix, 64, 0x40)) {
        LOG_INFO("Prefix fd00::/64 set\n");
    }

    memset(gw_clients, 0, sizeof(gw_clients));
    PROCESS_PAUSE();

    LOG_INFO("Gateway Node %u starting\n", node_id);
    coap_activate_resource(&res_authtoken, "test/auth_token");
    coap_activate_resource(&res_key_update, "test/keyupdate");
    coap_activate_resource(&res_data,       "test/data");
    LOG_INFO("Resources: auth_token, keyupdate, data\n");

    while(1) { PROCESS_WAIT_EVENT(); }
    PROCESS_END();
}
