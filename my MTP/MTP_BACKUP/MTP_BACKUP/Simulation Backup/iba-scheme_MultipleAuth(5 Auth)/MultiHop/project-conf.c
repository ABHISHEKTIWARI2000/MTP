#ifndef PROJECT_CONF_H_
#define PROJECT_CONF_H_

/* Enable RPL Lite */
#define ROUTING_CONF_RPL_LITE 1

/* Nodes can be routers (clients might need to route for each other) */
#define UIP_CONF_ROUTER 1

/* Logging level for CoAP */
#define LOG_CONF_LEVEL_COAP LOG_LEVEL_INFO // Or DBG

/* Increase CoAP MAX_CHUNK_SIZE if payloads are large (IBA seems ok) */
// #define COAP_MAX_CHUNK_SIZE 128

/* Max number of CoAP transactions, increase if needed */
#define COAP_MAX_OPEN_TRANSACTIONS 4

#endif /* PROJECT_CONF_H_ */