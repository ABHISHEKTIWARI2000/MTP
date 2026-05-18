#ifndef PROJECT_CONF_H_
#define PROJECT_CONF_H_

/* Enable RPL Lite */
#define ROUTING_CONF_RPL_LITE 1

#define ENERGEST_CONF_ON 1 // Enable Energest module

/* Nodes can be routers */
#define UIP_CONF_ROUTER 1

/* Enable CoAP */
#define LOG_CONF_LEVEL_COAP LOG_LEVEL_INFO

/* RPL Configuration for better multihop */
#define RPL_CONF_DEFAULT_LIFETIME_UNIT 60
#define RPL_CONF_DEFAULT_LIFETIME 20

/* Network stack optimizations */
#define UIP_CONF_BUFFER_SIZE 1280
#define NBR_TABLE_CONF_MAX_NEIGHBORS 8
#define UIP_CONF_MAX_ROUTES 8

/* CoAP Configuration */
#define COAP_MAX_CHUNK_SIZE 128

#endif /* PROJECT_CONF_H_ */