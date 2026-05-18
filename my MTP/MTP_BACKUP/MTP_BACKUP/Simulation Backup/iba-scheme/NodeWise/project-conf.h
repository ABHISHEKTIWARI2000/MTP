/*
 * Project configuration file for IBA Authentication with Contiki-NG
 */

#ifndef PROJECT_CONF_H_
#define PROJECT_CONF_H_

/* Settings for CoAP */
#define COAP_MAX_CHUNK_SIZE 128
#define COAP_MAX_OBSERVERS 1

/* Increase max URI path length */
#define REST_MAX_URI_LEN 32

/* Configure UDP buffer sizes */
#define UIP_CONF_BUFFER_SIZE 256

/* Configure RPL & IPv6 */
#define UIP_CONF_ROUTER 1
#define RPL_CONF_MOP RPL_MOP_STORING_NO_MULTICAST

/* Set max number of neighbors */
#define NBR_TABLE_CONF_MAX_NEIGHBORS 16

/* Configure max routes */
#define UIP_CONF_MAX_ROUTES 16

/* Configure logging levels */
#define LOG_CONF_LEVEL_COAP LOG_LEVEL_INFO
#define LOG_CONF_LEVEL_MAIN LOG_LEVEL_INFO

/* Increase CoAP chunk size for larger authentication messages */
#define COAP_MAX_CHUNK_SIZE 256

/* Define the IPv6 prefix for the network */
#define IEEE802154_CONF_PANID 0x1234

/* Enable CSMA MAC */
#define MAC_CONF_WITH_CSMA 1
#define NETSTACK_CONF_MAC CSMA_DRIVER

#endif /* PROJECT_CONF_H_ */