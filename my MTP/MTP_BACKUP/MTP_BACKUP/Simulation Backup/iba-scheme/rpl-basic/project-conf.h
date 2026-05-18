#ifndef PROJECT_CONF_H_
#define PROJECT_CONF_H_

#undef UIP_CONF_ROUTER
#define UIP_CONF_ROUTER 1

// Force RPL Lite to be sure, though it's likely the default
#undef NETSTACK_CONF_ROUTING
#define NETSTACK_CONF_ROUTING rpl_lite_driver

#endif /* PROJECT_CONF_H_ */