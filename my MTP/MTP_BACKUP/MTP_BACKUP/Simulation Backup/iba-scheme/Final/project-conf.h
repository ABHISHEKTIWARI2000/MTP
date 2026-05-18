#ifndef PROJECT_CONF_H_
#define PROJECT_CONF_H_

/* Make all nodes RPL routers */
#undef UIP_CONF_ROUTER
#define UIP_CONF_ROUTER 1

/* Optional: Specify RPL Lite if not default for your setup, though it seems to be based on logs */
#undef NETSTACK_CONF_ROUTING
#define NETSTACK_CONF_ROUTING rpl_lite_driver

/* You can add a custom define to check if this file is included */
#define MY_PROJECT_CONF_IS_INCLUDED 1

#endif /* PROJECT_CONF_H_ */