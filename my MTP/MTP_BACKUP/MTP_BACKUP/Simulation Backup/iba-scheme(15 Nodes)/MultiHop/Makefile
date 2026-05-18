CONTIKI_PROJECT = rpl-border-router iba-node
all: $(CONTIKI_PROJECT)

CONTIKI=../../..

# Include the CoAP implementation
include $(CONTIKI)/Makefile.dir-variables
MODULES += $(CONTIKI_NG_APP_LAYER_DIR)/coap
MODULES += $(CONTIKI_NG_SERVICES_DIR)/shell # Optional, for RPL debugging via shell

include $(CONTIKI)/Makefile.include
