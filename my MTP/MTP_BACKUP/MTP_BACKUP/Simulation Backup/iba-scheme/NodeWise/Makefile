CONTIKI_PROJECT = iba-auth iba-client
all: $(CONTIKI_PROJECT)

# Define the directory where your Contiki-NG is installed
CONTIKI ?= ../../..

# Include CoAP resources
MODULES += os/net/app-layer/coap

# Include required modules for Contiki-NG
MAKE_MAC = MAKE_MAC_CSMA

# Include the project-conf.h
CFLAGS += -DPROJECT_CONF_H=\"project-conf.h\"

# Include the Contiki-NG main makefile
include $(CONTIKI)/Makefile.include