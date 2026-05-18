CONTIKI_PROJECT = iba-multihop
all: $(CONTIKI_PROJECT)

# Include CoAP and other necessary modules
MODULES += $(CONTIKI_NG_APP_LAYER_DIR)/coap

# Define target platform - can be modified as needed for your specific hardware
TARGET ?= cooja

WITH_COOJA = 1

# Include Contiki makefile
CONTIKI = ../../..
include $(CONTIKI)/Makefile.include


# CoAP configuration
MAKE_WITH_OSCORE ?= 0
MAKE_WITH_DTLS ?= 0
MAKE_WITH_OBSERVE ?= 1
