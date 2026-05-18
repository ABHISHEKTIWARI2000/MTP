CONTIKI_PROJECT = rpl-test
all: $(CONTIKI_PROJECT)

# IMPORTANT: Adjust this path to be correct for your setup
CONTIKI = ../../..
include $(CONTIKI)/Makefile.include

CFLAGS += -DUIP_CONF_ROUTER=1

TARGET ?= cooja