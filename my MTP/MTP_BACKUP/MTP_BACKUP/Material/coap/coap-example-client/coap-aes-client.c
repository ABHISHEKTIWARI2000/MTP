/*
 * Copyright (c) 2013, Institute for Pervasive Computing, ETH Zurich
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the Institute nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE INSTITUTE AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE INSTITUTE OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * This file is part of the Contiki operating system.
 */

/**
 * \file
 *      Erbium (Er) CoAP client example.
 * \author
 *      Matthias Kovatsch <kovatsch@inf.ethz.ch>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/node-id.h>
#include "contiki.h"
//#include "net/rpl/rpl.h"
#include "contiki-net.h"
#include "coap-engine.h"
#include "coap-blocking-api.h"
#if PLATFORM_SUPPORTS_BUTTON_HAL
#include "dev/button-hal.h"
#else
#include "dev/button-sensor.h"
#endif

/* Log configuration */
#include "coap-log.h"
#define LOG_MODULE "App"
#define LOG_LEVEL  LOG_LEVEL_APP

/* FIXME: This server address is hard-coded for Cooja and link-local for unconnected border router. */
#define SERVER_EP "coap://[fe80::202:2:2:2]"

#define TOGGLE_INTERVAL 10
#define SIZE 3
#define c_size 1

uint8_t keys[SIZE]={1, 2, 3};
uint8_t c1, c2, kc;
PROCESS(er_example_client, "Erbium Example Client");
AUTOSTART_PROCESSES(&er_example_client);

static struct etimer et;

/* Example URIs that can be queried. 
#define NUMBER_OF_URLS 4
leading and ending slashes only for demo purposes, get cropped automatically when setting the Uri-Path 
char *service_urls[NUMBER_OF_URLS] =
{ ".well-known/core", "/actuators/toggle", "battery/", "error/in//path" };
#if PLATFORM_HAS_BUTTON
//static int uri_switch = 0;
#endif
*/

/* This function is will be passed to COAP_BLOCKING_REQUEST() to handle responses. */

void seperate_digits(uint8_t num) {
   uint8_t s=c_size;
    while (s>0) {
        c2= num % 10;  // Extract the last digit
        printf("\n7) The second challenge obtained from challenge request is %u", c2);  
        kc=num / 10; // Print the digit
        s--;;              // Remove the last digit
    }
    printf("\n");
}

void
client_challenge_handler(coap_message_t *response_c)
{
  const uint8_t *challenge;
  if(coap_get_payload(response_c,&challenge))
  {
  	printf("\n11) The result of authentication is %s",challenge);
  }
  else
  {
   printf("\n 11) Not authenticated");
  }

}
void
client_chunk_handler(coap_message_t *response)
{
  const uint8_t *chunk;

  if(response == NULL) {
    puts("Request timed out");
    return;
  }
 
  int len = coap_get_payload(response, &chunk);
  if(len==0)
  {
    printf("Response is null");
    return;
  }
  else 
  {
	  printf("\n 6)The received challenge request is %u", *chunk);
	  
	 
	  seperate_digits(*chunk);
	  c1=kc^keys[0];
	  printf("\n 8) The first challenge obtained from the challenge response is %u",c1);
	  //char request[
	  
	  //uint8_t c1,c2;
	  
  }
  
  
  
}
PROCESS_THREAD(er_example_client, ev, data)
{
  static coap_endpoint_t server_ep;
  PROCESS_BEGIN();
  //rpl_dag_init();

  static coap_message_t request[1];      /* This way the packet can be treated as pointer as usual. */

  coap_endpoint_parse(SERVER_EP, strlen(SERVER_EP), &server_ep);

  etimer_set(&et, CLOCK_SECOND * 100);//, TOGGLE_INTERVAL * CLOCK_SECOND);

/*#if PLATFORM_HAS_BUTTON
#if !PLATFORM_SUPPORTS_BUTTON_HAL
  SENSORS_ACTIVATE(button_sensor);
#endif
  printf("Press a button to request %s\n", service_urls[uri_switch]);
#endif  PLATFORM_HAS_BUTTON */

  while(1) {
    PROCESS_YIELD();

    if(etimer_expired(&et)) {
      //printf("--Toggle timer--\n");

      /* prepare request, TID is set by COAP_BLOCKING_REQUEST() */
      coap_init_message(request, COAP_TYPE_CON, COAP_GET, 0);
      coap_set_header_uri_path(request, "test/auth");
      //uint16_t n_id=node_id;
      //char m[100];
     // printf("%s\n",msg);
     // sprintf(m,"%u%u",n_id,keys[0]);
     // uint8_t msg=(uint8_t)strtol(m,NULL,10);
      printf("1) The authentication request is %u",msg);
     // uint8_t *msgp=&msg;
     // coap_set_payload(request, msgp, sizeof(msg));
      //printf("%s\n",request);
     // printf("Requesting server\n");
     // LOG_INFO_COAP_EP(&server_ep);
     // LOG_INFO_("\n");
      
#include "aes.h"
#include <coap.h>  // Example for CoAP library, make sure you include your CoAP library

uint8_t key[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
uint8_t iv[AES_BLOCKLEN] = {0x00};  // CBC/CTR initialization vector
uint8_t message[128] = "Hello, secure CoAP!";  // Your CoAP message
size_t message_length = sizeof(message);

struct AES_ctx aes_ctx;
AES_init_ctx_iv(&aes_ctx, key, iv);  // Initialize AES context with key and IV

// Encrypt the message before sending it
AES_CBC_encrypt_buffer(&aes_ctx, message, message_length);

// Send the encrypted message over CoAP
coap_send_message(message, message_length);  // Make sure this function sends the message correctly


// Send the encrypted message over CoAP
coap_send_message(message, message_length);  // Make sure this function sends the message correctly


      COAP_BLOCKING_REQUEST(&server_ep, request, client_chunk_handler);
     
     
      static coap_message_t request_c[1];
      coap_init_message(request_c, COAP_TYPE_CON, COAP_GET, 1);
      coap_set_header_uri_path(request_c, "test/cha");
      char cha[100];
      sprintf(cha,"%u%u",c1,c2);
      uint8_t ch=(uint8_t)strtol(cha,NULL,10);
      uint8_t *chal=&ch;
      coap_set_payload(request_c, chal,sizeof(chal));
      printf("\n 9) Challenge response sent is %u",*chal);
      COAP_BLOCKING_REQUEST(&server_ep, request_c, client_challenge_handler);
      //COAP_BLOCKING_REQUEST(&server_ep, request_c, client_challenge_handler);

      printf("\n--Done--\n");

      etimer_reset(&et);

/*#if PLATFORM_HAS_BUTTON
#if PLATFORM_SUPPORTS_BUTTON_HAL
    } else if(ev == button_hal_release_event) {
#else
    } else if(ev == sensors_event && data == &button_sensor) {
#endif

      send a request to notify the end of the process 

      coap_init_message(request, COAP_TYPE_CON, COAP_GET, 0);
      coap_set_header_uri_path(request, service_urls[uri_switch]);

      printf("--Requesting %s--\n", service_urls[uri_switch]);

      LOG_INFO_COAP_EP(&server_ep);
      LOG_INFO_("\n");

      COAP_BLOCKING_REQUEST(&server_ep, request,
                            client_chunk_handler);

      printf("\n--Done--\n");

      uri_switch = (uri_switch + 1) % NUMBER_OF_URLS;
#endif 
PLATFORM_HAS_BUTTON */
    }
  }

  PROCESS_END();
}
