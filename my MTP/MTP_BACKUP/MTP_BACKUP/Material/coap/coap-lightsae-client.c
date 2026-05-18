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
#include "sys/energest.h"
#define CPU_CURRENT_MA 	12.5   // Example value
#define TX_CURRENT_MA 17.4
#define RX_CURRENT_MA 19.9
#define VOLTAGE 3.3  
#include "contiki.h"
//#include "net/rpl/rpl.h"
#include "contiki-net.h"
#include "coap-engine.h"
#include "coap-blocking-api.h"
#include "aes.h"
#if PLATFORM_SUPPORTS_BUTTON_HAL
#include "dev/button-hal.h"
#else
#include "dev/button-sensor.h"
#endif
#define AES_128_BLOCK_SIZE 16
#define AES_128_KEY_LENGTH 16
#define AES_256_BLOCK_SIZE 32
#define AES_256_KEY_LENGTH 32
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
uint8_t nkey[AES_128_KEY_LENGTH]={ 0x68, 0x61, 0x74, 0x73, 0x20, 0x6D, 0x79, 0x20, 0x4B, 0x75, 0x6E, 0x67, 0x20, 0x46, 0x75,0x00};
//uint8_t nkey[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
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

/* This function is will be passed to COAP_BLOCKING_REQUEST() to handle responses. 

void seperate_digits(uint8_t num) {
   uint8_t s=c_size;
    while (s>0) {
        c2= num % 10;  // Extract the last digit
        printf("\n7) The second challenge obtained from challenge request is %u", c2);  
        kc=num / 10; // Print the digit
        s--;;              // Remove the last digit
    }
    printf("\n");
}*/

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
	  printf("\n 6)The received challenge request is:");
	  for(int i=0;i<AES_256_BLOCK_SIZE;i++)
	  {
	  	printf("0x%02x",chunk[i]);
	  }
	  uint8_t ekc[AES_128_BLOCK_SIZE],ec[AES_128_BLOCK_SIZE];
	  
	  memcpy(ekc,chunk,16);
	  memcpy(ec,chunk+16,16);
	  struct AES_ctx aes_ctx_ch_d;
	  struct AES_ctx aes_ctx_ch_d_1;
	  struct AES_ctx aes_ctx_ch_d_2;
	  uint8_t key_ch[AES_128_KEY_LENGTH];
	//  uint8_t ciphertext_ch[AES_128_BLOCK_SIZE];
	 // uint8_t key_ch_d[AES_256_KEY_LENGTH];
	  //uint8_t ciphertext_ch_d[AES_128_BLOCK_SIZE];
	
	  //key for decryption of ciphertext

         memset(key_ch,  0,AES_128_KEY_LENGTH);
         memcpy(key_ch,keys,sizeof(keys[0]));
        
       // memset(key_ch_d,  0,AES_256_KEY_LENGTH);
       // memcpy(key_ch_d,keys,sizeof(keys[0]));

	  //ciphertext received
	  //memcpy(ciphertext_ch_d,chunk,AES_256_BLOCK_SIZE);
	  
	  //decryption of challenge
	  AES_init_ctx(&aes_ctx_ch_d,key_ch);
          AES_ECB_decrypt(&aes_ctx_ch_d,ekc);
          
          AES_init_ctx(&aes_ctx_ch_d_1,key_ch);
          AES_ECB_decrypt(&aes_ctx_ch_d_1,ec);
          
          AES_init_ctx(&aes_ctx_ch_d_2,key_ch);
          AES_ECB_decrypt(&aes_ctx_ch_d_1,ec);
          
         // uint8_t challenges[AES_256_BLOCK_SIZE];
          uint8_t chal_1[AES_128_BLOCK_SIZE];
         // uint8_t cha_1[AES_128_BLOCK_SIZE];
          //challenges in decimal
          //uint8_t challenges;
          
          
          for(int i=0;i<AES_128_BLOCK_SIZE;i++)
          {
          	chal_1[i]= nkey[i] ^ ekc[i];
          }
          memcpy(&c1,chal_1,1);
          
         
          
          memcpy(&c2,ec,1);
          //memcpy(&challenges,ciphertext_ch,1);
	  //seperate_digits(challenges);
	  //c1=kc^keys[0];
	  printf("\n 8) The first challenge obtained from the challenge response is %u",c1);
	  printf("\n 8.1) The second challenge obtained from the challenge response is %u",c2);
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
    energest_init();
    if(etimer_expired(&et)) {
      //printf("--Toggle timer--\n");
     //Sending Authentication Request
      /* prepare request, TID is set by COAP_BLOCKING_REQUEST() */
       energest_flush();                     
       energest_on(ENERGEST_TYPE_CPU);
       energest_on(ENERGEST_TYPE_TRANSMIT);
       energest_on(ENERGEST_TYPE_LISTEN);
      coap_init_message(request, COAP_TYPE_CON, COAP_GET, 0);
      coap_set_header_uri_path(request, "test/auth");
      uint16_t n_id=node_id;
      uint8_t m[5];
      memset(m,0,5);
      memcpy(m,&n_id,2);
      memcpy(m+2,keys,1);
     // printf("%s\n",msg);
      //sprintf(m,"%u%u",n_id,keys[0]);
     // uint8_t msg=(uint8_t)strtol(m,NULL,10);
      //printf("\n1) The authentication request is %u",msg);
      
      uint8_t plaintext[AES_128_BLOCK_SIZE]; // encryption of plain text
      memset(plaintext,0,AES_128_BLOCK_SIZE);
         printf("\n*) The plaintext without message is");
   for(int i=0;i<AES_128_BLOCK_SIZE;i++)
   {
   	printf("0x%02x\t",plaintext[i]);
   }
      memcpy(plaintext,&m,3);
         printf("\n*) The plaintext with message is");
   for(int i=0;i<AES_128_BLOCK_SIZE;i++)
   {
   	printf("0x%02x\t",plaintext[i]);
   }
           printf("\n*^) The key is");
   for(int i=0;i<AES_128_KEY_LENGTH;i++)
   {
   	printf("0x%02x\t",nkey[i]);
   }
   
      struct AES_ctx aes_ctx_a;
      AES_init_ctx(&aes_ctx_a,nkey);
      AES_ECB_encrypt(&aes_ctx_a,plaintext);
      printf("\n1.2) The encrypted authentication request is :");
      for(int i=0;i<AES_128_BLOCK_SIZE;i++)
      {
        printf("0x%02x\t",plaintext[i]);
      }
      //uint8_t *msgp=&msg;
      coap_set_payload(request, plaintext, AES_128_BLOCK_SIZE);
      //printf("%s\n",request);
      printf("Requesting server\n");
      LOG_INFO_COAP_EP(&server_ep);
      LOG_INFO_("\n");

      COAP_BLOCKING_REQUEST(&server_ep, request, client_chunk_handler);
     
     
      static coap_message_t request_c[1];
      coap_init_message(request_c, COAP_TYPE_CON, COAP_GET, 1);
      coap_set_header_uri_path(request_c, "test/cha");
      uint8_t cha[3];
      memset(cha,0,3);
      memcpy(cha,&c1,1);
      memcpyh(cha+1,&c2,1);
      //preparation of challenge response
      //sprintf(cha,"%u%u",c1,c2);
    //  uint8_t ch=(uint8_t)strtol(cha,NULL,10);
      
      uint8_t key_cr[AES_128_KEY_LENGTH];
      memset(key_cr, 0,AES_128_KEY_LENGTH);
      memcpy(key_cr,keys,sizeof(keys[0]));
      //plaintext form of challenge response
      uint8_t plaintext_cr[AES_128_BLOCK_SIZE];
      memset(plaintext_cr,0,AES_128_BLOCK_SIZE);
      memcpy(plaintext_cr,cha,3);
      
      //encryption of challenge response
      struct AES_ctx aes_ctx_cr_e;
      AES_init_ctx(&aes_ctx_cr_e,key_cr);
      AES_ECB_encrypt(&aes_ctx_cr_e,plaintext_cr);
      //uint8_t *chal=&ch;
      coap_set_payload(request_c, plaintext_cr,AES_128_BLOCK_SIZE);
      printf("\n 9) Challenge response sent is %u",ch);
      printf("\n 9.1) Encrypted challenge response");
      for(int i=0;i<AES_128_BLOCK_SIZE;i++)
      {
      	printf("0x%02x",plaintext_cr[i]);
      }
      COAP_BLOCKING_REQUEST(&server_ep, request_c, client_challenge_handler);
      //COAP_BLOCKING_REQUEST(&server_ep, request_c, client_challenge_handler);
       energest_off(ENERGEST_TYPE_TRANSMIT);
      energest_off(ENERGEST_TYPE_LISTEN);
 energest_flush();
 uint64_t cpu_ticks = energest_type_time(ENERGEST_TYPE_CPU);
 uint64_t tx_ticks  = energest_type_time(ENERGEST_TYPE_TRANSMIT);
 uint64_t rx_ticks  = energest_type_time(ENERGEST_TYPE_LISTEN);
 //energest_flush();
 printf("\n ****) Total energy after another authentication is completed");
 printf("\nCPU active: %lu ticks\n", cpu_ticks);
 printf("\nRadio TX: %lu ticks\n", tx_ticks);
 printf("\nRadio RX: %lu ticks\n", rx_ticks);
 
 double cpu_j = (cpu_ticks * CPU_CURRENT_MA * VOLTAGE) / 1e9;
 double tx_j = (tx_ticks * TX_CURRENT_MA * VOLTAGE) / 1e9;
 double rx_j = (rx_ticks * RX_CURRENT_MA * VOLTAGE) / 1e9;
 double total_energy = cpu_j +tx_j+rx_j;
  
  printf("%fJ",total_energy);
 double processing_seconds = cpu_ticks / (double)ENERGEST_SECOND;
 printf("\n ****) Total processing time after another authentication is completed:%f sec",processing_seconds);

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
