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
 *      Example resource
 * \author
 *      Matthias Kovatsch <kovatsch@inf.ethz.ch>
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "coap-engine.h"
#define SIZEE 3
uint8_t keys_c[SIZEE]={1, 2, 3};
uint8_t k_c,c1_c=4,c2_c=5;
uint8_t c1_r,c2_r,kc;
uint8_t c_size=1;


static void res_cha_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset);

/*
 * A handler function named [resource name]_handler must be implemented for each RESOURCE.
 * A buffer for the response payload is provided through the buffer pointer. Simple resources can ignore
 * preferred_size and offset, but must respect the REST_MAX_CHUNK_SIZE limit for the buffer.
 * If a smaller block size is requested for CoAP, the REST framework automatically splits the data.
 */
RESOURCE(res_challenge,
         "title=\"Hello challenge: ?len=0..\";rt=\"Text\"",
         res_cha_handler,
         NULL,
         NULL,
         NULL);
         
void seperate_digits_c(uint8_t num) {
   uint8_t s=c_size;
    while (s>0) {
        c2_r = num % 10;  // Extract the last digit
        printf("\nThe received resultant challenge in res_challenge is %u", c2_r);  
        c1_r=num / 10; // Print the digit
        s--;;              // Remove the last digit
    }
    printf("\n");
}

static void
res_cha_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
  //const char *len = NULL;
  /* Some data that has the length up to REST_MAX_CHUNK_SIZE. For more, see the chunk resource. */
  const char *message = "Authenticated!";
  printf("%s\n",message);
  //int length = 12; /*           |<-------->| */
  //int l;
  /* The query string can be retrieved by rest_get_query() or parsed for its key-value pairs. */
  /*if(coap_get_query_variable(request, "len", &len)) {
    l = atoi(len);
    if(l < 0) {
      l = 0;
    }
    if(l > REST_MAX_CHUNK_SIZE) {
      l= REST_MAX_CHUNK_SIZE;
    }
    memcpy(buffer, message, length);
  } else {*/
  const uint8_t *chunk_c;
 //uint8_t count;
 if(coap_get_payload(request,&chunk_c))
 {
    //count=count_digits(*chunk);
    seperate_digits_c(*chunk_c);
 } 
 else{
 return;
 }
 //c1_r=k_c ^ keys_c[0];
 printf("\n 10)the recieved challenge 1 and challenge 2 is %u and %u",c1_r,c2_r);
 if((c1_c==c1_r) && (c2_c==c2_r))
 {
     coap_set_header_content_format(response, TEXT_PLAIN);
 	  //coap_set_header_etag(response, (uint8_t *)&length, 1);
    coap_set_payload(response, (uint8_t *)message, strlen(message));
  
 }

else{
	return;
}


  
 // memcpy(buffer, response, strlen(response));
 // printf("%s",(char *)response);
}
