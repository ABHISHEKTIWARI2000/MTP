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
#include "lib/aes-128.h"
#define AES_128_BLOCK_SIZE 16
#define AES_128_KEY_LENGTH 16
#define SIZE 3
#define k_size 1
uint8_t keys[SIZE]={1, 2, 3};
uint8_t n_id, k,c1=4,c2=5;
static void res_get_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset);

/*
 * A handler function named [resource name]_handler must be implemented for each RESOURCE.
 * A buffer for the response payload is provided through the buffer pointer. Simple resources can ignore
 * preferred_size and offset, but must respect the REST_MAX_CHUNK_SIZE limit for the buffer.
 * If a smaller block size is requested for CoAP, the REST framework automatically splits the data.
 */
RESOURCE(res_auth,
         "title=\"Hello auth: ?len=0..\";rt=\"Text\"",
         res_get_handler,
         NULL,
         NULL,
         NULL);
         
uint8_t key[AES_128_KEY_LENGTH]={ 0x68, 0x61, 0x74, 0x73, 0x20, 0x6D, 0x79, 0x20, 0x4B, 0x75, 0x6E, 0x67, 0x20, 0x46, 0x75};
uint8_t plaintext[AES_128_BLOCK_SIZE]={0x54, 0x77, 0x6F, 0x20, 0x4F, 0x6E, 0x65, 0x20, 0x4E, 0x69, 0x6E, 0x65, 0x20, 0x54, 0x77, 0x6F};

/*uint8_t count_digits(uint8_t num) {
    if (num == 0) {
        return 1;  // Special case for 0, which has 1 digit
    }

    uint8_t count = 0;
    
    // If the number is negative, make it positive
    if (num < 0) {
        num = -num;
    }

    // Count the digits
    while (num > 0) {
        num /= 10;  // Remove the last digit
        count++;    // Increase the digit count
    }
    
    return count;
}*/

void seperate_digits(uint8_t num) {
   printf("\n2) The authentication request obtained is %u",num);
   uint8_t s=k_size;
    while (s>0) {
        k = num % 10;  // Extract the last digit
        printf("\n3) The received key  from authentication request is %u", k);  
        n_id=num / 10; // Print the digit
        s--;;              // Remove the last digit
    }
    printf("\n");
}

static void
res_get_handler(coap_message_t *request, coap_message_t *response, uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
  //const char *len = NULL;
  /* Some data that has the length up to REST_MAX_CHUNK_SIZE. For more, see the chunk resource. */
  
  //const char *message = "Hello World!";
  //printf("%s\n",message);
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
    
  //AES_128.set_key(key);
 // AES_128.encrypt(plaintext);
 // uint8_t *ciphertext=plaintext;
 // memcpy(buffer,ciphertext,AES_128_BLOCK_SIZE);
 const uint8_t *chunk;
 //uint8_t count;
 if(coap_get_payload(request,&chunk))
 {
    //count=count_digits(*chunk);
    seperate_digits(*chunk);
 }   
 printf("\n 4) the recieved node_id from authentucation request is %u",n_id);
 char c[100];
 uint8_t kc=c1^k;
 sprintf(c,"%u%u",kc,c2);
 uint8_t ch=(uint8_t) strtol(c,NULL,10);
 printf("\n 5) The generated challenge response is %u",ch);
 uint8_t *cha=&ch;
  coap_set_header_content_format(response, TEXT_PLAIN); //text/plain is the default, hence this option could be omitted. 
  //coap_set_header_etag(response, (uint8_t *)&length, 1);
  coap_set_payload(response, cha, sizeof(cha));
  
 // memcpy(buffer, response, strlen(response));
  //printf("%s",(char *)response);
}
