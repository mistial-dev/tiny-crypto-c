/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* libFuzzer harness for secure channel inputs from the peer: SCP11
 * certificates and authorizations, SCP11 protected messages and OSDP frames. */
#include <stdlib.h>
#include <string.h>
#include <tiny_crypto/osdp_sc.h>
#include <tiny_crypto/scp.h>

enum { MAX_INPUT = 4096, CERTIFICATES = 4, KEY_BYTES = 16, SESSION_BYTES = 1024 };

typedef union {
  uint8_t bytes[SESSION_BYTES];
  uint64_t align;
  void* pointer;
} SessionStorage;

static void fuzz_certificates(TC_bytes input)
{
  TC_SCP11_certificate_store store;
  TC_SCP11_gp_certificate certificate;
  TC_SCP11_authorizations authorizations;
  TC_SCP11_implementation implementation;
  TC_bytes chain[CERTIFICATES];
  size_t count;
  (void)TC_SCP11_certificate_store_parse(input, CERTIFICATES, &store);
  (void)TC_SCP11_certificate_store_chain(input, chain, CERTIFICATES, &count);
  (void)TC_SCP11_gp_certificate_parse(input, &certificate);
  (void)TC_SCP11_authorizations_parse(input, &authorizations);
  (void)TC_SCP11_implementation_parse(input, &implementation);
  if (input.length) {
    /* The first byte stands for the critical flag, then a short OID. */
    const size_t oid_length = input.length > 12 ? 10 : input.length - 1;
    TC_SCP11_x509_extension extension;
    (void)TC_SCP11_x509_extension_parse(
        (TC_bytes){input.data + 1, oid_length}, input.data[0] & 1,
        (TC_bytes){input.data + 1 + oid_length, input.length - 1 - oid_length}, &extension);
  }
}

/* A host and a card session over fixed keys, so fuzzed messages reach the
 * MAC, padding and length checks. */
static int scp11_open(SessionStorage* storage, TC_SCP_role role)
{
  static uint8_t key[KEY_BYTES], receipt[16];
  const TC_SCP11_auth_parameters parameters = {
      .variant = TC_SCP11_A, .key_usage = 0x3c, .key_length = KEY_BYTES};
  TC_SCP11_session_keys keys = {{receipt, 16},    {key, KEY_BYTES}, {key, KEY_BYTES},
                                {key, KEY_BYTES}, {key, KEY_BYTES}, KEY_BYTES};
  return TC_SCP11_messaging_init((TC_buffer){storage->bytes, sizeof storage->bytes}, role,
                                 TC_SCP03_S8, &parameters, &keys,
                                 (TC_bytes){receipt, sizeof receipt}) == TC_SCP_OK;
}

static void fuzz_scp_response(TC_bytes input)
{
  SessionStorage storage;
  const TC_buffer session = {storage.bytes, sizeof storage.bytes};
  uint8_t command_data[64], clear[MAX_INPUT];
  TC_SCP_command command = {0x80, 0xca, 0, 0, {NULL, 0}}, protected_command;
  size_t written;
  if (input.length < 2)
    return;
  if (!scp11_open(&storage, TC_SCP_ROLE_HOST))
    abort();
  if (TC_SCP11_session_command_protect(session, command,
                                       (TC_buffer){command_data, sizeof command_data},
                                       &protected_command, &written) != TC_SCP_OK)
    abort();
  const uint16_t status = (uint16_t)(input.data[0] << 8 | input.data[1]);
  (void)TC_SCP11_session_response_unprotect(session, (TC_bytes){input.data + 2, input.length - 2},
                                            status, (TC_buffer){clear, sizeof clear}, &written);
  TC_SCP11_session_clear(session);
}

static void fuzz_scp_command(TC_bytes input)
{
  SessionStorage storage;
  const TC_buffer session = {storage.bytes, sizeof storage.bytes};
  uint8_t clear[MAX_INPUT];
  TC_SCP_command command;
  if (input.length < 4)
    return;
  if (!scp11_open(&storage, TC_SCP_ROLE_CARD))
    abort();
  const TC_SCP_command protected_command = {input.data[0],
                                            input.data[1],
                                            input.data[2],
                                            input.data[3],
                                            {input.data + 4, input.length - 4}};
  (void)TC_SCP11_session_command_unprotect(session, protected_command,
                                           (TC_buffer){clear, sizeof clear}, &command);
  TC_SCP11_session_clear(session);
}

static void fuzz_osdp_open(TC_bytes input)
{
  static const uint8_t acu_random[8] = {1}, pd_random[8] = {2};
  const TC_OSDP_SC_key key = {TC_OSDP_SC_INSTALLATION, {NULL, 0}};
  TC_OSDP_SC_session acu = {{0}}, pd = {{0}};
  uint8_t pd_proof[16], acu_proof[16], rmac[16], plaintext[MAX_INPUT];
  size_t written;
  if (TC_OSDP_SC_acu_start(&acu, &key, (TC_bytes){acu_random, 8}) != TC_OSDP_SC_OK ||
      TC_OSDP_SC_pd_start(&pd, &key, (TC_bytes){acu_random, 8}, (TC_bytes){pd_random, 8},
                          (TC_buffer){pd_proof, 16}) != TC_OSDP_SC_OK ||
      TC_OSDP_SC_acu_verify(&acu, (TC_bytes){pd_random, 8}, (TC_bytes){pd_proof, 16},
                            (TC_buffer){acu_proof, 16}) != TC_OSDP_SC_OK ||
      TC_OSDP_SC_pd_complete(&pd, (TC_bytes){acu_proof, 16}, (TC_buffer){rmac, 16}) !=
          TC_OSDP_SC_OK ||
      TC_OSDP_SC_acu_complete(&acu, (TC_bytes){rmac, 16}) != TC_OSDP_SC_OK)
    abort();
  /* Layout: prefix length, tag, prefix, ciphertext. */
  if (input.length >= 5) {
    const size_t rest = input.length - 5;
    const size_t prefix = input.data[0] < rest ? input.data[0] : rest;
    (void)TC_OSDP_SC_open(
        &pd, (TC_bytes){input.data + 5, prefix}, (TC_bytes){input.data + 5 + prefix, rest - prefix},
        (TC_bytes){input.data + 1, 4}, (TC_buffer){plaintext, sizeof plaintext}, &written);
  }
  TC_OSDP_SC_clear(&acu);
  TC_OSDP_SC_clear(&pd);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t length);
int LLVMFuzzerTestOneInput(const uint8_t* data, size_t length)
{
  if (!length || length > MAX_INPUT)
    return 0;
  const TC_bytes input = {data + 1, length - 1};
  switch (data[0] & 3) {
  case 0:
    fuzz_certificates(input);
    break;
  case 1:
    fuzz_scp_response(input);
    break;
  case 2:
    fuzz_scp_command(input);
    break;
  default:
    fuzz_osdp_open(input);
    break;
  }
  return 0;
}
