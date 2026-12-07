/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/ec.h>
#include <tiny_crypto/hash.h>
#include <tiny_crypto/scp.h>
#include "internal.h"
#include "internal_ffi.h"
#include "ec_internal.h"

typedef struct {
  uint32_t id;
  size_t size;
  TC_status (*digest)(TC_bytes input, uint8_t* output);
} hash_entry;

static const hash_entry hashes[] = {
#if TC_SHA1_PUBLIC_ONESHOT
    {TC_FFI_SHA1, TC_SHA1_DIGESTLEN, TC_SHA1_digest},
#endif
#if TC_SHA224_PUBLIC_ONESHOT
    {TC_FFI_SHA224, TC_SHA224_DIGESTLEN, TC_SHA224_digest},
#endif
#if TC_SHA256_PUBLIC_ONESHOT
    {TC_FFI_SHA256, TC_SHA256_DIGESTLEN, TC_SHA256_digest},
#endif
#if TC_SHA384_PUBLIC_ONESHOT
    {TC_FFI_SHA384, TC_SHA384_DIGESTLEN, TC_SHA384_digest},
#endif
#if TC_SHA512_PUBLIC_ONESHOT
    {TC_FFI_SHA512, TC_SHA512_DIGESTLEN, TC_SHA512_digest},
#endif
    {0, 0, NULL},
};

static const hash_entry* hash_find(uint32_t algorithm)
{
  for (const hash_entry* entry = hashes; entry->digest; ++entry)
    if (entry->id == algorithm)
      return entry;
  return NULL;
}

uint32_t TC_FFI_CALL TC_FFI_abi_version(void)
{
  return TC_FFI_ABI_VERSION;
}

uint32_t TC_FFI_CALL TC_FFI_workspace_layout_matches(size_t size, size_t capacity_offset)
{
  return size == sizeof(TC_FFI_workspace) &&
         capacity_offset == offsetof(TC_FFI_workspace, capacity);
}

size_t TC_FFI_CALL TC_FFI_digest_size(uint32_t algorithm)
{
  const hash_entry* entry = hash_find(algorithm);
  return entry ? entry->size : 0;
}

int32_t TC_FFI_CALL TC_FFI_digest(uint32_t algorithm, const uint8_t* input, size_t length,
                                  uint8_t* digest, size_t capacity)
{
  const hash_entry* entry = hash_find(algorithm);
  if (!entry)
    return TC_FFI_UNSUPPORTED;
  if (!tc_internal_span_valid(input, length) || !digest ||
      !tc_internal_span_valid(digest, capacity))
    return TC_FFI_ARGUMENT;
  if (capacity < entry->size)
    return TC_FFI_LIMIT;
  return entry->digest((TC_bytes){input, length}, digest) == TC_OK ? TC_FFI_OK : TC_FFI_ERROR;
}

#if TC_EC_VERIFY_MASK
typedef struct {
  char pad;
  TC_ECDSA_workspace value;
} aligned_ecdsa_workspace;

static TC_EC_curve ec_curve(uint32_t curve)
{
  switch (curve) {
  case TC_FFI_P192:
    return TC_EC_P192;
  case TC_FFI_P256:
    return TC_EC_P256;
  case TC_FFI_P384:
    return TC_EC_P384;
  default:
    return TC_EC_UNKNOWN;
  }
}
#endif

size_t TC_FFI_CALL TC_FFI_ecdsa_workspace_size(uint32_t curve)
{
#if TC_EC_VERIFY_MASK
  return TC_EC_operation_work(ec_curve(curve), TC_EC_OPERATION_VERIFY) ? sizeof(TC_ECDSA_workspace)
                                                                       : 0;
#else
  (void)curve;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_ecdsa_workspace_alignment(uint32_t curve)
{
#if TC_EC_VERIFY_MASK
  return TC_EC_operation_work(ec_curve(curve), TC_EC_OPERATION_VERIFY)
             ? offsetof(aligned_ecdsa_workspace, value)
             : 0;
#else
  (void)curve;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_ecdsa_verify(uint32_t curve, const uint8_t* public_key,
                                        size_t public_key_length, const uint8_t* digest,
                                        size_t digest_length, const uint8_t* signature,
                                        size_t signature_length, const TC_FFI_workspace* workspace)
{
#if TC_EC_VERIFY_MASK
  const TC_EC_curve selected = ec_curve(curve);
  const size_t alignment = offsetof(aligned_ecdsa_workspace, value);
  TC_work_budget work = {TC_EC_operation_work(selected, TC_EC_OPERATION_VERIFY)};
  if (!work.remaining)
    return TC_FFI_UNSUPPORTED;
  if (!workspace || !workspace->data || (uintptr_t)workspace->data % alignment || !public_key ||
      !digest || !digest_length || !signature ||
      !tc_internal_span_valid(workspace->data, workspace->capacity))
    return TC_FFI_ARGUMENT;
  if (workspace->capacity < sizeof(TC_ECDSA_workspace))
    return TC_FFI_LIMIT;
  const TC_bytes inputs[] = {{public_key, public_key_length},
                             {digest, digest_length},
                             {signature, signature_length},
                             {(const uint8_t*)workspace, sizeof *workspace}};
  const TC_bytes scratch = {workspace->data, sizeof(TC_ECDSA_workspace)};
  if (!tc_internal_writes_disjoint(&scratch, 1, inputs, sizeof inputs / sizeof *inputs))
    return TC_FFI_ARGUMENT;
  const TC_EC_result status =
      TC_ECDSA_verify_digest(selected, inputs[0], inputs[1], inputs[2], workspace->data, &work);
  return ffi_result(status);
#else
  (void)curve;
  (void)public_key;
  (void)public_key_length;
  (void)digest;
  (void)digest_length;
  (void)signature;
  (void)signature_length;
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
static TC_bytes ffi_bytes(TC_FFI_bytes bytes)
{
  return (TC_bytes){bytes.data, bytes.length};
}

static int ffi_scp_workspace_valid(const TC_FFI_workspace* workspace, size_t alignment)
{
  return workspace && workspace->data && workspace->capacity &&
         (uintptr_t)workspace->data % alignment == 0 &&
         tc_internal_span_valid(workspace->data, workspace->capacity) &&
         tc_internal_ranges_disjoint(workspace->data, workspace->capacity, workspace,
                                     sizeof *workspace);
}

static int32_t ffi_scp_abort(const TC_FFI_workspace* workspace, size_t alignment,
                             void (*abort_session)(TC_buffer))
{
  if (!ffi_scp_workspace_valid(workspace, alignment))
    return TC_FFI_ARGUMENT;
  abort_session((TC_buffer){workspace->data, workspace->capacity});
  return TC_FFI_OK;
}

static int32_t ffi_scp_workspace_clear(const TC_FFI_workspace* workspace, size_t alignment)
{
  if (!ffi_scp_workspace_valid(workspace, alignment))
    return TC_FFI_ARGUMENT;
  TC_secure_zero(workspace->data, workspace->capacity);
  return TC_FFI_OK;
}
#endif

size_t TC_FFI_CALL TC_FFI_scp03_session_size(size_t key_length)
{
#if TC_SCP_ENABLE_03
  return TC_SCP03_session_size(key_length);
#else
  (void)key_length;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_scp03_session_alignment(size_t key_length)
{
#if TC_SCP_ENABLE_03
  return TC_SCP03_session_size(key_length) ? TC_SCP03_session_alignment() : 0;
#else
  (void)key_length;
  return 0;
#endif
}

#if TC_SCP_ENABLE_03
static int ffi_scp03_workspace_valid(const TC_FFI_workspace* workspace)
{
  return ffi_scp_workspace_valid(workspace, TC_SCP03_session_alignment());
}
#endif

#if TC_SCP_ENABLE_03
static int ffi_scp03_begin_buffers(const TC_FFI_workspace* workspace,
                                   const TC_FFI_scp03_configuration* configuration,
                                   const TC_FFI_scp03_challenges* challenges,
                                   const TC_FFI_bytes* peer, const TC_FFI_workspace* output,
                                   size_t* written)
{
  if (!configuration || !challenges || !ffi_scp03_workspace_valid(workspace))
    return 0;
  const TC_bytes inputs[] = {{(const uint8_t*)workspace, sizeof *workspace},
                             {(const uint8_t*)configuration, sizeof *configuration},
                             {(const uint8_t*)challenges, sizeof *challenges},
                             {(const uint8_t*)peer, peer ? sizeof *peer : 0},
                             {(const uint8_t*)output, output ? sizeof *output : 0},
                             ffi_bytes(configuration->static_encryption),
                             ffi_bytes(configuration->static_mac),
                             ffi_bytes(challenges->host),
                             ffi_bytes(challenges->card),
                             peer ? ffi_bytes(*peer) : (TC_bytes){NULL, 0}};
  const TC_bytes writes[] = {{workspace->data, workspace->capacity},
                             {output ? output->data : NULL, output ? output->capacity : 0},
                             {(const uint8_t*)written, written ? sizeof *written : 0}};
  return tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                     sizeof inputs / sizeof inputs[0]);
}

static TC_SCP03_configuration
ffi_scp03_configuration(const TC_FFI_scp03_configuration* configuration)
{
  return (TC_SCP03_configuration){.implementation = configuration->implementation,
                                  .static_encryption = ffi_bytes(configuration->static_encryption),
                                  .static_mac = ffi_bytes(configuration->static_mac)};
}
#endif

int32_t TC_FFI_CALL TC_FFI_scp03_host_begin(const TC_FFI_workspace* workspace,
                                            const TC_FFI_scp03_configuration* configuration,
                                            const TC_FFI_scp03_challenges* challenges,
                                            const TC_FFI_bytes* card_cryptogram)
{
#if TC_SCP03_ENABLE_HOST
  if (!card_cryptogram ||
      !ffi_scp03_begin_buffers(workspace, configuration, challenges, card_cryptogram, NULL, NULL))
    return TC_FFI_ARGUMENT;
  const TC_SCP03_configuration native = ffi_scp03_configuration(configuration);
  return ffi_result(TC_SCP03_host_begin(
      (TC_buffer){workspace->data, workspace->capacity}, &native,
      (TC_SCP03_challenges){ffi_bytes(challenges->host), ffi_bytes(challenges->card)},
      ffi_bytes(*card_cryptogram)));
#else
  (void)workspace;
  (void)configuration;
  (void)challenges;
  (void)card_cryptogram;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_card_begin(const TC_FFI_workspace* workspace,
                                            const TC_FFI_scp03_configuration* configuration,
                                            const TC_FFI_scp03_challenges* challenges,
                                            const TC_FFI_workspace* output, size_t* written)
{
#if TC_SCP03_ENABLE_CARD
  if (!output || !written ||
      !ffi_scp03_begin_buffers(workspace, configuration, challenges, NULL, output, written))
    return TC_FFI_ARGUMENT;
  const TC_SCP03_configuration native = ffi_scp03_configuration(configuration);
  TC_bytes cryptogram;
  const TC_SCP_result result = TC_SCP03_card_begin(
      (TC_buffer){workspace->data, workspace->capacity}, &native,
      (TC_SCP03_challenges){ffi_bytes(challenges->host), ffi_bytes(challenges->card)},
      (TC_buffer){output->data, output->capacity}, &cryptogram);
  if (result == TC_SCP_OK)
    *written = cryptogram.length;
  return ffi_result(result);
#else
  (void)workspace;
  (void)configuration;
  (void)challenges;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_session_clear(const TC_FFI_workspace* workspace)
{
#if TC_SCP_ENABLE_03
  return ffi_scp_workspace_clear(workspace, TC_SCP03_session_alignment());
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_session_begin_rmac(const TC_FFI_workspace* workspace,
                                                    uint8_t response_security)
{
#if TC_SCP_ENABLE_03
  if (!ffi_scp03_workspace_valid(workspace))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP03_session_begin_rmac((TC_buffer){workspace->data, workspace->capacity},
                                                response_security));
#else
  (void)workspace;
  (void)response_security;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_session_end_rmac(const TC_FFI_workspace* workspace)
{
#if TC_SCP_ENABLE_03
  if (!ffi_scp03_workspace_valid(workspace))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP03_session_end_rmac((TC_buffer){workspace->data, workspace->capacity}));
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_session_abort(const TC_FFI_workspace* workspace)
{
#if TC_SCP_ENABLE_03
  return ffi_scp_abort(workspace, TC_SCP03_session_alignment(), TC_SCP03_session_abort);
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_host_external_command(const TC_FFI_workspace* workspace,
                                                       uint8_t cla, uint8_t security_level,
                                                       const TC_FFI_workspace* output,
                                                       size_t* written)
{
#if TC_SCP03_ENABLE_HOST
  if (!output || !written || !ffi_scp03_workspace_valid(workspace))
    return TC_FFI_ARGUMENT;
  const TC_bytes inputs[] = {{(const uint8_t*)workspace, sizeof *workspace},
                             {(const uint8_t*)output, sizeof *output}};
  const TC_bytes writes[] = {{workspace->data, workspace->capacity},
                             {output->data, output->capacity},
                             {(const uint8_t*)written, sizeof *written}};
  if (!tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                   sizeof inputs / sizeof inputs[0]))
    return TC_FFI_ARGUMENT;

  TC_SCP_command command;
  const TC_SCP_result result = TC_SCP03_host_external_command(
      (TC_buffer){workspace->data, workspace->capacity}, cla, security_level,
      (TC_buffer){output->data, output->capacity}, &command);
  if (result == TC_SCP_OK)
    *written = command.data.length;
  return ffi_result(result);
#else
  (void)workspace;
  (void)cla;
  (void)security_level;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_host_external_finish(const TC_FFI_workspace* workspace,
                                                      uint16_t status_word)
{
#if TC_SCP03_ENABLE_HOST
  if (!ffi_scp03_workspace_valid(workspace))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP03_host_external_finish((TC_buffer){workspace->data, workspace->capacity},
                                                  status_word));
#else
  (void)workspace;
  (void)status_word;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_card_external_accept(const TC_FFI_workspace* workspace,
                                                      uint8_t cla, uint8_t ins, uint8_t p1,
                                                      uint8_t p2, const uint8_t* data,
                                                      size_t length)
{
#if TC_SCP03_ENABLE_CARD
  const TC_bytes body = {data, length};
  if (!ffi_scp03_workspace_valid(workspace) ||
      !tc_internal_writes_disjoint(&(TC_bytes){workspace->data, workspace->capacity}, 1, &body, 1))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP03_card_external_accept((TC_buffer){workspace->data, workspace->capacity},
                                                  (TC_SCP_command){cla, ins, p1, p2, body}));
#else
  (void)workspace;
  (void)cla;
  (void)ins;
  (void)p1;
  (void)p2;
  (void)data;
  (void)length;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
static int ffi_scp_message_buffers(const TC_FFI_workspace* workspace, size_t alignment,
                                   TC_bytes input, TC_buffer output, const uint8_t* cla,
                                   size_t* written)
{
  if (!written || !ffi_scp_workspace_valid(workspace, alignment))
    return 0;
  const TC_bytes inputs[] = {input, {(const uint8_t*)workspace, sizeof *workspace}};
  const TC_bytes writes[] = {{workspace->data, workspace->capacity},
                             {output.data, output.capacity},
                             {cla, cla ? 1u : 0u},
                             {(const uint8_t*)written, sizeof *written}};
  return tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                     sizeof inputs / sizeof inputs[0]);
}
#endif

#if TC_SCP03_ENABLE_HOST || TC_SCP11_ENABLE_HOST
static int32_t ffi_scp_command_protect(
    const TC_FFI_workspace* workspace, size_t alignment, uint8_t* cla, uint8_t ins, uint8_t p1,
    uint8_t p2, const uint8_t* input, size_t length, uint8_t* output, size_t capacity,
    size_t* written,
    TC_SCP_result (*operation)(TC_buffer, TC_SCP_command, TC_buffer, TC_SCP_command*, size_t*))
{
  const TC_bytes source = {input, length};
  const TC_buffer target = {output, capacity};
  TC_SCP_command result_command;
  if (cla == NULL || !ffi_scp_message_buffers(workspace, alignment, source, target, cla, written))
    return TC_FFI_ARGUMENT;
  const TC_SCP_command command = {*cla, ins, p1, p2, source};
  const TC_SCP_result result = operation((TC_buffer){workspace->data, workspace->capacity}, command,
                                         target, &result_command, written);
  if (result == TC_SCP_OK) {
    *cla = result_command.cla;
    *written = result_command.data.length;
  }
  return ffi_result(result);
}
#endif

#if TC_SCP03_ENABLE_CARD || TC_SCP11_ENABLE_CARD
static int32_t ffi_scp_command_unprotect(const TC_FFI_workspace* workspace, size_t alignment,
                                         uint8_t* cla, uint8_t ins, uint8_t p1, uint8_t p2,
                                         const uint8_t* input, size_t length, uint8_t* output,
                                         size_t capacity, size_t* written,
                                         TC_SCP_result (*operation)(TC_buffer, TC_SCP_command,
                                                                    TC_buffer, TC_SCP_command*))
{
  const TC_bytes source = {input, length};
  const TC_buffer target = {output, capacity};
  TC_SCP_command result_command;
  if (cla == NULL || !ffi_scp_message_buffers(workspace, alignment, source, target, cla, written))
    return TC_FFI_ARGUMENT;
  const TC_SCP_command command = {*cla, ins, p1, p2, source};
  const TC_SCP_result result = operation((TC_buffer){workspace->data, workspace->capacity}, command,
                                         target, &result_command);
  if (result == TC_SCP_OK) {
    *cla = result_command.cla;
    *written = result_command.data.length;
  }
  return ffi_result(result);
}
#endif

#if TC_SCP_ENABLE_03 || TC_SCP_ENABLE_11
static int32_t ffi_scp_response(const TC_FFI_workspace* workspace, size_t alignment,
                                uint16_t status_word, const uint8_t* input, size_t length,
                                uint8_t* output, size_t capacity, size_t* written,
                                TC_SCP_result (*operation)(TC_buffer, TC_bytes, uint16_t, TC_buffer,
                                                           size_t*))
{
  const TC_bytes source = {input, length};
  const TC_buffer target = {output, capacity};
  if (!ffi_scp_message_buffers(workspace, alignment, source, target, NULL, written))
    return TC_FFI_ARGUMENT;
  return ffi_result(operation((TC_buffer){workspace->data, workspace->capacity}, source,
                              status_word, target, written));
}
#endif

int32_t TC_FFI_CALL TC_FFI_scp03_message_capacity(const TC_FFI_workspace* workspace,
                                                  uint32_t operation, uint16_t status_word,
                                                  size_t input_length, size_t* required)
{
#if TC_SCP_ENABLE_03
  if (!workspace || !required || operation < TC_FFI_SCP_COMMAND_PROTECT ||
      operation > TC_FFI_SCP_RESPONSE_UNPROTECT ||
      !tc_internal_ranges_disjoint(workspace, sizeof *workspace, required, sizeof *required))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP03_message_capacity((TC_buffer){workspace->data, workspace->capacity},
                                              (TC_SCP_message_operation)operation, status_word,
                                              input_length, required));
#else
  (void)workspace;
  (void)operation;
  (void)status_word;
  (void)input_length;
  (void)required;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_message_capacity(const TC_FFI_workspace* workspace,
                                                  uint32_t operation, uint16_t status_word,
                                                  size_t input_length, size_t* required)
{
#if TC_SCP_ENABLE_11
  if (!workspace || !required || operation < TC_FFI_SCP_COMMAND_PROTECT ||
      operation > TC_FFI_SCP_RESPONSE_UNPROTECT ||
      !tc_internal_ranges_disjoint(workspace, sizeof *workspace, required, sizeof *required))
    return TC_FFI_ARGUMENT;
  return ffi_result(TC_SCP11_message_capacity((TC_buffer){workspace->data, workspace->capacity},
                                              (TC_SCP_message_operation)operation, status_word,
                                              input_length, required));
#else
  (void)workspace;
  (void)operation;
  (void)status_word;
  (void)input_length;
  (void)required;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_command_protect(const TC_FFI_workspace* workspace, uint8_t* cla,
                                                 uint8_t ins, uint8_t p1, uint8_t p2,
                                                 const uint8_t* input, size_t length,
                                                 uint8_t* output, size_t capacity, size_t* written)
{
#if TC_SCP03_ENABLE_HOST
  return ffi_scp_command_protect(workspace, TC_SCP03_session_alignment(), cla, ins, p1, p2, input,
                                 length, output, capacity, written,
                                 TC_SCP03_session_command_protect);
#else
  (void)workspace;
  (void)cla;
  (void)ins;
  (void)p1;
  (void)p2;
  (void)input;
  (void)length;
  (void)output;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_command_protect(const TC_FFI_workspace* workspace, uint8_t* cla,
                                                 uint8_t ins, uint8_t p1, uint8_t p2,
                                                 const uint8_t* input, size_t length,
                                                 uint8_t* output, size_t capacity, size_t* written)
{
#if TC_SCP11_ENABLE_HOST
  return ffi_scp_command_protect(workspace, TC_SCP11_session_alignment(), cla, ins, p1, p2, input,
                                 length, output, capacity, written,
                                 TC_SCP11_session_command_protect);
#else
  (void)workspace;
  (void)cla;
  (void)ins;
  (void)p1;
  (void)p2;
  (void)input;
  (void)length;
  (void)output;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_command_unprotect(const TC_FFI_workspace* workspace, uint8_t* cla,
                                                   uint8_t ins, uint8_t p1, uint8_t p2,
                                                   const uint8_t* input, size_t length,
                                                   uint8_t* output, size_t capacity,
                                                   size_t* written)
{
#if TC_SCP03_ENABLE_CARD
  return ffi_scp_command_unprotect(workspace, TC_SCP03_session_alignment(), cla, ins, p1, p2, input,
                                   length, output, capacity, written,
                                   TC_SCP03_session_command_unprotect);
#else
  (void)workspace;
  (void)cla;
  (void)ins;
  (void)p1;
  (void)p2;
  (void)input;
  (void)length;
  (void)output;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_command_unprotect(const TC_FFI_workspace* workspace, uint8_t* cla,
                                                   uint8_t ins, uint8_t p1, uint8_t p2,
                                                   const uint8_t* input, size_t length,
                                                   uint8_t* output, size_t capacity,
                                                   size_t* written)
{
#if TC_SCP11_ENABLE_CARD
  return ffi_scp_command_unprotect(workspace, TC_SCP11_session_alignment(), cla, ins, p1, p2, input,
                                   length, output, capacity, written,
                                   TC_SCP11_session_command_unprotect);
#else
  (void)workspace;
  (void)cla;
  (void)ins;
  (void)p1;
  (void)p2;
  (void)input;
  (void)length;
  (void)output;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_response_protect(const TC_FFI_workspace* workspace,
                                                  uint16_t status_word, const uint8_t* input,
                                                  size_t length, uint8_t* output, size_t capacity,
                                                  size_t* written)
{
#if TC_SCP03_ENABLE_CARD
  return ffi_scp_response(workspace, TC_SCP03_session_alignment(), status_word, input, length,
                          output, capacity, written, TC_SCP03_session_response_protect);
#else
  (void)workspace;
  (void)status_word;
  (void)input;
  (void)length;
  (void)output;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_response_protect(const TC_FFI_workspace* workspace,
                                                  uint16_t status_word, const uint8_t* input,
                                                  size_t length, uint8_t* output, size_t capacity,
                                                  size_t* written)
{
#if TC_SCP11_ENABLE_CARD
  return ffi_scp_response(workspace, TC_SCP11_session_alignment(), status_word, input, length,
                          output, capacity, written, TC_SCP11_session_response_protect);
#else
  (void)workspace;
  (void)status_word;
  (void)input;
  (void)length;
  (void)output;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp03_response_unprotect(const TC_FFI_workspace* workspace,
                                                    uint16_t status_word, const uint8_t* input,
                                                    size_t length, uint8_t* output, size_t capacity,
                                                    size_t* written)
{
#if TC_SCP03_ENABLE_HOST
  return ffi_scp_response(workspace, TC_SCP03_session_alignment(), status_word, input, length,
                          output, capacity, written, TC_SCP03_session_response_unprotect);
#else
  (void)workspace;
  (void)status_word;
  (void)input;
  (void)length;
  (void)output;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_response_unprotect(const TC_FFI_workspace* workspace,
                                                    uint16_t status_word, const uint8_t* input,
                                                    size_t length, uint8_t* output, size_t capacity,
                                                    size_t* written)
{
#if TC_SCP11_ENABLE_HOST
  return ffi_scp_response(workspace, TC_SCP11_session_alignment(), status_word, input, length,
                          output, capacity, written, TC_SCP11_session_response_unprotect);
#else
  (void)workspace;
  (void)status_word;
  (void)input;
  (void)length;
  (void)output;
  (void)capacity;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_SCP_ENABLE_11
typedef struct {
  char pad;
  TC_EC_workspace value;
} aligned_scp11_ec_workspace;

static TC_EC_curve scp11_curve(uint32_t curve)
{
  switch (curve) {
  case TC_FFI_P256:
    return TC_EC_P256;
  case TC_FFI_P384:
    return TC_EC_P384;
  case TC_FFI_P521:
    return TC_EC_P521;
  case TC_FFI_BRAINPOOL_P256:
    return TC_EC_BRAINPOOL_P256;
  case TC_FFI_BRAINPOOL_P384:
    return TC_EC_BRAINPOOL_P384;
  case TC_FFI_BRAINPOOL_P512:
    return TC_EC_BRAINPOOL_P512;
  default:
    return TC_EC_UNKNOWN;
  }
}
#endif

size_t TC_FFI_CALL TC_FFI_scp11_session_size(size_t key_length)
{
#if TC_SCP_ENABLE_11
  return TC_SCP11_session_size(key_length);
#else
  (void)key_length;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_scp11_session_alignment(size_t key_length)
{
#if TC_SCP_ENABLE_11
  return TC_SCP11_session_size(key_length) ? TC_SCP11_session_alignment() : 0;
#else
  (void)key_length;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_scp11_ec_workspace_size(uint32_t curve)
{
#if TC_SCP_ENABLE_11
  return tc_ec_scp11_coordinate_bytes(scp11_curve(curve)) ? sizeof(TC_EC_workspace) : 0;
#else
  (void)curve;
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_scp11_ec_workspace_alignment(uint32_t curve)
{
#if TC_SCP_ENABLE_11
  return tc_ec_scp11_coordinate_bytes(scp11_curve(curve))
             ? offsetof(aligned_scp11_ec_workspace, value)
             : 0;
#else
  (void)curve;
  return 0;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_session_clear(const TC_FFI_workspace* workspace)
{
#if TC_SCP_ENABLE_11
  return ffi_scp_workspace_clear(workspace, TC_SCP11_session_alignment());
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_session_abort(const TC_FFI_workspace* workspace)
{
#if TC_SCP_ENABLE_11
  return ffi_scp_abort(workspace, TC_SCP11_session_alignment(), TC_SCP11_session_abort);
#else
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_auth_command(const TC_FFI_scp11_auth_command_request* request,
                                              const TC_FFI_workspace* output, size_t* written)
{
#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_HOST
  if (!request || !written)
    return TC_FFI_ARGUMENT;
  const TC_buffer destination =
      output ? (TC_buffer){output->data, output->capacity} : (TC_buffer){NULL, 0};
  if (output && !output->data)
    return TC_FFI_ARGUMENT;
  const TC_bytes inputs[] = {
      {(const uint8_t*)request, sizeof *request},
      {(const uint8_t*)output, output ? sizeof *output : 0},
      ffi_bytes(request->host_id),
      ffi_bytes(request->ca_klcc_id),
      ffi_bytes(request->ephemeral_public),
  };
  const TC_bytes writes[] = {{destination.data, destination.capacity},
                             {(const uint8_t*)written, sizeof *written}};
  if (!tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                   sizeof inputs / sizeof inputs[0]))
    return TC_FFI_ARGUMENT;

  const TC_SCP11_auth_parameters parameters = {(TC_SCP11_variant)request->variant,
                                               request->key_usage,
                                               request->key_length,
                                               request->key_version,
                                               inputs[2],
                                               inputs[3]};
  size_t crt_length;
  return ffi_result(TC_SCP11_auth_command_data(scp11_curve(request->curve), &parameters, inputs[4],
                                               destination, written, &crt_length));
#else
  (void)request;
  (void)output;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_scp11_handshake_requirements(
    const TC_FFI_scp11_configuration* configuration, const TC_FFI_bytes* command,
    size_t* key_length, size_t* scratch_bytes, size_t* reply_bytes)
{
#if TC_SCP_ENABLE_11
  if (!configuration || !command || !key_length || !scratch_bytes || !reply_bytes)
    return TC_FFI_ARGUMENT;
  if (configuration->mode != TC_FFI_SCP03_S8 && configuration->mode != TC_FFI_SCP03_S16)
    return TC_FFI_ARGUMENT;
  const TC_bytes wire = ffi_bytes(*command);
  const TC_bytes identifier = ffi_bytes(configuration->sin_or_group);
  const TC_bytes domain = ffi_bytes(configuration->sdin);
  const TC_bytes inputs[] = {{(const uint8_t*)configuration, sizeof *configuration},
                             {(const uint8_t*)command, sizeof *command},
                             wire,
                             identifier,
                             domain};
  const TC_bytes outputs[] = {{(const uint8_t*)key_length, sizeof *key_length},
                              {(const uint8_t*)scratch_bytes, sizeof *scratch_bytes},
                              {(const uint8_t*)reply_bytes, sizeof *reply_bytes}};
  if (!tc_internal_writes_disjoint(outputs, 3, inputs, sizeof inputs / sizeof inputs[0]))
    return TC_FFI_ARGUMENT;

  const TC_EC_curve curve = scp11_curve(configuration->curve);
  TC_SCP11_auth_command parsed = {0};
  TC_SCP_result result =
      TC_SCP11_auth_command_parse(curve, configuration->key_version, wire, &parsed);
  if (result != TC_SCP_OK)
    return ffi_result(result);
  const size_t width = parsed.parameters.key_length;
  if (!TC_SCP11_session_size(width))
    return TC_FFI_UNSUPPORTED;
  size_t scratch;
  result = TC_SCP11_handshake_scratch_size(curve, parsed.parameters.variant,
                                           parsed.parameters.host_id.length, identifier.length,
                                           domain.length, &scratch);
  if (result != TC_SCP_OK)
    return ffi_result(result);
  *key_length = width;
  *scratch_bytes = scratch;
  *reply_bytes = TC_SCP11_auth_response_size(curve);
  return TC_FFI_OK;
#else
  (void)configuration;
  (void)command;
  (void)key_length;
  (void)scratch_bytes;
  (void)reply_bytes;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_SCP_ENABLE_11
static int32_t ffi_scp11_handshake_workspace(const TC_FFI_workspace* session,
                                             const TC_FFI_workspace* ec, TC_EC_curve curve,
                                             uint32_t mode)
{
  if (!tc_ec_scp11_coordinate_bytes(curve))
    return TC_FFI_UNSUPPORTED;
  if (mode != TC_FFI_SCP03_S8 && mode != TC_FFI_SCP03_S16)
    return TC_FFI_ARGUMENT;
  if (!ffi_scp_workspace_valid(session, TC_SCP11_session_alignment()) ||
      !ffi_scp_workspace_valid(ec, offsetof(aligned_scp11_ec_workspace, value)))
    return TC_FFI_ARGUMENT;
  return ec->capacity < sizeof(TC_EC_workspace) ? TC_FFI_LIMIT : TC_FFI_OK;
}

static TC_SCP_result ffi_scp11_keys_init(TC_SCP11_session_keys* keys, uint8_t bytes[5][32],
                                         size_t width)
{
  return TC_SCP11_session_keys_init(keys, (TC_buffer){bytes[0], width},
                                    (TC_buffer){bytes[1], width}, (TC_buffer){bytes[2], width},
                                    (TC_buffer){bytes[3], width}, (TC_buffer){bytes[4], width});
}

static void ffi_scp11_clear_scratch(const TC_FFI_workspace* ec, const TC_FFI_workspace* scratch)
{
  TC_secure_zero(ec->data, sizeof(TC_EC_workspace));
  TC_secure_zero(scratch->data, scratch->capacity);
}
#endif

int32_t TC_FFI_CALL TC_FFI_scp11_host_confirm(const TC_FFI_workspace* session,
                                              const TC_FFI_workspace* ec,
                                              const TC_FFI_scp11_configuration* configuration,
                                              const TC_FFI_scp11_host_request* request,
                                              const TC_FFI_workspace* scratch)
{
#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_HOST
  if (!configuration || !request || !scratch)
    return TC_FFI_ARGUMENT;
  const TC_EC_curve curve = scp11_curve(configuration->curve);
  const int32_t checked = ffi_scp11_handshake_workspace(session, ec, curve, configuration->mode);
  if (checked != TC_FFI_OK)
    return checked;
  const TC_bytes sent = ffi_bytes(request->command);
  const TC_bytes received = ffi_bytes(request->response);
  const TC_bytes trusted = ffi_bytes(request->trusted_card);
  const TC_bytes host_static = ffi_bytes(request->static_private);
  const TC_bytes host_ephemeral = ffi_bytes(request->ephemeral_private);
  const TC_bytes identifier = ffi_bytes(configuration->sin_or_group);
  const TC_bytes domain = ffi_bytes(configuration->sdin);
  const TC_bytes inputs[] = {sent,
                             received,
                             trusted,
                             host_static,
                             host_ephemeral,
                             identifier,
                             domain,
                             {(const uint8_t*)session, sizeof *session},
                             {(const uint8_t*)ec, sizeof *ec},
                             {(const uint8_t*)configuration, sizeof *configuration},
                             {(const uint8_t*)request, sizeof *request},
                             {(const uint8_t*)scratch, sizeof *scratch}};
  const TC_bytes writes[] = {{session->data, session->capacity},
                             {ec->data, ec->capacity},
                             {scratch->data, scratch->capacity}};
  if (!tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                   sizeof inputs / sizeof inputs[0]))
    return TC_FFI_ARGUMENT;

  TC_secure_zero(session->data, session->capacity);
  TC_SCP11_auth_command parsed = {0};
  TC_SCP_result result = TC_SCP_INVALID;
  if (request->status_word == 0x9000u)
    result = TC_SCP11_auth_command_parse(curve, configuration->key_version, sent, &parsed);
  if (result == TC_SCP_OK) {
    const size_t width = parsed.parameters.key_length;
    const size_t needed = TC_SCP11_session_size(width);
    if (needed == 0) {
      result = TC_SCP_UNSUPPORTED;
    } else if (session->capacity < needed) {
      result = TC_SCP_LIMIT;
    } else {
      uint8_t key_bytes[5][32];
      TC_SCP11_session_keys keys;
      TC_work_budget work = {configuration->work_units};
      result = ffi_scp11_keys_init(&keys, key_bytes, width);
      TC_bytes receipt = {NULL, 0};
      if (result == TC_SCP_OK)
        result = TC_SCP11_host_confirm(
            &(TC_SCP11_configuration){.curve = curve,
                                      .key_version = configuration->key_version,
                                      .sin_or_group = identifier,
                                      .sdin = domain},
            &(TC_SCP11_host_confirm_request){.command = sent,
                                             .response = received,
                                             .trusted_sd_public = trusted,
                                             .local_static_private = host_static,
                                             .local_ephemeral_private = host_ephemeral},
            &keys, ec->data, &work, (TC_buffer){scratch->data, scratch->capacity}, &receipt);
      if (result == TC_SCP_OK) {
        result = TC_SCP11_messaging_init_with_policy(
            (TC_buffer){session->data, session->capacity}, TC_SCP_ROLE_HOST,
            (TC_SCP03_mode)configuration->mode, &parsed.parameters, &keys, receipt, NULL, NULL);
      }
      TC_secure_zero(key_bytes, sizeof key_bytes);
    }
  }
  ffi_scp11_clear_scratch(ec, scratch);
  return ffi_result(result);
#else
  (void)session;
  (void)ec;
  (void)configuration;
  (void)request;
  (void)scratch;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_CARD
static TC_SCP_result ffi_scp11_authorize(void* context, const TC_SCP_command* command)
{
  const TC_FFI_scp11_policy* policy = context;
  return policy->authorize(policy->context, command->cla, command->ins, command->p1, command->p2,
                           command->data.data, command->data.length) == TC_FFI_OK
             ? TC_SCP_OK
             : TC_SCP_INVALID;
}
#endif

int32_t TC_FFI_CALL TC_FFI_scp11_card_reply(const TC_FFI_workspace* session,
                                            const TC_FFI_workspace* ec,
                                            const TC_FFI_scp11_configuration* configuration,
                                            const TC_FFI_scp11_card_request* request,
                                            const TC_FFI_scp11_policy* policy,
                                            const TC_FFI_workspace* scratch,
                                            const TC_FFI_workspace* response, size_t* written)
{
#if TC_SCP_ENABLE_11 && TC_SCP11_ENABLE_CARD
  if (!configuration || !request || !scratch || !response || !written)
    return TC_FFI_ARGUMENT;
  const TC_EC_curve curve = scp11_curve(configuration->curve);
  const int32_t checked = ffi_scp11_handshake_workspace(session, ec, curve, configuration->mode);
  if (checked != TC_FFI_OK)
    return checked;
  const TC_bytes command_data = ffi_bytes(request->command);
  const TC_bytes trusted = ffi_bytes(request->trusted_host);
  const TC_bytes card_static = ffi_bytes(request->static_private);
  const TC_bytes card_ephemeral = ffi_bytes(request->ephemeral_private);
  const TC_bytes public_point = ffi_bytes(request->card_public);
  const TC_bytes identifier = ffi_bytes(configuration->sin_or_group);
  const TC_bytes domain = ffi_bytes(configuration->sdin);
  const TC_bytes inputs[] = {command_data,
                             trusted,
                             card_static,
                             card_ephemeral,
                             public_point,
                             identifier,
                             domain,
                             {(const uint8_t*)session, sizeof *session},
                             {(const uint8_t*)ec, sizeof *ec},
                             {(const uint8_t*)configuration, sizeof *configuration},
                             {(const uint8_t*)request, sizeof *request},
                             {(const uint8_t*)scratch, sizeof *scratch},
                             {(const uint8_t*)response, sizeof *response},
                             {(const uint8_t*)policy, policy ? sizeof *policy : 0}};
  const TC_bytes writes[] = {{session->data, session->capacity},
                             {ec->data, ec->capacity},
                             {scratch->data, scratch->capacity},
                             {response->data, response->capacity},
                             {(const uint8_t*)written, sizeof *written}};
  if (!tc_internal_writes_disjoint(writes, sizeof writes / sizeof writes[0], inputs,
                                   sizeof inputs / sizeof inputs[0]))
    return TC_FFI_ARGUMENT;

  TC_secure_zero(session->data, session->capacity);
  TC_SCP11_auth_command parsed = {0};
  TC_SCP_result result =
      TC_SCP11_auth_command_parse(curve, configuration->key_version, command_data, &parsed);
  if (result == TC_SCP_OK) {
    const size_t width = parsed.parameters.key_length;
    const size_t needed = TC_SCP11_session_size(width);
    if (needed == 0) {
      result = TC_SCP_UNSUPPORTED;
    } else if ((policy && !policy->authorize) ||
               (parsed.parameters.variant == TC_SCP11_C && !policy)) {
      result = TC_SCP_ARGUMENT;
    } else if (session->capacity < needed) {
      result = TC_SCP_LIMIT;
    } else {
      uint8_t key_bytes[5][32];
      TC_SCP11_session_keys keys;
      TC_SCP11_card_response reply = {.output = {response->data, response->capacity}};
      TC_work_budget work = {configuration->work_units};
      result = ffi_scp11_keys_init(&keys, key_bytes, width);
      if (result == TC_SCP_OK)
        result = TC_SCP11_card_reply(
            &(TC_SCP11_configuration){.curve = curve,
                                      .key_version = configuration->key_version,
                                      .sin_or_group = identifier,
                                      .sdin = domain},
            &(TC_SCP11_card_reply_request){.command = command_data,
                                           .peer_static_public = trusted,
                                           .local_static_private = card_static,
                                           .local_ephemeral_private = card_ephemeral,
                                           .local_public = public_point},
            &keys, ec->data, &work, (TC_buffer){scratch->data, scratch->capacity}, &reply);
      if (result == TC_SCP_OK) {
        result = TC_SCP11_messaging_init_with_policy(
            (TC_buffer){session->data, session->capacity}, TC_SCP_ROLE_CARD,
            (TC_SCP03_mode)configuration->mode, &parsed.parameters, &keys, reply.receipt,
            policy ? ffi_scp11_authorize : NULL, (void*)policy);
        if (result == TC_SCP_OK)
          *written = reply.encoded.length;
        else
          TC_secure_zero(response->data, reply.encoded.length);
      }
      TC_secure_zero(key_bytes, sizeof key_bytes);
    }
  }
  ffi_scp11_clear_scratch(ec, scratch);
  return ffi_result(result);
#else
  (void)session;
  (void)ec;
  (void)configuration;
  (void)request;
  (void)policy;
  (void)scratch;
  (void)response;
  (void)written;
  return TC_FFI_UNSUPPORTED;
#endif
}

static uint32_t ffi_record_layout(size_t size, const size_t* offsets, size_t count,
                                  size_t native_size, const size_t* native_offsets,
                                  size_t native_count)
{
  if (size != native_size || !offsets || count != native_count)
    return 0;
  for (size_t i = 0; i < native_count; ++i)
    if (offsets[i] != native_offsets[i])
      return 0;
  return 1;
}

uint32_t TC_FFI_CALL TC_FFI_scp_layout_matches(uint32_t record, size_t size, const size_t* offsets,
                                               size_t count)
{
  switch (record) {
  case TC_FFI_SCP_LAYOUT_BYTES: {
    static const size_t native_offsets[] = {
        offsetof(TC_FFI_bytes, data),
        offsetof(TC_FFI_bytes, length),
    };
    return ffi_record_layout(size, offsets, count, sizeof(TC_FFI_bytes), native_offsets,
                             sizeof native_offsets / sizeof native_offsets[0]);
  }
  case TC_FFI_SCP11_LAYOUT_AUTH_COMMAND: {
    static const size_t native_offsets[] = {
        offsetof(TC_FFI_scp11_auth_command_request, curve),
        offsetof(TC_FFI_scp11_auth_command_request, variant),
        offsetof(TC_FFI_scp11_auth_command_request, key_version),
        offsetof(TC_FFI_scp11_auth_command_request, key_usage),
        offsetof(TC_FFI_scp11_auth_command_request, key_length),
        offsetof(TC_FFI_scp11_auth_command_request, host_id),
        offsetof(TC_FFI_scp11_auth_command_request, ca_klcc_id),
        offsetof(TC_FFI_scp11_auth_command_request, ephemeral_public),
    };
    return ffi_record_layout(size, offsets, count, sizeof(TC_FFI_scp11_auth_command_request),
                             native_offsets, sizeof native_offsets / sizeof native_offsets[0]);
  }
  case TC_FFI_SCP11_LAYOUT_CONFIGURATION: {
    static const size_t native_offsets[] = {
        offsetof(TC_FFI_scp11_configuration, curve),
        offsetof(TC_FFI_scp11_configuration, mode),
        offsetof(TC_FFI_scp11_configuration, work_units),
        offsetof(TC_FFI_scp11_configuration, key_version),
        offsetof(TC_FFI_scp11_configuration, sin_or_group),
        offsetof(TC_FFI_scp11_configuration, sdin),
    };
    return ffi_record_layout(size, offsets, count, sizeof(TC_FFI_scp11_configuration),
                             native_offsets, sizeof native_offsets / sizeof native_offsets[0]);
  }
  case TC_FFI_SCP11_LAYOUT_HOST_REQUEST: {
    static const size_t native_offsets[] = {
        offsetof(TC_FFI_scp11_host_request, status_word),
        offsetof(TC_FFI_scp11_host_request, command),
        offsetof(TC_FFI_scp11_host_request, response),
        offsetof(TC_FFI_scp11_host_request, trusted_card),
        offsetof(TC_FFI_scp11_host_request, static_private),
        offsetof(TC_FFI_scp11_host_request, ephemeral_private),
    };
    return ffi_record_layout(size, offsets, count, sizeof(TC_FFI_scp11_host_request),
                             native_offsets, sizeof native_offsets / sizeof native_offsets[0]);
  }
  case TC_FFI_SCP11_LAYOUT_CARD_REQUEST: {
    static const size_t native_offsets[] = {
        offsetof(TC_FFI_scp11_card_request, command),
        offsetof(TC_FFI_scp11_card_request, trusted_host),
        offsetof(TC_FFI_scp11_card_request, static_private),
        offsetof(TC_FFI_scp11_card_request, ephemeral_private),
        offsetof(TC_FFI_scp11_card_request, card_public),
    };
    return ffi_record_layout(size, offsets, count, sizeof(TC_FFI_scp11_card_request),
                             native_offsets, sizeof native_offsets / sizeof native_offsets[0]);
  }
  case TC_FFI_SCP11_LAYOUT_POLICY: {
    static const size_t native_offsets[] = {
        offsetof(TC_FFI_scp11_policy, authorize),
        offsetof(TC_FFI_scp11_policy, context),
    };
    return ffi_record_layout(size, offsets, count, sizeof(TC_FFI_scp11_policy), native_offsets,
                             sizeof native_offsets / sizeof native_offsets[0]);
  }
  case TC_FFI_SCP03_LAYOUT_CONFIGURATION: {
    static const size_t native_offsets[] = {offsetof(TC_FFI_scp03_configuration, implementation),
                                            offsetof(TC_FFI_scp03_configuration, static_encryption),
                                            offsetof(TC_FFI_scp03_configuration, static_mac)};
    return ffi_record_layout(size, offsets, count, sizeof(TC_FFI_scp03_configuration),
                             native_offsets, sizeof native_offsets / sizeof native_offsets[0]);
  }
  case TC_FFI_SCP03_LAYOUT_CHALLENGES: {
    static const size_t native_offsets[] = {offsetof(TC_FFI_scp03_challenges, host),
                                            offsetof(TC_FFI_scp03_challenges, card)};
    return ffi_record_layout(size, offsets, count, sizeof(TC_FFI_scp03_challenges), native_offsets,
                             sizeof native_offsets / sizeof native_offsets[0]);
  }
  case TC_FFI_SCP_TDEA_LAYOUT_CONFIGURATION: {
    static const size_t native_offsets[] = {
        offsetof(TC_FFI_scp_tdea_configuration, protocol),
        offsetof(TC_FFI_scp_tdea_configuration, role),
        offsetof(TC_FFI_scp_tdea_configuration, implementation),
        offsetof(TC_FFI_scp_tdea_configuration, encryption_key),
        offsetof(TC_FFI_scp_tdea_configuration, mac_key),
        offsetof(TC_FFI_scp_tdea_configuration, data_encryption_key),
    };
    return ffi_record_layout(size, offsets, count, sizeof(TC_FFI_scp_tdea_configuration),
                             native_offsets, sizeof native_offsets / sizeof native_offsets[0]);
  }
  case TC_FFI_SCP_TDEA_LAYOUT_CHALLENGES: {
    static const size_t native_offsets[] = {
        offsetof(TC_FFI_scp_tdea_challenges, host),
        offsetof(TC_FFI_scp_tdea_challenges, card),
        offsetof(TC_FFI_scp_tdea_challenges, sequence_counter),
        offsetof(TC_FFI_scp_tdea_challenges, application_aid),
    };
    return ffi_record_layout(size, offsets, count, sizeof(TC_FFI_scp_tdea_challenges),
                             native_offsets, sizeof native_offsets / sizeof native_offsets[0]);
  }
  case TC_FFI_SCP_TDEA_LAYOUT_COMMAND: {
    static const size_t native_offsets[] = {
        offsetof(TC_FFI_scp_tdea_command, cla),  offsetof(TC_FFI_scp_tdea_command, ins),
        offsetof(TC_FFI_scp_tdea_command, p1),   offsetof(TC_FFI_scp_tdea_command, p2),
        offsetof(TC_FFI_scp_tdea_command, data),
    };
    return ffi_record_layout(size, offsets, count, sizeof(TC_FFI_scp_tdea_command), native_offsets,
                             sizeof native_offsets / sizeof native_offsets[0]);
  }
  default:
    return 0;
  }
}
