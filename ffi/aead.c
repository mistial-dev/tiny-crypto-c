/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/aes.h>
#include "aes_tag_internal.h"
#include "internal_ffi.h"
#include "aes_internal.h"
#include <string.h>

typedef TC_status (*seal_fn)(TC_bytes, TC_bytes, TC_bytes, TC_bytes, TC_buffer, TC_buffer);
typedef TC_status (*open_fn)(TC_bytes, TC_bytes, TC_bytes, TC_bytes, TC_bytes, TC_buffer);

typedef struct {
  uint32_t mode;
  unsigned seal_widths, open_widths;
  seal_fn seal[2];
  open_fn open[2];
} aead_entry;

/* C12.22 authenticates the cleartext header as the nonce. The native functions
 * refuse a header of one block or less, reported here as an argument error. */
#if TC_AES_EAX_PRIME_SEAL_MASK
static TC_status prime_seal(TC_bytes key, TC_bytes header, TC_bytes aad, TC_bytes text,
                            TC_buffer output, TC_buffer tag)
{
  if (header.length <= TC_AES_BLOCKLEN || aad.length || tag.capacity != TC_AES_EAX_PRIME_TAG_LEN)
    return TC_RESULT_ARGUMENT;
  return TC_AES_EAX_PRIME_encrypt(key, header, text, output, tag);
}
#endif

#if TC_AES_EAX_PRIME_OPEN_MASK
static TC_status prime_open(TC_bytes key, TC_bytes header, TC_bytes aad, TC_bytes text,
                            TC_bytes tag, TC_buffer output)
{
  if (header.length <= TC_AES_BLOCKLEN || aad.length || tag.length != TC_AES_EAX_PRIME_TAG_LEN)
    return TC_RESULT_ARGUMENT;
  return TC_AES_EAX_PRIME_decrypt(key, header, text, tag, output);
}
#endif

/* Default and short-tag forms of one direction. */
#if TC_FOOTGUN_SHORT_TAGS
#define AEAD_PAIR(name) {name, name##_short_tag}
#else
#define AEAD_PAIR(name) {name, NULL}
#endif

/* Keep disabled directions free of references to unlinked implementations. */
static const aead_entry modes[] = {
#if TC_AES_GCM_SEAL_ONESHOT_MASK || TC_AES_GCM_OPEN_MASK
    {
        TC_FFI_AES_GCM,
        TC_AES_GCM_SEAL_ONESHOT_MASK,
        TC_AES_GCM_OPEN_MASK,
#if TC_AES_GCM_SEAL_ONESHOT_MASK
        .seal = AEAD_PAIR(TC_AES_GCM_encrypt),
#endif
#if TC_AES_GCM_OPEN_MASK
        .open = AEAD_PAIR(TC_AES_GCM_decrypt),
#endif
    },
#endif
#if TC_AES_CCM_SEAL_MASK || TC_AES_CCM_OPEN_MASK
    {
        TC_FFI_AES_CCM,
        TC_AES_CCM_SEAL_MASK,
        TC_AES_CCM_OPEN_MASK,
#if TC_AES_CCM_SEAL_MASK
        .seal = AEAD_PAIR(TC_AES_CCM_encrypt),
#endif
#if TC_AES_CCM_OPEN_MASK
        .open = AEAD_PAIR(TC_AES_CCM_decrypt),
#endif
    },
#endif
#if TC_AES_EAX_SEAL_MASK || TC_AES_EAX_OPEN_MASK
    {
        TC_FFI_AES_EAX,
        TC_AES_EAX_SEAL_MASK,
        TC_AES_EAX_OPEN_MASK,
#if TC_AES_EAX_SEAL_MASK
        .seal = AEAD_PAIR(TC_AES_EAX_encrypt),
#endif
#if TC_AES_EAX_OPEN_MASK
        .open = AEAD_PAIR(TC_AES_EAX_decrypt),
#endif
    },
#endif
#if TC_AES_EAX_PRIME_SEAL_MASK || TC_AES_EAX_PRIME_OPEN_MASK
    {
        TC_FFI_AES_EAX_PRIME,
        TC_AES_EAX_PRIME_SEAL_MASK,
        TC_AES_EAX_PRIME_OPEN_MASK,
#if TC_AES_EAX_PRIME_SEAL_MASK
        .seal = {NULL, prime_seal},
#endif
#if TC_AES_EAX_PRIME_OPEN_MASK
        .open = {NULL, prime_open},
#endif
    },
#endif
    {0, 0, 0, {NULL, NULL}, {NULL, NULL}},
};

static const aead_entry* find_mode(uint32_t mode)
{
  const aead_entry* entry = modes;
  while (entry->mode && entry->mode != mode)
    ++entry;
  return entry;
}

/* The native AEAD entry points report every rejected length or overlap as
 * TC_ERROR. Software AES has no failing backend, so that status is an
 * argument error here. */
static int32_t aead_result(TC_status result)
{
#if !TC_AES_HARDWARE_BLOCK && !TC_AES_HARDWARE_DECRYPT_BLOCK && !TC_AES_HARDWARE_CCM &&            \
    !TC_AES_HARDWARE_CBC_ENCRYPT && !TC_AES_HARDWARE_CBC_MAC
  if (result == TC_ERROR)
    return TC_FFI_ARGUMENT;
#endif
  return ffi_result(result);
}

/* A short-tag request in a build without the footgun switch. EAX' passes its fixed
 * four-byte tag under the short policy and has its own switch. */
static int short_tag_closed(uint32_t mode, uint32_t policy)
{
#if TC_FOOTGUN_SHORT_TAGS
  (void)mode;
  (void)policy;
  return 0;
#else
  return policy == TC_FFI_AEAD_SHORT && mode != TC_FFI_AES_EAX_PRIME;
#endif
}

uint32_t TC_FFI_CALL TC_FFI_aead_can_seal(uint32_t mode, size_t key_length)
{
  const unsigned widths = find_mode(mode)->seal_widths;
  return TC_AES_WIDTH_ALLOWED(widths, key_length) ? 1u : 0u;
}

uint32_t TC_FFI_CALL TC_FFI_aead_can_open(uint32_t mode, size_t key_length)
{
  const unsigned widths = find_mode(mode)->open_widths;
  return TC_AES_WIDTH_ALLOWED(widths, key_length) ? 1u : 0u;
}

int32_t TC_FFI_CALL TC_FFI_aead_seal(uint32_t mode, uint32_t policy, TC_FFI_bytes key,
                                     TC_FFI_bytes nonce, TC_FFI_bytes aad, TC_FFI_bytes plaintext,
                                     TC_FFI_buffer ciphertext, TC_FFI_buffer tag)
{
  const aead_entry* entry = find_mode(mode);
  if (!TC_AES_WIDTH_ALLOWED(entry->seal_widths, key.length) || short_tag_closed(mode, policy))
    return TC_FFI_UNSUPPORTED;
  if (policy > TC_FFI_AEAD_SHORT || !entry->seal[policy])
    return TC_FFI_ARGUMENT;
  if (ciphertext.capacity < plaintext.length)
    return TC_FFI_LIMIT;
  return aead_result(entry->seal[policy](ffi_bytes(key), ffi_bytes(nonce), ffi_bytes(aad),
                                         ffi_bytes(plaintext), ffi_output(ciphertext),
                                         ffi_output(tag)));
}

int32_t TC_FFI_CALL TC_FFI_aead_open(uint32_t mode, uint32_t policy, TC_FFI_bytes key,
                                     TC_FFI_bytes nonce, TC_FFI_bytes aad, TC_FFI_bytes ciphertext,
                                     TC_FFI_bytes tag, TC_FFI_buffer plaintext)
{
  const aead_entry* entry = find_mode(mode);
  if (!TC_AES_WIDTH_ALLOWED(entry->open_widths, key.length) || short_tag_closed(mode, policy))
    return TC_FFI_UNSUPPORTED;
  if (policy > TC_FFI_AEAD_SHORT || !entry->open[policy])
    return TC_FFI_ARGUMENT;
  if (plaintext.capacity < ciphertext.length)
    return TC_FFI_LIMIT;
  return aead_result(entry->open[policy](ffi_bytes(key), ffi_bytes(nonce), ffi_bytes(aad),
                                         ffi_bytes(ciphertext), ffi_bytes(tag),
                                         ffi_output(plaintext)));
}

/* Separate from hash and MAC selectors and the cipher tags in cipher.c.
 * Use a typed local for the pointer-free GCM state. Foreign storage can
 * start at any byte boundary. The second byte records the key width. */
enum { GCM_TAG = 0x3e, GCM_HEADER = 2 };
typedef enum { GCM_AAD, GCM_TEXT, GCM_FINISH } gcm_operation;

size_t TC_FFI_CALL TC_FFI_gcm_workspace_size(size_t key_length)
{
#if TC_ENABLE_AES && TC_AES_GCM_SEAL_STREAM_MASK
  if (TC_AES_WIDTH_ALLOWED(TC_AES_GCM_SEAL_STREAM_MASK, key_length))
    return GCM_HEADER + sizeof(struct TC_AES_GCM_ctx);
#else
  (void)key_length;
#endif
  return 0;
}

int32_t TC_FFI_CALL TC_FFI_gcm_init(uint32_t policy, TC_FFI_bytes key, TC_FFI_bytes nonce,
                                    size_t tag_length, const TC_FFI_workspace* workspace)
{
#if TC_ENABLE_AES && TC_AES_GCM_SEAL_STREAM_MASK
  const size_t size = TC_FFI_gcm_workspace_size(key.length);
  if (!size || short_tag_closed(TC_FFI_AES_GCM, policy))
    return TC_FFI_UNSUPPORTED;
  if (!ffi_workspace_disjoint(workspace, key.data, key.length) ||
      !ffi_workspace_disjoint(workspace, nonce.data, nonce.length))
    return TC_FFI_ARGUMENT;
  if (workspace->capacity < size)
    return TC_FFI_LIMIT;
  /* Every rejection leaves the workspace, and a stream it holds, unchanged. */
  if (policy > TC_FFI_AEAD_SHORT || tc_aes_gcm_tag_class(tag_length) != (int)policy ||
      !nonce.length || nonce.length > TC_AES_GCM_MAX_IV_BYTES)
    return TC_FFI_ARGUMENT;
  struct TC_AES_GCM_ctx ctx;
#if TC_FOOTGUN_SHORT_TAGS
  TC_status result = (policy ? TC_AES_GCM_init_short_tag
                             : TC_AES_GCM_init)(&ctx, ffi_bytes(key), ffi_bytes(nonce), tag_length);
#else
  TC_status result = TC_AES_GCM_init(&ctx, ffi_bytes(key), ffi_bytes(nonce), tag_length);
#endif
  if (result == TC_OK) {
    uint8_t* storage = workspace->data;
    TC_secure_zero(storage, workspace->capacity);
    storage[0] = GCM_TAG;
    storage[1] = (uint8_t)key.length;
    memcpy(storage + GCM_HEADER, &ctx, sizeof ctx);
  }
  TC_AES_GCM_ctx_clear(&ctx);
  return aead_result(result);
#else
  (void)policy;
  (void)key;
  (void)nonce;
  (void)tag_length;
  (void)workspace;
  return TC_FFI_UNSUPPORTED;
#endif
}

static int32_t gcm_apply(const TC_FFI_workspace* workspace, gcm_operation op, TC_bytes aad,
                         TC_buffer output)
{
#if TC_ENABLE_AES && TC_AES_GCM_SEAL_STREAM_MASK
  if (!ffi_workspace_disjoint(workspace, aad.data, aad.length) ||
      !ffi_workspace_disjoint(workspace, output.data, output.capacity) ||
      workspace->capacity < GCM_HEADER)
    return TC_FFI_ARGUMENT;
  uint8_t* storage = workspace->data;
  if (storage[0] != GCM_TAG || !TC_FFI_gcm_workspace_size(storage[1]))
    return TC_FFI_STATE;
  struct TC_AES_GCM_ctx ctx;
  if (workspace->capacity < GCM_HEADER + sizeof ctx)
    return TC_FFI_LIMIT;
  memcpy(&ctx, storage + GCM_HEADER, sizeof ctx);
  /* A damaged context holds no live stream. */
  int32_t status = TC_FFI_STATE;
  /* Check indices before using them to read the caller's saved state. */
  if (ctx.ghash_len >= TC_AES_BLOCKLEN || ctx.stream_pos > TC_AES_BLOCKLEN ||
      tc_aes_gcm_tag_class(ctx.tag_len) < 0)
    goto done;
#if !TC_AES_GCM_FIXED_KEY && (TC_AES_GCM_WIDTH_MASK & (TC_AES_GCM_WIDTH_MASK - 1))
  if (ctx.rounds != tc_aes_round_count(storage[1]))
    goto done;
#endif
  if (op == GCM_FINISH && output.capacity < ctx.tag_len) {
    status = TC_FFI_LIMIT;
    goto done;
  }
  /* All AAD precedes the first update. */
  if (op == GCM_AAD && ctx.phase != TC_AES_GCM_PHASE_AAD)
    goto done;
  TC_status result;
  if (op == GCM_AAD)
    result = TC_AES_GCM_aad_update(&ctx, aad);
  else if (op == GCM_TEXT)
    result = TC_AES_GCM_encrypt_update(&ctx, output);
  else
    result = TC_AES_GCM_encrypt_finish(&ctx, output);
  /* A backend failure, like successful finalization, wipes the native key
   * and tag length. Other input errors retain the original state for retry. */
  if (!ctx.tag_len)
    TC_secure_zero(storage, workspace->capacity);
  else if (result == TC_OK)
    memcpy(storage + GCM_HEADER, &ctx, sizeof ctx);
  status = result != TC_OK && ctx.tag_len ? TC_FFI_ARGUMENT : ffi_result(result);
done:
  TC_AES_GCM_ctx_clear(&ctx);
  return status;
#else
  (void)workspace;
  (void)op;
  (void)aad;
  (void)output;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_gcm_aad_update(const TC_FFI_workspace* workspace, TC_FFI_bytes aad)
{
  return gcm_apply(workspace, GCM_AAD, ffi_bytes(aad), (TC_buffer){NULL, 0});
}

int32_t TC_FFI_CALL TC_FFI_gcm_update(const TC_FFI_workspace* workspace, TC_FFI_buffer data)
{
  return gcm_apply(workspace, GCM_TEXT, (TC_bytes){NULL, 0}, ffi_output(data));
}

int32_t TC_FFI_CALL TC_FFI_gcm_finish(const TC_FFI_workspace* workspace, TC_FFI_buffer tag)
{
  return gcm_apply(workspace, GCM_FINISH, (TC_bytes){NULL, 0}, ffi_output(tag));
}

int32_t TC_FFI_CALL TC_FFI_gcm_clear(const TC_FFI_workspace* workspace)
{
  return ffi_workspace_clear(workspace, 1);
}
