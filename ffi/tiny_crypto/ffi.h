/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Host ABI for foreign runtimes. See docs/ffi.md for configuration and loading. */
#ifndef TINY_CRYPTO_FFI_H_
#define TINY_CRYPTO_FFI_H_

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define TC_FFI_CALL __cdecl
#if defined(TC_FFI_BUILD)
#define TC_FFI_API __declspec(dllexport)
#else
#define TC_FFI_API __declspec(dllimport)
#endif
#else
#define TC_FFI_CALL
#if defined(__GNUC__) || defined(__clang__)
#define TC_FFI_API __attribute__((visibility("default")))
#else
#define TC_FFI_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define TC_FFI_ABI_VERSION UINT32_C(1)

/* Function results use int32_t. The enum only names the numeric values. */
enum {
  TC_FFI_OK = 0,
  TC_FFI_ARGUMENT = 1,
  TC_FFI_LIMIT = 2,
  TC_FFI_UNSUPPORTED = 3,
  TC_FFI_INVALID = 4,
  TC_FFI_ERROR = 5
};

enum {
  TC_FFI_SHA1 = 1,
  TC_FFI_SHA224 = 2,
  TC_FFI_SHA256 = 3,
  TC_FFI_SHA384 = 4,
  TC_FFI_SHA512 = 5
};

enum { TC_FFI_P192 = 192, TC_FFI_P256 = 256, TC_FFI_P384 = 384 };

typedef struct {
  void* data;
  size_t capacity;
} TC_FFI_workspace;

TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_abi_version(void);
/* Compare the binding's descriptor size and capacity field offset before use. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_workspace_layout_matches(size_t size,
                                                                size_t capacity_offset);

/* Output bytes for an enabled hash, or zero for an unavailable identifier. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_digest_size(uint32_t algorithm);

/* Write the full digest. NULL input is valid with length zero. The output
 * may overlap the input and changes only on OK. A short output returns LIMIT. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_digest(uint32_t algorithm, const uint8_t* input,
                                             size_t length, uint8_t* digest, size_t capacity);

/* Caller-owned scratch requirements, or zero when verification is unavailable. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_ecdsa_workspace_size(uint32_t curve);
TC_FFI_API size_t TC_FFI_CALL TC_FFI_ecdsa_workspace_alignment(uint32_t curve);

/* Verify a precomputed digest with a SEC 1 uncompressed key and fixed-width
 * r || s signature. Scratch must be aligned and disjoint from the inputs
 * and the descriptor. The call borrows all storage until return and clears
 * scratch after arithmetic. INVALID covers malformed keys and signatures
 * and failed verification. LIMIT covers a short workspace. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_ecdsa_verify(uint32_t curve, const uint8_t* public_key,
                                                   size_t public_key_length, const uint8_t* digest,
                                                   size_t digest_length, const uint8_t* signature,
                                                   size_t signature_length,
                                                   const TC_FFI_workspace* workspace);

#ifdef __cplusplus
}
#endif
#endif
