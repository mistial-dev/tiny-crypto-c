/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/ffi.h>
#include <tiny_crypto/aes.h>

#if TC_ENABLE_AES && TC_AES_SBOX_RUNTIME_TABLES
/* The shared library owns its AES tables. Populate them once under the
 * loader lock, before any foreign thread can start expanding keys. */
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
  (void)instance;
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH)
    TC_AES_init_sbox();
  return TRUE;
}
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((constructor)) static void initialize_aes_tables(void)
{
  TC_AES_init_sbox();
}
#else
#error "Runtime AES tables require a shared library initializer on this platform"
#endif
#endif

uint32_t TC_FFI_CALL TC_FFI_abi_version(void)
{
  return TC_FFI_ABI_VERSION;
}

uint32_t TC_FFI_CALL TC_FFI_footguns(void)
{
  return (TC_FOOTGUN_SHORT_TAGS ? TC_FFI_FOOTGUN_SHORT_TAGS : 0u) |
         (TC_FOOTGUN_SINGLE_DES ? TC_FFI_FOOTGUN_SINGLE_DES : 0u) |
         (TC_FOOTGUN_DES_WEAK_KEYS ? TC_FFI_FOOTGUN_DES_WEAK_KEYS : 0u) |
         (TC_FOOTGUN_RSA_RAW ? TC_FFI_FOOTGUN_RSA_RAW : 0u) |
         (TC_FOOTGUN_EAX_PRIME ? TC_FFI_FOOTGUN_EAX_PRIME : 0u) |
         (TC_FOOTGUN_CITE_TEST_OIDS ? TC_FFI_FOOTGUN_CITE_TEST_OIDS : 0u) |
         (TC_FOOTGUN_UNSIGNED_CHUID ? TC_FFI_FOOTGUN_UNSIGNED_CHUID : 0u) |
         (TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE ? TC_FFI_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE
                                                   : 0u);
}
