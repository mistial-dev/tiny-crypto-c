/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* One row of the host KDF table. ffi/hkdf.c defines KDF_HASH before each
 * inclusion. */
#if KDF_SELECTED(TC_HKDF_CAN_EXTRACT, KDF_HASH) || KDF_SELECTED(TC_HKDF_CAN_EXPAND, KDF_HASH) ||  \
    KDF_SELECTED(TC_HKDF_CAN_DERIVE, KDF_HASH) || KDF_SELECTED(TC_SSKDF_PUBLIC, KDF_HASH) ||      \
    (TC_ENABLE_PBKDF2 && KDF_NAME(TC_ENABLE_, KDF_HASH, ))
    {
        KDF_NAME(TC_FFI_, KDF_HASH, ),
        KDF_NAME(TC_, KDF_HASH, _DIGESTLEN),
#if TC_ENABLE_PBKDF2
        .password = KDF_NAME(TC_PBKDF2_HMAC_, KDF_HASH, _derive_bounded),
#endif
#if KDF_SELECTED(TC_SSKDF_PUBLIC, KDF_HASH)
        .single_step = KDF_NAME(TC_SSKDF_, KDF_HASH, ),
#endif
#if KDF_SELECTED(TC_HKDF_CAN_EXTRACT, KDF_HASH)
        .extract = KDF_NAME(TC_HKDF_, KDF_HASH, _extract),
#endif
#if KDF_SELECTED(TC_HKDF_CAN_EXPAND, KDF_HASH)
        .expand = KDF_NAME(TC_HKDF_, KDF_HASH, _expand),
#endif
#if KDF_SELECTED(TC_HKDF_CAN_DERIVE, KDF_HASH)
        .derive = KDF_NAME(TC_HKDF_, KDF_HASH, _derive),
#endif
    },
#endif
#undef KDF_HASH
