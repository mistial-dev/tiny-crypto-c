# SPDX-FileCopyrightText: Mistial Dev
# SPDX-License-Identifier: GPL-2.0-or-later
"""Native function signatures and callback types of the host ABI."""
import ctypes as ffi
import sys

from tiny_crypto_constants import Host as _Host
from ._session import (
    _CardCertificateRequest, _CmsRequest, _Entropy, _Limits, _PackedBuffer, _PackedSpan,
    _PivCardEvidence, _Span, _Trust, _ValidationReport, _Workspace,
)


_INPUT = (_PackedSpan,)


_RSA_OPTIONS = (ffi.c_uint32, ffi.POINTER(_Span), ffi.c_size_t, ffi.c_uint32, ffi.c_uint32,
                ffi.c_uint32, _Span, ffi.c_uint32)


_TLV_INPUT = (ffi.c_uint32, *_INPUT)


_KDF_INPUT = (ffi.c_uint32, *_INPUT, *_INPUT)


_KDF_PARTS = (ffi.c_uint32, *_INPUT, ffi.POINTER(_Span), ffi.c_size_t)


KDF_MAX_PARTS = _Host.KDF_MAX_PARTS


"""Maximum number of ordered fragments accepted by the KDF parts methods."""


_MAC_INPUT = (ffi.c_uint32, ffi.c_uint32, *_INPUT, *_INPUT)


_KMAC_INPUT = (ffi.c_uint32, *_INPUT, *_INPUT, *_INPUT)


_ISO9797_INPUT = (ffi.c_uint32, *_MAC_INPUT)


_KMAC_MAX_BYTES = min(sys.maxsize, ((1 << 64) - 1) // 8)


_AEAD_INPUT = (*_MAC_INPUT, *_INPUT, *_INPUT)


_PARSE_LIMITS = (_Limits, ffi.POINTER(ffi.c_size_t))


_PARSE_LAYOUT = (ffi.POINTER(ffi.c_size_t), ffi.c_size_t)


_TLV_READ = (ffi.c_uint32, _Span, _Limits, *_PARSE_LAYOUT)


_AAMVA_LOOKUP = (ffi.c_int32, (_Span, _Span, ffi.POINTER(ffi.c_size_t), ffi.POINTER(ffi.c_size_t)))


_BOUNDED_LAYOUT = (_Span, _Limits, *_PARSE_LAYOUT)


_X509_CRL_LAYOUT = (_Span, *_PARSE_LIMITS, *_PARSE_LAYOUT)


_PIV_CATALOG = (ffi.c_uint32, ffi.c_uint32)


_PIV_CONTAINER = (_Span, ffi.c_uint32, *_PARSE_LAYOUT)


_CVC_CHAIN = (_Span, _Span, _Span, _Span, ffi.c_uint32)


_CVC_LAYOUT = ffi.c_size_t * _Host.PIV_CVC_LAYOUT_ENTRIES


_DER_LAYOUT_ENTRIES = 17


_CMS_INPUT = (*_INPUT, ffi.c_uint32, *_PARSE_LIMITS, *_PARSE_LAYOUT)


_CMS_SIGNED_DATA_ENTRIES = 14


_CMS_SIGNER_ENTRIES = 24


_CMS_MAX_DIGEST = 64


_SIV_INPUT = (*_INPUT, ffi.POINTER(_Span), ffi.c_size_t, *_INPUT)


_SIV_TAG_LENGTH = 16


_SIV_MAX_AD = 126


_OUTPUT = (_PackedBuffer,)


_CIPHER = (ffi.c_uint32, ffi.c_uint32)


_WRAP = (ffi.c_uint32, *_INPUT, *_INPUT, *_OUTPUT)


def _stream_signatures(prefix, *init_args):
    workspace = ffi.POINTER(_Workspace)
    return {
        f"{prefix}_size": (ffi.c_size_t, (ffi.c_uint32,)),
        f"{prefix}_workspace_size": (ffi.c_size_t, (ffi.c_uint32,)),
        f"{prefix}_init": (ffi.c_int32, (ffi.c_uint32, *init_args, workspace)),
        f"{prefix}_update": (ffi.c_int32, (workspace, *_INPUT)),
        f"{prefix}_final": (ffi.c_int32, (workspace, *_OUTPUT)),
        f"{prefix}_clear": (ffi.c_int32, (workspace,)),
    }


_DRBG_ARGS = (ffi.POINTER(_Workspace), ffi.POINTER(_Entropy))


_STORE = ffi.POINTER(_Workspace)


_TIME_FIELDS = ffi.POINTER(ffi.c_uint32)


_X509_ROWS = (_Span, _Limits, _STORE, *_PARSE_LAYOUT)


_SIZE_OUT = ffi.POINTER(ffi.c_size_t)


_TlvVisit = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.c_uint32, ffi.c_size_t, ffi.c_size_t,
                          ffi.POINTER(ffi.c_uint8), ffi.c_size_t, ffi.POINTER(ffi.c_size_t))


_CclVisit = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.POINTER(ffi.c_uint8))


_PivTransmit = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.POINTER(ffi.c_uint8), ffi.c_size_t,
                             ffi.POINTER(ffi.c_uint8), ffi.c_size_t, _SIZE_OUT)


_CrlReadAt = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.c_uint64,
                           ffi.POINTER(ffi.c_uint8), ffi.c_size_t)


_CRL_PREPARE = (ffi.POINTER(_Span), ffi.c_size_t, _Limits, ffi.c_uint64, ffi.c_uint64,
                ffi.c_uint64, _SIZE_OUT)


_CclSource = ffi.CFUNCTYPE(ffi.c_int32, ffi.c_void_p, ffi.c_size_t, ffi.POINTER(ffi.c_uint8))


_U64_OUT = ffi.POINTER(ffi.c_uint64)


_SIGNATURES = {
    "piv_link_size": (ffi.c_size_t, ()),
    "piv_link_alignment": (ffi.c_size_t, ()),
    "piv_link_init": (ffi.c_int32, (_STORE, _PivTransmit, ffi.c_void_p, ffi.c_uint32, ffi.c_uint32,
                                  ffi.c_uint32, ffi.c_size_t, ffi.c_size_t, ffi.c_size_t, ffi.c_uint32)),
    "piv_link_clear": (ffi.c_int32, (_STORE,)),
    "piv_link_info": (ffi.c_int32, (_STORE, _SIZE_OUT, ffi.c_size_t)),
    "piv_select": (ffi.c_int32, (_STORE, ffi.c_uint32, ffi.c_uint32, _Workspace, _SIZE_OUT, ffi.c_size_t)),
    "piv_get_data": (ffi.c_int32, (_STORE, _Span, _Workspace, _SIZE_OUT)),
    "piv_reference": (ffi.c_int32, (_STORE, ffi.c_uint32, ffi.c_uint32, _Span, ffi.c_uint32,
                                  _SIZE_OUT, ffi.c_size_t)),
    "piv_sm_workspace_size": (ffi.c_size_t, ()),
    "piv_sm_workspace_alignment": (ffi.c_size_t, ()),
    "piv_sm_get_state": (ffi.c_int32, (_STORE, ffi.POINTER(ffi.c_uint32))),
    "piv_sm_key_request": (ffi.c_int32, (_STORE, ffi.c_uint32, _Span, ffi.POINTER(_Entropy),
                                        _Workspace, _SIZE_OUT)),
    "piv_sm_authenticate_response": (ffi.c_int32, (_STORE, _Span, _Span, _Span, *_PARSE_LIMITS)),
    "piv_link_secure": (ffi.c_int32, (_STORE,)),
    "piv_link_unsecure": (ffi.c_int32, (_STORE,)),
    "piv_link_sm_peer_matches": (ffi.c_int32, (_STORE, _Span)),
    "piv_discovery_get": (ffi.c_int32, (_STORE, ffi.c_uint32, _Workspace)),
    "piv_vci_establish": (ffi.c_int32, (_STORE, _Span, ffi.POINTER(ffi.c_uint32))),
    "piv_sm_clear": (ffi.c_int32, (_STORE,)),
    "piv_sm_begin": (ffi.c_int32, (_STORE, ffi.c_uint32, _Span, ffi.POINTER(_Entropy), _Workspace)),
    "piv_sm_finish": (ffi.c_int32, (_STORE, _Span, _Span, _Span, ffi.c_uint32, _Span)),
    "piv_sm_peer_matches": (ffi.c_int32, (_STORE, _Span)),
    "piv_sm_ciphertext_size": (ffi.c_int32, (ffi.c_size_t, _SIZE_OUT)),
    "piv_sm_protect": (ffi.c_int32, (_STORE, _Span, _Span, _Span, _Workspace, _Workspace)),
    "piv_sm_unprotect": (ffi.c_int32, (_STORE, _Span, _Span, _Span, _Span, _Workspace, _SIZE_OUT)),
    "drbg_size": (ffi.c_size_t, ()),
    "drbg_alignment": (ffi.c_size_t, ()),
    "drbg_instantiate": (ffi.c_int32, (*_DRBG_ARGS, ffi.c_uint32, ffi.c_uint32, ffi.c_uint8,
                                     ffi.c_uint8, ffi.c_uint8, ffi.c_size_t, ffi.c_uint64, _Span, _Span)),
    "drbg_reseed": (ffi.c_int32, (*_DRBG_ARGS, _Span)),
    "drbg_generate": (ffi.c_int32, (*_DRBG_ARGS, _Workspace, ffi.c_uint8, _Span)),
    "drbg_random": (ffi.c_int32, (*_DRBG_ARGS, _Workspace)),
    "drbg_clear": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "gzip_decode": (ffi.c_int32, (_Span, ffi.POINTER(ffi.c_size_t), _Workspace, ffi.POINTER(ffi.c_size_t))),
    "crc16_update": (ffi.c_int32, (ffi.POINTER(ffi.c_uint16), *_INPUT)),
    "crc32_update": (ffi.c_int32, (ffi.POINTER(ffi.c_uint32), *_INPUT)),
    "tlv_header_read": (ffi.c_int32, _TLV_READ),
    "tlv_read": (ffi.c_int32, _TLV_READ),
    "tlv_read_tree": (ffi.c_int32, _TLV_READ),
    "tlv_next": (ffi.c_int32, (ffi.c_uint32, _Span, _Limits, ffi.c_uint32, *_PARSE_LAYOUT)),
    "tlv_walk": (ffi.c_int32, (ffi.c_uint32, _Span, _Limits, _TlvVisit, ffi.c_void_p)),
    "tlv_stream_size": (ffi.c_size_t, ()),
    "tlv_stream_init": (ffi.c_int32, (_STORE, ffi.c_uint32, _Limits)),
    "tlv_stream_feed": (ffi.c_int32, (_STORE, _Span, _TlvVisit, ffi.c_void_p)),
    "tlv_stream_finish": (ffi.c_int32, (_STORE,)),
    "tlv_encoded_size": (ffi.c_int32, (*_TLV_INPUT, ffi.c_size_t, ffi.POINTER(ffi.c_size_t))),
    "tlv_encode": (ffi.c_int32, (*_TLV_INPUT, *_INPUT, *_OUTPUT, ffi.POINTER(ffi.c_size_t))),
    "rsa_pkcs8_check": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32)),
    "der_read": (ffi.c_int32, (ffi.c_uint32, _Span, *_PARSE_LAYOUT)),
    "twic_uuid_read": (ffi.c_int32, (_Span, ffi.POINTER(ffi.c_uint64))),
    "twic_uuid_write": (ffi.c_int32, (ffi.c_uint64, _Workspace)),
    "twic_uuid_match": (ffi.c_int32, (_Span, _Span, ffi.POINTER(ffi.c_uint32))),
    "apdu_command_size": (ffi.c_int32, (ffi.c_uint8, _Span, ffi.c_uint32, ffi.c_uint32,
                                        ffi.c_uint32, ffi.POINTER(ffi.c_size_t))),
    "apdu_command_encode": (ffi.c_int32, (ffi.c_uint8, ffi.c_uint8, ffi.c_uint8, ffi.c_uint8,
                                          _Span, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                          _Workspace, ffi.POINTER(ffi.c_size_t))),
    "apdu_response_read": (ffi.c_int32, (_Span, ffi.POINTER(ffi.c_uint16))),
    "apdu_status_classify": (ffi.c_int32, (ffi.c_uint16, ffi.POINTER(ffi.c_uint32))),
    "apdu_channel_alignment": (ffi.c_size_t, ()),
    "apdu_channel_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t, ffi.c_size_t)),
    "apdu_channel_init": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_uint32, ffi.c_size_t,
                                       ffi.c_size_t, ffi.c_size_t)),
    "apdu_channel_restrict": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_size_t,
                                           ffi.c_size_t, ffi.c_uint32)),
    "apdu_channel_exchanges_left": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.POINTER(ffi.c_size_t))),
    "apdu_exchange_begin": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_uint8, ffi.c_uint8,
                                         ffi.c_uint8, ffi.c_uint8, _Span, ffi.c_uint32, ffi.c_uint32,
                                         ffi.POINTER(_Span), ffi.POINTER(ffi.c_size_t))),
    "apdu_exchange_resume": (ffi.c_int32, (ffi.POINTER(_Workspace), _Span, ffi.POINTER(_Span),
                                          ffi.POINTER(ffi.c_size_t), ffi.POINTER(ffi.c_uint16))),
    "apdu_exchange_abort": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "apdu_channel_clear": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "twic_tpk_read": (ffi.c_int32, (_Span, ffi.c_uint32, _Workspace)),
    "twic_object_encrypt": (ffi.c_int32, (_Span, _Workspace, ffi.c_size_t, ffi.POINTER(ffi.c_size_t))),
    "twic_object_decrypt": (ffi.c_int32, (_Span, _Workspace, ffi.POINTER(ffi.c_size_t))),
    "aamva_subfile_find": _AAMVA_LOOKUP,
    "aamva_field_find": _AAMVA_LOOKUP,
    "fascn_read": (ffi.c_int32, (*_INPUT, ffi.POINTER(ffi.c_uint64), ffi.c_size_t)),
    "fascn_write": (ffi.c_int32, (ffi.POINTER(ffi.c_uint64), ffi.c_size_t, *_OUTPUT)),
    "piv_chuid_read": (ffi.c_int32, (*_INPUT, ffi.c_uint32, ffi.c_uint32,
                                     ffi.POINTER(ffi.c_size_t), ffi.c_size_t)),
    "x509_store_size": (ffi.c_size_t, (ffi.c_size_t, ffi.c_size_t)),
    "x509_store_alignment": (ffi.c_size_t, ()),
    "x509_store_init": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t)),
    "x509_store_prepare": (ffi.c_int32, (_STORE, ffi.POINTER(_Trust), _SIZE_OUT)),
    "x509_store_discard": (ffi.c_int32, (_STORE, ffi.c_size_t)),
    "x509_store_publish": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t)),
    "x509_store_acquire": (ffi.c_int32, (_STORE, _SIZE_OUT, _SIZE_OUT, ffi.POINTER(_Trust))),
    "x509_store_release": (ffi.c_int32, (_STORE, ffi.c_size_t)),
    "validation_size": (ffi.c_size_t, ()),
    "validation_alignment": (ffi.c_size_t, ()),
    "cms_path_build": (ffi.c_int32, (_Span, ffi.POINTER(_CmsRequest), _Span, _Span, ffi.POINTER(_Trust),
                                     _SIZE_OUT, ffi.POINTER(_Workspace), ffi.POINTER(_ValidationReport),
                                     ffi.POINTER(_Span), ffi.c_size_t)),
    "cms_signer_verify": (ffi.c_int32, (_Span, _Span, _Span, _Span, ffi.c_uint32, ffi.c_uint32,
                                        ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, _Span, _Limits,
                                        ffi.POINTER(ffi.c_size_t))),
    "cms_validate": (ffi.c_int32, (_Span, ffi.POINTER(_CmsRequest), ffi.POINTER(_Trust), _SIZE_OUT,
                                    ffi.POINTER(_Workspace), ffi.POINTER(_ValidationReport))),
    "piv_card_certificate_validate": (ffi.c_int32, (
        _Span, ffi.POINTER(_CardCertificateRequest), ffi.POINTER(ffi.c_size_t), ffi.c_size_t,
        ffi.POINTER(_Trust), _SIZE_OUT, ffi.POINTER(_Workspace), ffi.POINTER(_ValidationReport))),
    "x509_ocsp_request_encode": (ffi.c_int32, (_STORE, ffi.c_uint32, _Span, _Span, _Span,
                                                _Limits, _SIZE_OUT, _Workspace, _SIZE_OUT)),
    "x509_ocsp_response_verify": (ffi.c_int32, (_STORE, _Span, _Span, ffi.POINTER(_Trust),
                                                 _Span, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                                 ffi.c_size_t, ffi.c_size_t, _Limits, _SIZE_OUT, _SIZE_OUT,
                                                 ffi.c_size_t, ffi.POINTER(_Span))),
    "x509_path_check_revocation": (ffi.c_int32, (ffi.POINTER(_Span), ffi.c_size_t, ffi.c_size_t,
                                                ffi.POINTER(_Trust), ffi.POINTER(_Span), ffi.c_size_t,
                                                ffi.c_size_t, ffi.c_size_t, ffi.c_uint32, ffi.c_uint32,
                                                ffi.c_uint32, _SIZE_OUT, _STORE, *_PARSE_LAYOUT)),
    "piv_key_parameters_select": (ffi.c_int32, (_Span, ffi.POINTER(ffi.c_uint32), *_PARSE_LIMITS,
                                               ffi.POINTER(ffi.c_uint32), ffi.c_size_t)),
    "piv_key_prove": (ffi.c_int32, (_STORE, _Span, ffi.POINTER(ffi.c_uint32), ffi.c_uint32,
                                    _Limits, ffi.POINTER(_Entropy), ffi.POINTER(ffi.c_uint32))),
    "twic_nexgen_key_prove": (ffi.c_int32, (_STORE, _Span, ffi.c_uint32, ffi.c_uint32,
                                            _Limits, ffi.POINTER(_Entropy), ffi.POINTER(ffi.c_uint32))),
    "key_challenge_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "key_challenge_alignment": (ffi.c_size_t, ()),
    "key_challenge_prepare": (ffi.c_int32, (_STORE, _Span, ffi.c_uint32, ffi.c_uint32,
                                            ffi.c_uint32, ffi.c_uint32, ffi.POINTER(_Entropy),
                                            ffi.POINTER(ffi.c_uint32), ffi.POINTER(_Span))),
    "key_challenge_verify": (ffi.c_int32, (_STORE, _Span, ffi.POINTER(ffi.c_uint32))),
    "key_challenge_clear": (ffi.c_int32, (_STORE,)),
    "x509_path_workspace_alignment": (ffi.c_size_t, ()),
    "x509_path_workspace_size": (ffi.c_int32, (_SIZE_OUT, ffi.c_size_t, _SIZE_OUT)),
    "x509_path_workspace_init": (ffi.c_int32, (_STORE, _SIZE_OUT, ffi.c_size_t)),
    "x509_path_check": (ffi.c_int32, (_STORE, ffi.c_uint32, _Span, ffi.POINTER(_Trust),
                                     _Span, ffi.POINTER(_Span), ffi.c_size_t, ffi.c_uint32,
                                     ffi.c_uint32, _Limits, _SIZE_OUT, _SIZE_OUT, ffi.c_size_t,
                                     ffi.POINTER(_Span), ffi.c_size_t)),
    "x509_crl_prepare_size": (ffi.c_size_t, ()),
    "x509_crl_prepare_alignment": (ffi.c_size_t, ()),
    "x509_crl_prepare_clear": (ffi.c_int32, (_STORE,)),
    "x509_crl_prepare_memory": (ffi.c_int32, (_STORE, _Span, *_CRL_PREPARE)),
    "x509_crl_prepare_begin": (ffi.c_int32, (_STORE, _CrlReadAt, ffi.c_void_p,
                                             ffi.c_uint64, *_CRL_PREPARE)),
    "x509_crl_prepare_step": (ffi.c_int32, (_STORE, _CrlReadAt, ffi.c_void_p, ffi.c_size_t,
                                            ffi.c_size_t, _SIZE_OUT, ffi.POINTER(ffi.c_uint32))),
    "x509_crl_prepare_finish": (ffi.c_int32, (_STORE,)),
    "x509_crl_prepared_info": (ffi.c_int32, (_STORE, *_PARSE_LAYOUT)),
    "x509_crl_prepared_match": (ffi.c_int32, (_STORE, ffi.c_size_t, *_PARSE_LAYOUT)),
    "x509_crl_verify_prepared": (ffi.c_int32, (_STORE, _Span, _SIZE_OUT)),
    "x509_crl_read": (ffi.c_int32, _X509_CRL_LAYOUT),
    "x509_trust_anchors_read": (ffi.c_int32, (*_BOUNDED_LAYOUT, ffi.POINTER(ffi.c_size_t))),
    "x509_crl_extensions_read": (ffi.c_int32, _X509_CRL_LAYOUT),
    "x509_ocsp_request_write": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, _Span, _Span,
                                             _Workspace, ffi.POINTER(ffi.c_size_t))),
    "x509_ocsp_response_read": (ffi.c_int32, (_Span, _Limits, ffi.c_size_t,
                                              ffi.POINTER(ffi.c_size_t), *_PARSE_LAYOUT)),
    "x509_basic_constraints_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_key_usage_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_subject_key_identifier_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_authority_key_identifier_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_policy_constraints_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_name_constraints_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "x509_list_capacity": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t, _Limits)),
    "x509_list_read": (ffi.c_int32, (ffi.c_uint32, *_X509_ROWS)),
    "x509_name_match": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, *_PARSE_LIMITS, _STORE,
                                      ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "x509_time_compare": (ffi.c_int32, (_TIME_FIELDS, _TIME_FIELDS, ffi.c_size_t,
                                        ffi.POINTER(ffi.c_int32))),
    "x509_time_to_unix": (ffi.c_int32, (_TIME_FIELDS, ffi.c_size_t, ffi.POINTER(ffi.c_int64))),
    "x509_valid_at": (ffi.c_int32, (_Span, _TIME_FIELDS, ffi.c_size_t, *_PARSE_LIMITS,
                                    ffi.POINTER(ffi.c_uint32))),
    "x509_subject_public_key": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "x509_verify_message": (ffi.c_int32, (ffi.POINTER(_Span), ffi.c_size_t, _Span, _Span,
                                         _Span, ffi.POINTER(ffi.c_size_t))),
    "x509_verify_digest": (ffi.c_int32, (_Span, _Span, _Span, _Span, ffi.POINTER(ffi.c_size_t))),
    "x509_issuer_check": (ffi.c_int32, (_Span, _Span, _Span, *_PARSE_LIMITS)),
    "x509_verify_signature": (ffi.c_int32, (_Span, _Span, *_PARSE_LIMITS)),
    "x509_validate": (ffi.c_int32, (_Span, ffi.POINTER(_Trust), _SIZE_OUT,
                                     ffi.POINTER(_Workspace), ffi.POINTER(_ValidationReport))),
    "piv_catalog_count": (ffi.c_size_t, _PIV_CATALOG),
    "piv_catalog_at": (ffi.c_int32, (*_PIV_CATALOG, ffi.c_size_t, *_PARSE_LAYOUT)),
    "piv_catalog_find": (ffi.c_int32, (*_PIV_CATALOG, _Span, *_PARSE_LAYOUT)),
    "piv_oid_identify": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.POINTER(ffi.c_size_t))),
    "piv_civ_content_signing_policy": (ffi.c_int32, _OUTPUT),
    "piv_certificate_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_size_t, *_PARSE_LAYOUT)),
    "piv_certificate_decode": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_size_t,
                                            ffi.POINTER(ffi.c_size_t), _Workspace, *_PARSE_LAYOUT)),
    "piv_cbeff_read": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "piv_cbeff_metadata_read": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "piv_cbeff_format_identify": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                               ffi.c_uint32, ffi.POINTER(ffi.c_uint32))),
    "piv_fingerprint_read": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "piv_face_read": (ffi.c_int32, (_Span, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_face_image_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_size_t, *_PARSE_LAYOUT)),
    "piv_discovery_read": (ffi.c_int32, (_Span, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_status_classify": (ffi.c_int32, (ffi.c_uint16, ffi.c_uint32, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_application_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_pairing_code_read": (ffi.c_int32, (_Span, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_card_identifiers_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, _Limits,
                                              ffi.POINTER(ffi.c_size_t), *_PARSE_LAYOUT)),
    "piv_authentication_identifiers_read": (ffi.c_int32, (_Span, _Span, ffi.c_uint32, _Limits,
                                                        ffi.POINTER(ffi.c_size_t), *_PARSE_LAYOUT)),
    "piv_card_identifiers_match": (ffi.c_int32, (_Span, _Span, _Span, _Span, ffi.c_uint32,
                                                ffi.POINTER(ffi.c_size_t), ffi.POINTER(ffi.c_uint32))),
    "piv_certificate_identity_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, _Span, _Limits,
                                                  ffi.POINTER(ffi.c_size_t), *_PARSE_LAYOUT)),
    "piv_printed_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, *_PARSE_LAYOUT)),
    "piv_printed_expiration_check": (ffi.c_int32, (ffi.c_uint32, _Span, ffi.POINTER(ffi.c_uint32),
                                                   ffi.c_size_t, ffi.POINTER(ffi.c_int32))),
    "piv_ccc_read": (ffi.c_int32, _PIV_CONTAINER),
    "piv_key_history_read": (ffi.c_int32, _PIV_CONTAINER),
    "piv_bit_group_read": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "eac_cvc_public_key_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "eac_cvc_read": (ffi.c_int32, _BOUNDED_LAYOUT),
    "eac_cvc_extensions": (ffi.c_int32, (*_BOUNDED_LAYOUT, ffi.POINTER(ffi.c_size_t))),
    "eac_cvc_check_encoding": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, _Span,
                                             ffi.c_uint32, _Span, _Span, _Span)),
    "piv_cvc_read": (ffi.c_int32, (_Span, *_PARSE_LAYOUT)),
    "piv_cvc_chain_verify": (ffi.c_int32, (*_CVC_CHAIN, *_PARSE_LIMITS, *_PARSE_LAYOUT)),
    "piv_cvc_validate": (ffi.c_int32, (*_CVC_CHAIN, ffi.c_uint32, ffi.POINTER(_Trust),
                                        ffi.POINTER(ffi.c_size_t), ffi.POINTER(_Workspace), *_PARSE_LAYOUT)),
    "piv_inventory_read": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_uint32, ffi.c_size_t,
                                           _SIZE_OUT, _Workspace, *_PARSE_LAYOUT)),
    "piv_inventory_prove": (ffi.c_int32, (
        ffi.POINTER(_Workspace), ffi.POINTER(ffi.c_uint32), ffi.c_uint32, ffi.POINTER(_Entropy),
        ffi.POINTER(ffi.c_uint32), ffi.c_uint32, ffi.POINTER(ffi.c_uint16), ffi.c_size_t, ffi.c_uint32,
        ffi.POINTER(_Trust), _SIZE_OUT, ffi.POINTER(_Workspace), _Workspace, *_PARSE_LAYOUT)),
    "piv_inventory_prove_evidence": (ffi.c_int32, (
        ffi.POINTER(_Workspace), ffi.POINTER(ffi.c_uint32), ffi.c_uint32, ffi.POINTER(_Entropy),
        ffi.POINTER(ffi.c_uint32), ffi.c_uint32, ffi.POINTER(ffi.c_uint16), ffi.c_size_t, ffi.c_uint32,
        ffi.POINTER(_Trust), _SIZE_OUT, ffi.POINTER(_Workspace), _Workspace, *_PARSE_LAYOUT,
        ffi.POINTER(_PivCardEvidence))),
    "piv_inventory_size": (ffi.c_size_t, ()),
    "piv_inventory_alignment": (ffi.c_size_t, ()),
    "piv_card_check": (ffi.c_int32, (
        ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.POINTER(ffi.c_uint16),
        ffi.POINTER(_Span), ffi.c_size_t, ffi.POINTER(ffi.c_uint16), ffi.c_size_t, ffi.c_uint32,
        ffi.POINTER(_Trust), _SIZE_OUT, ffi.POINTER(_Workspace), _Workspace, *_PARSE_LAYOUT)),
    "piv_card_check_evidence": (ffi.c_int32, (
        ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.POINTER(ffi.c_uint16),
        ffi.POINTER(_Span), ffi.c_size_t, ffi.POINTER(ffi.c_uint16), ffi.c_size_t, ffi.c_uint32,
        ffi.POINTER(_Trust), _SIZE_OUT, ffi.POINTER(_Workspace), _Workspace, *_PARSE_LAYOUT,
        ffi.POINTER(_PivCardEvidence))),
    "piv_card_crl_targets": (ffi.c_int32, (
        ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.POINTER(ffi.c_uint16), ffi.POINTER(_Span),
        ffi.c_size_t, _Limits, _SIZE_OUT, _Workspace, _Workspace, *_PARSE_LAYOUT)),
    "piv_card_chuid_profile": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                               ffi.POINTER(ffi.c_uint32))),
    "piv_credential_validate": (ffi.c_int32, (
        _Span, ffi.c_uint32, _Span, ffi.c_uint32, ffi.c_uint32, _Span, ffi.c_uint32, ffi.c_uint32,
        ffi.c_uint32, _Span, ffi.POINTER(ffi.c_uint16), ffi.POINTER(_Span), ffi.c_size_t,
        ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.POINTER(_Trust), _SIZE_OUT,
        ffi.POINTER(_Workspace), ffi.POINTER(_ValidationReport))),
    "piv_content_signer_validate": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.POINTER(_Trust), _SIZE_OUT,
                                                   ffi.POINTER(_Workspace), ffi.POINTER(_ValidationReport))),
    "piv_security_read": (ffi.c_int32, (*_INPUT, ffi.c_uint32, ffi.POINTER(ffi.c_size_t), ffi.c_size_t)),
    "piv_security_group_find": (ffi.c_int32, (*_INPUT, ffi.c_uint32, ffi.c_uint32, ffi.POINTER(ffi.c_uint32))),
    "cms_signed_data_read": (ffi.c_int32, _CMS_INPUT),
    "cms_signer_info_read": (ffi.c_int32, _CMS_INPUT),
    "cms_signers_read": (ffi.c_int32, (*_CMS_INPUT, ffi.POINTER(ffi.c_size_t))),
    "cms_digest_algorithms_check": (ffi.c_int32, (_Span, _Span, _Span, *_PARSE_LIMITS,
                                                 ffi.POINTER(ffi.c_uint32))),
    "cms_digest_algorithms_check_envelope": (ffi.c_int32, (_Span, ffi.c_uint32, _Span, _Span,
                                                          *_PARSE_LIMITS,
                                                          ffi.POINTER(ffi.c_uint32))),
    "piv_cms_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                     ffi.c_uint32, _Span, _Span, *_PARSE_LIMITS, *_PARSE_LAYOUT)),
    "cms_signed_attributes_read": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                                *_PARSE_LIMITS, *_PARSE_LAYOUT)),
    "cms_content_digest": (ffi.c_int32, (_Span, ffi.c_uint32, *_PARSE_LIMITS, *_OUTPUT,
                                        ffi.POINTER(ffi.c_size_t))),
    "cms_content_digest_check": (ffi.c_int32, (_Span, _Span, _Span, ffi.c_uint32, _Span,
                                              ffi.POINTER(ffi.c_size_t), ffi.POINTER(ffi.c_uint32))),
    "twic_ccl_read": (ffi.c_int32, (_Span, _Workspace)),
    "twic_ccl_stream_size": (ffi.c_size_t, ()),
    "twic_ccl_stream_alignment": (ffi.c_size_t, ()),
    "twic_ccl_stream_init": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t)),
    "twic_ccl_stream_update": (ffi.c_int32, (_STORE, _Span, _CclVisit, ffi.c_void_p)),
    "twic_ccl_stream_finish": (ffi.c_int32, (_STORE,)),
    "twic_ccl_index_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "twic_ccl_index_alignment": (ffi.c_size_t, ()),
    "twic_ccl_index_from_memory": (ffi.c_int32, (_STORE, _Span, ffi.c_size_t)),
    "twic_ccl_index_prepare": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t, _CclSource, ffi.c_void_p)),
    "twic_ccl_index_contains": (ffi.c_int32, (_STORE, _Span, ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "twic_ccl_store_size": (ffi.c_size_t, (ffi.c_size_t, ffi.c_size_t)),
    "twic_ccl_store_alignment": (ffi.c_size_t, ()),
    "twic_ccl_store_init": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t)),
    "twic_ccl_store_prepare": (ffi.c_int32, (_STORE, ffi.c_size_t, _Span, ffi.c_uint64, ffi.c_uint64)),
    "twic_ccl_store_discard": (ffi.c_int32, (_STORE, ffi.c_size_t)),
    "twic_ccl_store_publish": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_size_t)),
    "twic_ccl_store_acquire": (ffi.c_int32, (_STORE, _SIZE_OUT, _SIZE_OUT, _U64_OUT, _U64_OUT)),
    "twic_ccl_store_release": (ffi.c_int32, (_STORE, ffi.c_size_t)),
    "twic_ccl_snapshot_contains": (ffi.c_int32,
        (_STORE, ffi.c_size_t, _Span, ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "twic_ccl_clear": (ffi.c_int32, (_STORE,)),
    "twic_ccl_contains": (ffi.c_int32, (*_INPUT, *_INPUT, ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "twic_ccl_check_freshness": (ffi.c_int32, (ffi.c_uint64,) * 5),
    "key_can_wrap": (ffi.c_uint32, (ffi.c_uint32, ffi.c_size_t)),
    "key_can_unwrap": (ffi.c_uint32, (ffi.c_uint32, ffi.c_size_t)),
    "key_wrap_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t)),
    "key_unwrap_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t)),
    "key_wrap": (ffi.c_int32, _WRAP),
    "key_unwrap": (ffi.c_int32, (*_WRAP, ffi.POINTER(ffi.c_size_t))),
    "gcm_workspace_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "gcm_init": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, ffi.c_size_t, ffi.POINTER(_Workspace))),
    "gcm_aad_update": (ffi.c_int32, (ffi.POINTER(_Workspace), *_INPUT)),
    "gcm_update": (ffi.c_int32, (ffi.POINTER(_Workspace), *_OUTPUT)),
    "gcm_finish": (ffi.c_int32, (ffi.POINTER(_Workspace), *_OUTPUT)),
    "gcm_clear": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "stream_cipher_workspace_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "stream_cipher_init": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, ffi.c_uint64,
                                        ffi.POINTER(_Workspace))),
    "cipher_workspace_size": (ffi.c_size_t, (*_CIPHER, ffi.c_size_t)),
    "cipher_init": (ffi.c_int32, (*_CIPHER, *_INPUT, ffi.POINTER(_Workspace))),
    "cipher_set_iv": (ffi.c_int32, (ffi.POINTER(_Workspace), *_INPUT)),
    "cipher_update": (ffi.c_int32, (ffi.POINTER(_Workspace), *_OUTPUT)),
    "cipher_update_bits": (ffi.c_int32, (ffi.POINTER(_Workspace), *_OUTPUT, ffi.c_size_t)),
    "cipher_clear": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "an10922_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "an10922_diversify": (ffi.c_int32, (*_KDF_INPUT, *_OUTPUT)),
    "pbkdf2_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "pbkdf2_derive_bounded": (ffi.c_int32, (*_KDF_INPUT, ffi.c_uint32, ffi.c_uint32, *_OUTPUT)),
    "sskdf_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "sskdf_derive": (ffi.c_int32, (*_KDF_INPUT, *_OUTPUT)),
    "sskdf_derive_parts": (ffi.c_int32, (*_KDF_PARTS, *_OUTPUT)),
    "hkdf_extract_parts": (ffi.c_int32, (*_KDF_PARTS, *_OUTPUT)),
    "hkdf_derive_parts": (ffi.c_int32, (*_KDF_PARTS, *_INPUT, *_OUTPUT)),
    "hkdf_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_uint32)),
    "lrp_eval": (ffi.c_int32, (_Span, ffi.c_uint32, _Span, ffi.c_size_t, ffi.c_uint32, *_OUTPUT)),
    "lrp_crypt": (ffi.c_int32, (_Span, ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, *_OUTPUT)),
    "lrp_cmac": (ffi.c_int32, (_Span, ffi.c_uint32, _Span, *_OUTPUT)),
    "hkdf_extract": (ffi.c_int32, (*_KDF_INPUT, *_OUTPUT)),
    "hkdf_expand": (ffi.c_int32, (*_KDF_INPUT, *_OUTPUT)),
    "hkdf_derive": (ffi.c_int32, (*_KDF_INPUT, *_INPUT, *_OUTPUT)),
    "aead_can_seal": (ffi.c_uint32, (ffi.c_uint32, ffi.c_size_t)),
    "aead_can_open": (ffi.c_uint32, (ffi.c_uint32, ffi.c_size_t)),
    "aead_seal": (ffi.c_int32, (*_AEAD_INPUT, *_OUTPUT, *_OUTPUT)),
    "aead_open": (ffi.c_int32, (*_AEAD_INPUT, *_INPUT, *_OUTPUT)),
    "siv_can_seal": (ffi.c_uint32, (ffi.c_size_t,)),
    "siv_can_open": (ffi.c_uint32, (ffi.c_size_t,)),
    "lds_read": (ffi.c_int32, (*_INPUT, ffi.c_uint32, *_PARSE_LIMITS, *_OUTPUT, *_PARSE_LAYOUT)),
    "lds_hash_find": (ffi.c_int32, (*_INPUT, ffi.c_uint32, *_PARSE_LIMITS, *_PARSE_LAYOUT)),
    "lds_hash_check": (ffi.c_int32, (*_INPUT, ffi.c_uint32, ffi.POINTER(_Span), ffi.c_size_t,
                                    *_PARSE_LIMITS, ffi.POINTER(ffi.c_uint32))),
    "siv_seal": (ffi.c_int32, (*_SIV_INPUT, *_OUTPUT, *_OUTPUT)),
    "siv_open": (ffi.c_int32, (*_SIV_INPUT, *_INPUT, *_OUTPUT)),
    "kbkdf_available": (ffi.c_uint32, (ffi.c_uint32, ffi.c_uint32)),
    "kbkdf_derive": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, *_MAC_INPUT, *_INPUT, *_OUTPUT)),
    "kbkdf_fixed_input": (ffi.c_int32, (*_INPUT, *_INPUT, ffi.c_size_t, *_OUTPUT)),
    "mac_minimum_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_uint32)),
    "kmac256_minimum_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "mac_generate_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "mac_verify_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "mac_generate": (ffi.c_int32, (*_MAC_INPUT, *_OUTPUT)),
    "mac_verify": (ffi.c_int32, (*_MAC_INPUT, *_INPUT)),
    **_stream_signatures("mac_stream", *_INPUT),
    "mac_stream_set_iv": (ffi.c_int32, (ffi.POINTER(_Workspace), *_INPUT)),
    "kmac256_available": (ffi.c_uint32, (ffi.c_uint32,)),
    "kmac256_generate": (ffi.c_int32, (*_KMAC_INPUT, *_OUTPUT)),
    "kmac256_verify": (ffi.c_int32, (*_KMAC_INPUT, *_INPUT)),
    "kmac256_workspace_size": (ffi.c_size_t, ()),
    "kmac256_init": (ffi.c_int32, (*_INPUT, *_INPUT, ffi.POINTER(_Workspace))),
    "kmac256_final": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_uint32, *_OUTPUT)),
    "iso9797_available": (ffi.c_uint32, (ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.c_size_t)),
    "iso9797_generate": (ffi.c_int32, (*_ISO9797_INPUT, *_OUTPUT)),
    "iso9797_verify": (ffi.c_int32, (*_ISO9797_INPUT, *_INPUT)),
    "iso9797_workspace_size": (ffi.c_size_t, ()),
    "iso9797_init": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, *_INPUT, ffi.POINTER(_Workspace))),
    "digest_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "digest": (ffi.c_int32, (ffi.c_uint32, *_INPUT, *_OUTPUT)),
    **_stream_signatures("hash"),
    "blake2_workspace_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "blake2_init": (ffi.c_int32, (ffi.c_uint32, ffi.c_size_t, *_INPUT, ffi.POINTER(_Workspace))),
    "ec_generate_key_pair": (ffi.c_int32, (ffi.c_uint32, _Workspace, _Workspace,
                                           ffi.POINTER(_Entropy), ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "ecdsa_sign_digest": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, _Span, _Span, _Span, _Workspace,
                                       ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "ecdsa_sign_digest_external_random": (ffi.c_int32, (ffi.c_uint32, _Span, _Span, _Span,
                                                       _Workspace, ffi.POINTER(_Entropy),
                                                       ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "ec_point_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "ec_point_workspace_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "ec_point_workspace_alignment": (ffi.c_size_t, (ffi.c_uint32,)),
    "ec_point_work": (ffi.c_uint32, (ffi.c_uint32, ffi.c_uint32)),
    "ec_point": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, _Span, _Span, _Workspace,
                              ffi.POINTER(_Workspace), ffi.POINTER(ffi.c_uint32))),
    "ecdsa_workspace_size": (ffi.c_size_t, (ffi.c_uint32,)),
    "ecdsa_workspace_alignment": (ffi.c_size_t, (ffi.c_uint32,)),
    "rsa_modulus_supported": (ffi.c_int32, (ffi.c_size_t, ffi.POINTER(ffi.c_uint32))),
    "rsa_exponent_in_fips_range": (ffi.c_int32, (_Span, ffi.POINTER(ffi.c_uint32))),
    "rsa_public_workspace_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "rsa_public_workspace_alignment": (ffi.c_size_t, (ffi.c_size_t,)),
    "footguns": (ffi.c_uint32, ()),
    "rsa_raw_public": (ffi.c_int32, (_Span, _Span, _Span, *_OUTPUT, ffi.POINTER(_Workspace))),
    "rsa_cost": (ffi.c_int32, (*_RSA_OPTIONS, ffi.POINTER(ffi.c_uint32))),
    "rsa_execute": (ffi.c_int32, (*_RSA_OPTIONS, ffi.c_uint32, _Span, _Workspace,
                                  ffi.POINTER(ffi.c_size_t), ffi.POINTER(_Entropy),
                                  ffi.POINTER(ffi.c_uint32))),
    "rsa_encode_digest": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, ffi.c_uint32,
                                        _Span, _Span, *_OUTPUT)),
    "rsa_workspace_size": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t)),
    "rsa_workspace_alignment": (ffi.c_size_t, (ffi.c_uint32, ffi.c_size_t)),
    "rsa_keygen_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "rsa_keygen_step_work": (ffi.c_uint32, (ffi.c_size_t,)),
    "rsa_keygen_init": (ffi.c_int32, (_STORE, ffi.c_size_t, ffi.c_uint32, ffi.c_uint32)),
    "rsa_keygen_step": (ffi.c_int32, (_STORE, ffi.POINTER(_Entropy), _Workspace, ffi.POINTER(ffi.c_uint32))),
    "rsa_keygen_clear": (ffi.c_int32, (_STORE,)),
    "rsa_prepared_size": (ffi.c_size_t, (ffi.c_size_t,)),
    "rsa_prepared_alignment": (ffi.c_size_t, (ffi.c_size_t,)),
    "rsa_prepare_public_key": (ffi.c_int32, (ffi.POINTER(_Workspace), _Span, _Span)),
    "rsa_prepared_public_work": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.POINTER(ffi.c_uint32))),
    "rsa_verify_prepared": (ffi.c_int32, (ffi.POINTER(_Workspace), ffi.c_uint32, ffi.c_uint32,
                                          ffi.c_uint32, ffi.c_size_t, _Span, _Span)),
    "rsa_prepared_clear": (ffi.c_int32, (ffi.POINTER(_Workspace),)),
    "rsa_verify_digest": (ffi.c_int32, (ffi.c_uint32, ffi.c_uint32, ffi.c_uint32, ffi.c_size_t,
                                        *_INPUT, *_INPUT, *_INPUT, *_INPUT,
                                        ffi.POINTER(_Workspace))),
    "ecdsa_verify": (ffi.c_int32, (ffi.c_uint32, *_INPUT, *_INPUT, *_INPUT,
                                   ffi.POINTER(_Workspace))),
}
