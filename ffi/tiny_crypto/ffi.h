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

/* Additional curve identifiers for SCP11 key agreement. */
enum {
  TC_FFI_P521 = 521,
  TC_FFI_BRAINPOOL_P256 = 1256,
  TC_FFI_BRAINPOOL_P384 = 1384,
  TC_FFI_BRAINPOOL_P512 = 1512
};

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

/* Read-only bytes. A null data pointer is valid with length zero. */
typedef struct {
  const uint8_t* data;
  size_t length;
} TC_FFI_bytes;

enum { TC_FFI_SCP03_S8 = 8, TC_FFI_SCP03_S16 = 16 };

/* Size and alignment for an SCP03 session, or zero for an unavailable AES width. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp03_session_size(size_t key_length);
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp03_session_alignment(size_t key_length);

/* The implementation selects the S8 or S16 width. The two keys must
 * have equal lengths. The begin call borrows the key spans. */
typedef struct {
  uint8_t implementation;
  TC_FFI_bytes static_encryption;
  TC_FFI_bytes static_mac;
} TC_FFI_scp03_configuration;

typedef struct {
  TC_FFI_bytes host;
  TC_FFI_bytes card;
} TC_FFI_scp03_challenges;

/* Begin a host after receiving INITIALIZE UPDATE or a card when replying to
 * it. Host begin verifies the supplied card cryptogram. Card begin writes
 * its cryptogram into output. Keep writable storage disjoint from all inputs
 * and descriptors. Outputs change only on success. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_host_begin(
    const TC_FFI_workspace* workspace, const TC_FFI_scp03_configuration* configuration,
    const TC_FFI_scp03_challenges* challenges, const TC_FFI_bytes* card_cryptogram);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_card_begin(
    const TC_FFI_workspace* workspace, const TC_FFI_scp03_configuration* configuration,
    const TC_FFI_scp03_challenges* challenges, const TC_FFI_workspace* output, size_t* written);

/* Wipe and invalidate the entire workspace. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_session_clear(const TC_FFI_workspace* workspace);

/* Update local SCP03 response protection between exchanges. The application
 * handles the protocol's BEGIN or END R-MAC SESSION command. */
enum { TC_FFI_SCP03_R_MAC = 0x10, TC_FFI_SCP03_R_ENCRYPTION = 0x30 };
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_session_begin_rmac(const TC_FFI_workspace* workspace,
                                                               uint8_t response_security);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_session_end_rmac(const TC_FFI_workspace* workspace);
/* Clear keys and abort the initialized session. Clear the storage before reuse. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_session_abort(const TC_FFI_workspace* workspace);

/* Encode the host's EXTERNAL AUTHENTICATE body. Send it using the supplied
 * class, instruction 82, the security level as P1, and zero P2. Finish
 * with the status word before sending a protected command. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_host_external_command(const TC_FFI_workspace* workspace,
                                                                  uint8_t cla,
                                                                  uint8_t security_level,
                                                                  const TC_FFI_workspace* output,
                                                                  size_t* written);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_host_external_finish(const TC_FFI_workspace* workspace,
                                                                 uint16_t status_word);

/* Verify EXTERNAL AUTHENTICATE and activate the card session. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_card_external_accept(const TC_FFI_workspace* workspace,
                                                                 uint8_t cla, uint8_t ins,
                                                                 uint8_t p1, uint8_t p2,
                                                                 const uint8_t* data,
                                                                 size_t length);

enum {
  TC_FFI_SCP_COMMAND_PROTECT = 1,
  TC_FFI_SCP_COMMAND_UNPROTECT,
  TC_FFI_SCP_RESPONSE_PROTECT,
  TC_FFI_SCP_RESPONSE_UNPROTECT
};

/* Query the output capacity for the current session state without advancing it.
 * A decrypt buffer includes encrypted padding until authentication completes.
 * This query does not validate message contents. Status applies to responses. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_message_capacity(const TC_FFI_workspace* workspace,
                                                             uint32_t operation,
                                                             uint16_t status_word,
                                                             size_t input_length, size_t* required);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_message_capacity(const TC_FFI_workspace* workspace,
                                                             uint32_t operation,
                                                             uint16_t status_word,
                                                             size_t input_length, size_t* required);

/* Protect or verify a command body without Le. The input class byte is
 * updated only on success. Input, output, class, length and session storage
 * must be disjoint. After success, process one response before the next command. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_command_protect(const TC_FFI_workspace* workspace,
                                                            uint8_t* cla, uint8_t ins, uint8_t p1,
                                                            uint8_t p2, const uint8_t* input,
                                                            size_t length, uint8_t* output,
                                                            size_t capacity, size_t* written);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_command_unprotect(const TC_FFI_workspace* workspace,
                                                              uint8_t* cla, uint8_t ins, uint8_t p1,
                                                              uint8_t p2, const uint8_t* input,
                                                              size_t length, uint8_t* output,
                                                              size_t capacity, size_t* written);

/* Protect or verify response data with the separate status word. The input
 * excludes status bytes. A failed verification may wipe the output buffer. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_response_protect(const TC_FFI_workspace* workspace,
                                                             uint16_t status_word,
                                                             const uint8_t* input, size_t length,
                                                             uint8_t* output, size_t capacity,
                                                             size_t* written);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp03_response_unprotect(const TC_FFI_workspace* workspace,
                                                               uint16_t status_word,
                                                               const uint8_t* input, size_t length,
                                                               uint8_t* output, size_t capacity,
                                                               size_t* written);

/* SCP11 session and EC scratch requirements. Key length is in bytes.
 * Queries return zero when the requested width or curve is unavailable. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp11_session_size(size_t key_length);
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp11_session_alignment(size_t key_length);
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp11_ec_workspace_size(uint32_t curve);
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp11_ec_workspace_alignment(uint32_t curve);

/* Wipe the entire aligned session buffer, including uninitialized storage. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_session_clear(const TC_FFI_workspace* workspace);
/* Clear keys and abort the initialized session. Clear the storage before reuse. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_session_abort(const TC_FFI_workspace* workspace);

enum { TC_FFI_SCP11_A = 0x11, TC_FFI_SCP11_B = 0x12, TC_FFI_SCP11_C = 0x13 };

/* Encode the authentication command body for the selected curve. Pass the key
 * version from APDU P1 and optional HostID and CA-KLCC ID. Send the output
 * unchanged. The descriptors and input spans stay valid until the call returns. */
typedef struct {
  uint32_t curve;
  uint32_t variant;
  uint8_t key_version;
  uint8_t key_usage;
  uint8_t key_length;
  TC_FFI_bytes host_id;
  TC_FFI_bytes ca_klcc_id;
  TC_FFI_bytes ephemeral_public;
} TC_FFI_scp11_auth_command_request;

/* A NULL output descriptor measures the exact command size in written. */
TC_FFI_API int32_t TC_FFI_CALL
TC_FFI_scp11_auth_command(const TC_FFI_scp11_auth_command_request* request,
                          const TC_FFI_workspace* output, size_t* written);

/* Role-independent handshake settings. Set mode to TC_FFI_SCP03_S8
 * (eight-byte secure messaging MACs) or TC_FFI_SCP03_S16 (16-byte MACs).
 * Supply SIN and SDIN, or Card Group ID as sin_or_group for SCP11c, only when
 * HostID is in the authentication command. */
typedef struct {
  uint32_t curve;
  uint32_t mode;
  uint32_t work_units;
  uint8_t key_version;
  TC_FFI_bytes sin_or_group;
  TC_FFI_bytes sdin;
} TC_FFI_scp11_configuration;

/* Parse the sent command and measure exact handshake scratch and reply bytes.
 * Use key_length with the session workspace query. No keys or session storage
 * are needed. The three outputs must be disjoint and change only on OK. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_handshake_requirements(
    const TC_FFI_scp11_configuration* configuration, const TC_FFI_bytes* command,
    size_t* key_length, size_t* scratch_bytes, size_t* reply_bytes);

typedef struct {
  uint16_t status_word;
  TC_FFI_bytes command;
  TC_FFI_bytes response;
  TC_FFI_bytes trusted_card;
  TC_FFI_bytes static_private;
  TC_FFI_bytes ephemeral_private;
} TC_FFI_scp11_host_request;

/* Verify the receipt and activate the host session. Pass the exact sent command,
 * response body and separate status word, and the authorized card SEC 1 point.
 * Leave static_private empty for SCP11b. Scratch holds two curve coordinates plus
 * SharedInfo (three bytes plus one length byte and the bytes of each included
 * identifier). Keep writable storage separate from all inputs and descriptors.
 * Once storage is validated, every call wipes scratch and the used EC workspace.
 * A failed authentication leaves the session cleared. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_host_confirm(
    const TC_FFI_workspace* session, const TC_FFI_workspace* ec,
    const TC_FFI_scp11_configuration* configuration, const TC_FFI_scp11_host_request* request,
    const TC_FFI_workspace* scratch);

/* Authorize authenticated command data before dispatch. Return TC_FFI_OK
 * to accept it. Other results abort the session. Borrow data for the call
 * and keep the descriptor and context valid until session cleanup. Avoid
 * reentering the session from the callback. */
typedef int32_t(TC_FFI_CALL* TC_FFI_scp11_authorize)(void* context, uint8_t cla, uint8_t ins,
                                                     uint8_t p1, uint8_t p2, const uint8_t* data,
                                                     size_t length);

typedef struct {
  TC_FFI_scp11_authorize authorize;
  void* context;
} TC_FFI_scp11_policy;

typedef struct {
  TC_FFI_bytes command;
  TC_FFI_bytes trusted_host;
  TC_FFI_bytes static_private;
  TC_FFI_bytes ephemeral_private;
  TC_FFI_bytes card_public;
} TC_FFI_scp11_card_request;

enum {
  TC_FFI_SCP_LAYOUT_BYTES = 1,
  TC_FFI_SCP11_LAYOUT_AUTH_COMMAND = 2,
  TC_FFI_SCP11_LAYOUT_CONFIGURATION = 3,
  TC_FFI_SCP11_LAYOUT_HOST_REQUEST = 4,
  TC_FFI_SCP11_LAYOUT_CARD_REQUEST = 5,
  TC_FFI_SCP11_LAYOUT_POLICY = 6,
  TC_FFI_SCP03_LAYOUT_CONFIGURATION = 7,
  TC_FFI_SCP03_LAYOUT_CHALLENGES = 8,
  TC_FFI_SCP_TDEA_LAYOUT_CONFIGURATION = 9,
  TC_FFI_SCP_TDEA_LAYOUT_CHALLENGES = 10,
  TC_FFI_SCP_TDEA_LAYOUT_COMMAND = 11
};

/* Compare a binding record's size and field offsets in declaration order.
 * Returns 1 for a match, or zero for an invalid or incompatible layout. */
TC_FFI_API uint32_t TC_FFI_CALL TC_FFI_scp_layout_matches(uint32_t record, size_t size,
                                                          const size_t* offsets, size_t count);

/* Generate the card authentication response and initialize its provisional
 * session. Supply the authorized host point for SCP11a/c. Leave trusted_host
 * empty for SCP11b. Supply the card ephemeral public point for SCP11a/b or
 * static public point for SCP11c. SCP11c requires a policy that enforces
 * authorization and transaction state. Keep the policy descriptor immutable
 * and disjoint from writable storage. Verify the first protected command
 * before dispatch. Workspace and scratch requirements match host confirmation.
 * On success, send the written response data with status 9000. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_card_reply(
    const TC_FFI_workspace* session, const TC_FFI_workspace* ec,
    const TC_FFI_scp11_configuration* configuration, const TC_FFI_scp11_card_request* request,
    const TC_FFI_scp11_policy* policy, const TC_FFI_workspace* scratch,
    const TC_FFI_workspace* response, size_t* written);

/* Exchange SCP11 commands and responses using an initialized session.
 * Command bodies exclude Le. Response data excludes the status word.
 * Pass disjoint buffers. The class byte and written length change only on OK. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_command_protect(const TC_FFI_workspace* workspace,
                                                            uint8_t* cla, uint8_t ins, uint8_t p1,
                                                            uint8_t p2, const uint8_t* input,
                                                            size_t length, uint8_t* output,
                                                            size_t capacity, size_t* written);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_command_unprotect(const TC_FFI_workspace* workspace,
                                                              uint8_t* cla, uint8_t ins, uint8_t p1,
                                                              uint8_t p2, const uint8_t* input,
                                                              size_t length, uint8_t* output,
                                                              size_t capacity, size_t* written);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_response_protect(const TC_FFI_workspace* workspace,
                                                             uint16_t status_word,
                                                             const uint8_t* input, size_t length,
                                                             uint8_t* output, size_t capacity,
                                                             size_t* written);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp11_response_unprotect(const TC_FFI_workspace* workspace,
                                                               uint16_t status_word,
                                                               const uint8_t* input, size_t length,
                                                               uint8_t* output, size_t capacity,
                                                               size_t* written);

/* SCP01/SCP02 short-APDU sessions. The storage contains native session
 * state and its scratch workspace. Keep it at a fixed address after init.
 * Initialize with zero bytes and clear before reuse or release. */
enum { TC_FFI_SCP01 = 1, TC_FFI_SCP02 = 2 };
enum { TC_FFI_SCP_HOST = 1, TC_FFI_SCP_CARD = 2 };

typedef struct {
  uint32_t protocol;
  uint32_t role;
  uint8_t implementation;
  TC_FFI_bytes encryption_key;
  TC_FFI_bytes mac_key;
  TC_FFI_bytes data_encryption_key;
} TC_FFI_scp_tdea_configuration;

typedef struct {
  TC_FFI_bytes host;
  TC_FFI_bytes card;
  TC_FFI_bytes sequence_counter;
  TC_FFI_bytes application_aid;
} TC_FFI_scp_tdea_challenges;

typedef struct {
  uint8_t cla;
  uint8_t ins;
  uint8_t p1;
  uint8_t p2;
  TC_FFI_bytes data;
} TC_FFI_scp_tdea_command;

/* Unsupported protocols return zero size and alignment. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp_tdea_session_size(uint32_t protocol);
TC_FFI_API size_t TC_FFI_CALL TC_FFI_scp_tdea_session_alignment(uint32_t protocol);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_session_clear(const TC_FFI_workspace* workspace);

/* Two-key TDEA keys are 16 bytes. SCP01 uses two eight-byte challenges.
 * SCP02 explicit mode uses an eight-byte host challenge, six-byte card
 * challenge, and two-byte sequence counter. SCP02 implicit mode uses the
 * sequence counter and application AID. Leave unused spans empty.
 * All output spans and result records must be disjoint from the workspace,
 * its descriptor, and all inputs. Results change only on success. */
/* Use SCP02-sized workspace storage. Writes six challenge bytes on success
 * and wipes the derivation scratch. Keep inputs, output, and workspace disjoint. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_derive_card_challenge(const TC_FFI_workspace* workspace,
                                                                  TC_FFI_bytes command_mac_key,
                                                                  TC_FFI_bytes application_aid,
                                                                  TC_FFI_workspace output);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_session_init(
    const TC_FFI_workspace* workspace, const TC_FFI_scp_tdea_configuration* configuration,
    const TC_FFI_scp_tdea_challenges* challenges);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_card_cryptogram(const TC_FFI_workspace* workspace,
                                                               TC_FFI_workspace output);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_host_verify(const TC_FFI_workspace* workspace,
                                                           TC_FFI_bytes cryptogram);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_host_external_command(
    const TC_FFI_workspace* workspace, uint8_t cla, uint8_t security_level, TC_FFI_workspace output,
    TC_FFI_scp_tdea_command* command);
TC_FFI_API int32_t TC_FFI_CALL
TC_FFI_scp_tdea_host_external_finish(const TC_FFI_workspace* workspace, uint16_t status_word);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_card_external_accept(
    const TC_FFI_workspace* workspace, const TC_FFI_scp_tdea_command* command);

/* Protect writes a short APDU through its data field. Unprotect returns
 * the header and a data span that borrows the plaintext buffer. Handle Le
 * through the transport. SCP02 response functions additionally use the
 * unprotected command and include or extract the status word. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_command_protect(
    const TC_FFI_workspace* workspace, const TC_FFI_scp_tdea_command* command,
    TC_FFI_workspace output, size_t* written);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp_tdea_command_unprotect(const TC_FFI_workspace* workspace,
                                                                 TC_FFI_bytes apdu,
                                                                 TC_FFI_workspace plaintext,
                                                                 TC_FFI_scp_tdea_command* command);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_response_protect(
    const TC_FFI_workspace* workspace, const TC_FFI_scp_tdea_command* command, TC_FFI_bytes data,
    uint16_t status_word, TC_FFI_workspace output, size_t* written);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_response_unprotect(
    const TC_FFI_workspace* workspace, const TC_FFI_scp_tdea_command* command,
    TC_FFI_bytes response, TC_FFI_workspace plaintext, size_t* written, uint16_t* status_word);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_begin_rmac(const TC_FFI_workspace* workspace,
                                                       const TC_FFI_scp_tdea_command* command);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_card_end_rmac(const TC_FFI_workspace* workspace,
                                                          const TC_FFI_scp_tdea_command* command,
                                                          TC_FFI_workspace current_rmac);

TC_FFI_API int32_t TC_FFI_CALL TC_FFI_scp02_host_end_rmac(const TC_FFI_workspace* workspace,
                                                          const TC_FFI_scp_tdea_command* command,
                                                          uint16_t status_word,
                                                          TC_FFI_bytes received_rmac);

/* OSDP cryptography. The application frames and transports the fields.
 * State and verification failures have distinct results so callers can
 * distinguish a sequencing error from a cleared session. */
enum {
  TC_FFI_OSDP_SC_PROVISIONED = 1,
  TC_FFI_OSDP_SC_INSTALLATION = 2,
  TC_FFI_OSDP_SC_STATE = 6,
  TC_FFI_OSDP_SC_AUTH = 7,
};

/* Allocate exactly the queried size with the queried alignment. Initialize
 * storage to zeros. Zero size or alignment indicates unavailable support. */
TC_FFI_API size_t TC_FFI_CALL TC_FFI_osdp_sc_session_size(void);
TC_FFI_API size_t TC_FFI_CALL TC_FFI_osdp_sc_session_alignment(void);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_ciphertext_size(size_t plaintext, size_t* ciphertext);

/* All writable spans must be disjoint from each other and the inputs.
 * Clear before releasing storage. Handshake random inputs contain eight
 * bytes. Proof and RMAC outputs hold 16 bytes. Seal authenticates the
 * supplied prefix and detached ciphertext and writes four tag bytes.
 * Open authenticates before publishing plaintext. Its output must have
 * capacity for the ciphertext including padding. */
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_clear(const TC_FFI_workspace* workspace);
TC_FFI_API int32_t TC_FFI_CALL
TC_FFI_osdp_sc_uses_installation_key(const TC_FFI_workspace* workspace, uint8_t* active);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_acu_start(const TC_FFI_workspace* workspace,
                                                        uint32_t source, TC_FFI_bytes scbk,
                                                        TC_FFI_bytes acu_random);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_pd_start(const TC_FFI_workspace* workspace,
                                                       uint32_t source, TC_FFI_bytes scbk,
                                                       TC_FFI_bytes acu_random,
                                                       TC_FFI_bytes pd_random,
                                                       TC_FFI_workspace pd_proof);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_acu_verify(const TC_FFI_workspace* workspace,
                                                         TC_FFI_bytes pd_random,
                                                         TC_FFI_bytes pd_proof,
                                                         TC_FFI_workspace acu_proof);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_pd_complete(const TC_FFI_workspace* workspace,
                                                          TC_FFI_bytes acu_proof,
                                                          TC_FFI_workspace initial_rmac);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_acu_complete(const TC_FFI_workspace* workspace,
                                                           TC_FFI_bytes initial_rmac);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_seal(const TC_FFI_workspace* workspace,
                                                   TC_FFI_bytes prefix, TC_FFI_bytes plaintext,
                                                   TC_FFI_workspace ciphertext,
                                                   TC_FFI_workspace tag);
TC_FFI_API int32_t TC_FFI_CALL TC_FFI_osdp_sc_open(const TC_FFI_workspace* workspace,
                                                   TC_FFI_bytes prefix, TC_FFI_bytes ciphertext,
                                                   TC_FFI_bytes tag, TC_FFI_workspace plaintext,
                                                   size_t* written);

#ifdef __cplusplus
}
#endif
#endif
