/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * PIV and TWIC credential validators: CHUID and biometric. twic_chuid.c
 * holds the unsigned TWIC CHUID validator. Each validator checks request storage,
 * verifies the signed object, builds and validates the signer path and maps
 * the outcome to TC_credential_status. The Security Object validators are in
 * credential_security.c, the content signer and CVC validators in
 * credential_signer.c. */
#include <string.h>
#include <tiny_crypto/credential.h>
#include <tiny_crypto/piv_cms.h>

#if TC_ENABLE_CREDENTIAL
#include "internal.h"
#include "pki_budget_internal.h"
#include "credential_session_internal.h"
#include "credential_policy_internal.h"
#include "piv_chuid_authentication_internal.h"
#include "piv_identifiers_internal.h"
#include "piv_cms_internal.h"
#include "twic_profile_internal.h"

/* The signature of a card object and the identifiers it must name. */
typedef struct {
  TC_bytes signature;
  TC_PIV_CMS_kind profile;
  TC_bytes fascn, card_uuid;
} credential_signed_identity;

/* Parse the signed object and require its identifiers to match. VALID means
 * object is ready for the signature and path checks. Returns before those
 * checks run, so the parser locals leave the stack first. */
static TC_NOINLINE TC_credential_status signed_object_read(
    const tc_credential_session* session, const TC_validation_context* context,
    const credential_signed_identity* signed_identity, size_t* work, TC_PIV_CMS_object* object)
{
  const TC_TLV_limits* limits = &session->policy.path.parsing;
  int matched = 0;
  TC_TLV_result parsed = TC_PIV_CMS_read(signed_identity->signature, signed_identity->profile,
                                         &session->policy.verification, limits,
                                         tc_credential_frames(context), work, object);
  if (parsed == TC_TLV_OK && TC_ENABLE_TWIC &&
      !tc_piv_digest_oid_allowed(session->profile, object->signer.digest_algorithm.oid))
    return TC_CREDENTIAL_INVALID;
  if (parsed == TC_TLV_OK)
    parsed = TC_PIV_CMS_identifiers_match(object, signed_identity->profile, signed_identity->fascn,
                                          signed_identity->card_uuid, limits,
                                          tc_credential_frames(context), work, &matched);
  if (parsed != TC_TLV_OK)
    return tc_validation_status(parsed);
  return matched ? TC_CREDENTIAL_VALID : TC_CREDENTIAL_INVALID;
}

TC_credential_status TC_PIV_CHUID_validate(const TC_PIV_CHUID_validation_request* request,
                                           const TC_validation_context* context, size_t* work,
                                           TC_PIV_CHUID_report* out)
{
  tc_credential_session session;
  if (!request || !request->encoded.data || !request->encoded.length || !request->card ||
      !request->card_expiration || !context || !work || !out ||
      /* twic_reader_policy is 0, or 1 in builds with TWIC support. */
      (request->twic_reader_policy != 0 && request->twic_reader_policy != TC_ENABLE_TWIC) ||
      (request->profile != TC_PIV_CARD && request->twic_reader_policy) ||
      !tc_piv_chuid_profile_allowed(request->profile, request->chuid_profile) ||
      !tc_credential_session_open(&session, context, request->profile))
    return TC_CREDENTIAL_ERROR;
  /* The TWIC reader policy reads the PIV application of a TWIC card with the
   * TWIC identifiers (TWIC Part 2 v5 section 6). */
  const int reader_policy = tc_twic_card_profile(session.profile) || request->twic_reader_policy;
  TC_PIV_oid_profile oids = session.oids;
#if TC_ENABLE_TWIC
  oids = tc_twic_reader_oids(request->twic_reader_policy, oids);
#endif

  /* The storage plan borrows the input list only during binding. */
  TC_TLV_result parsed;
  {
    const TC_bytes inputs[] = {
        request->encoded,
        {(const uint8_t*)request, sizeof *request},
        {(const uint8_t*)request->card, sizeof *request->card},
        {(const uint8_t*)request->card_expiration, sizeof *request->card_expiration},
        request->card->fascn,
        request->card->uuid_urn,
        request->card->fascn_oid};
    const tc_credential_storage storage = {
        inputs, sizeof inputs / sizeof *inputs, out, sizeof *out, NULL, 0, NULL, 0};
    parsed = tc_credential_session_bind(&session, context, &storage, work);
  }
  if (parsed == TC_TLV_OK)
    parsed = tc_credential_session_input(&session, request->encoded, work);
  if (parsed != TC_TLV_OK)
    return tc_validation_status(parsed);

  TC_PIV_CHUID chuid;
  parsed = TC_PIV_CHUID_read(request->encoded, request->encoding, request->chuid_profile, &chuid);
  if (parsed != TC_TLV_OK)
    return tc_validation_status(parsed);

  /* A TWIC reader may bind a card certificate with no UUID (Part 3 v4 4.4.4). */
  parsed = tc_piv_chuid_binding(chuid.expiration, chuid.fascn, chuid.card_uuid, request->card,
                                &session.policy.path.at, reader_policy, work);
  if (parsed != TC_TLV_OK)
    return tc_validation_status(parsed);

  TC_PIV_CMS_object object;
  session.policy.verification.attribute_oids = tc_credential_attribute_oids(oids);
  TC_credential_status status;
  {
    const credential_signed_identity identity = {chuid.signature, TC_PIV_CMS_CHUID, chuid.fascn,
                                                 chuid.card_uuid};
    status = signed_object_read(&session, context, &identity, work, &object);
  }
  if (status != TC_CREDENTIAL_VALID)
    return status;
  parsed = tc_credential_session_signer(&session, context, object.certificate, oids,
                                        request->card_expiration, work);
  if (parsed != TC_TLV_OK)
    return tc_validation_status(parsed);

  const TC_CMS_validation_request cms = {chuid.signature,      0, object.envelope.content_type,
                                         chuid.signed_content, 2, object.certificate};
  status = tc_credential_session_verify(&session, context, &cms, &object, work);
  if (status == TC_CREDENTIAL_VALID) {
    *out = (TC_PIV_CHUID_report){.object = chuid,
                                 .signer = object.certificate,
                                 .at = context->options->at,
                                 .profile = request->profile,
                                 .revocation_checked = session.revocation_checked,
                                 .twic_reader_policy = (uint8_t)request->twic_reader_policy};
  }
  return status;
}

/* Check the signer of a biometric record: the certificate in the record, which
 * must hold another key than the CHUID signer, or the CHUID signer itself.
 * signer_der receives the checked certificate. Returns before the path search. */
static TC_NOINLINE TC_TLV_result biometric_signer_check(tc_credential_session* session,
                                                        const TC_validation_context* context,
                                                        TC_bytes chuid_signer, TC_bytes embedded,
                                                        const TC_X509_time* expiration,
                                                        size_t* work, TC_bytes* signer_der)
{
  const TC_X509_path_workspace* scratch = tc_credential_scratch(context);
  const TC_TLV_limits* limits = &session->policy.path.parsing;
  /* The CHUID key borrows DER, so it survives reuse of the first path slot. */
  TC_X509_certificate* signer = scratch->certificates;
  TC_TLV_result parsed = tc_credential_signer_read(chuid_signer, limits, scratch, work, signer);
  if (parsed == TC_TLV_OK && embedded.length) {
    const TC_X509_public_key chuid_key = signer->public_key;
    parsed = tc_credential_signer_read(embedded, limits, scratch, work, signer);
    if (parsed == TC_TLV_OK)
      parsed = tc_piv_biometric_signer_distinct(&signer->public_key, &chuid_key, work);
  }
  if (parsed == TC_TLV_OK)
    parsed = tc_credential_signer_policy(signer, session->profile, session->oids, expiration,
                                         &session->policy.path, scratch, work);
  if (parsed == TC_TLV_OK)
    *signer_der = signer->encoded;
  return parsed;
}

TC_credential_status TC_PIV_biometric_validate(const TC_PIV_biometric_validation_request* request,
                                               const TC_validation_context* context, size_t* work,
                                               TC_PIV_biometric_report* out)
{
  tc_credential_session session;
  if (!request || !request->encoded.data || !request->encoded.length ||
      (request->signature_profile != TC_PIV_CMS_BIOMETRIC &&
       request->signature_profile != TC_PIV_CMS_BIOMETRIC_FIPS201_1) ||
      (request->format != TC_PIV_CBEFF_FINGERPRINT_TEMPLATE &&
       request->format != TC_PIV_CBEFF_FACE_IMAGE && request->format != TC_PIV_CBEFF_IRIS_IMAGE) ||
      !request->card_expiration || !work || !out ||
      !tc_credential_session_open(&session, context, request->profile) ||
      !tc_credential_session_chuid(&session, request->chuid, request->profile, context))
    return TC_CREDENTIAL_ERROR;
  if (request->format == TC_PIV_CBEFF_IRIS_IMAGE)
    return TC_CREDENTIAL_UNSUPPORTED;
  const TC_PIV_CHUID_report* chuid = request->chuid;
  TC_TLV_result parsed;
  {
    const TC_bytes inputs[] = {
        request->encoded,
        chuid->object.fascn,
        chuid->object.card_uuid,
        chuid->signer,
        {(const uint8_t*)request, sizeof *request},
        {(const uint8_t*)chuid, sizeof *chuid},
        {(const uint8_t*)request->card_expiration, sizeof *request->card_expiration}};
    const tc_credential_storage storage = {
        inputs, sizeof inputs / sizeof *inputs, out, sizeof *out, NULL, 0, NULL, 0};
    parsed = tc_credential_session_bind(&session, context, &storage, work);
  }
  if (parsed == TC_TLV_OK)
    parsed = tc_credential_session_input(&session, request->encoded, work);
  if (parsed != TC_TLV_OK)
    return tc_validation_status(parsed);

  TC_PIV_CBEFF cbeff;
  TC_PIV_CBEFF_metadata metadata;
  parsed = tc_piv_biometric_contents_check(request->encoded, request->profile, request->format,
                                           &context->options->at, request->require_current,
                                           chuid->object.fascn, &cbeff, &metadata);
  if (parsed != TC_TLV_OK)
    return tc_validation_status(parsed);
  TC_PIV_CMS_object object;
  session.policy.verification.attribute_oids = tc_credential_attribute_oids(session.oids);
  TC_credential_status status;
  {
    const credential_signed_identity identity = {cbeff.signature, request->signature_profile,
                                                 chuid->object.fascn, chuid->object.card_uuid};
    status = signed_object_read(&session, context, &identity, work, &object);
  }
  if (status != TC_CREDENTIAL_VALID)
    return status;

  TC_bytes signer_der;
  parsed = biometric_signer_check(&session, context, chuid->signer, object.certificate,
                                  request->card_expiration, work, &signer_der);
  if (parsed != TC_TLV_OK)
    return tc_validation_status(parsed);
  const TC_CMS_validation_request cms = {cbeff.signature,       0, object.envelope.content_type,
                                         &cbeff.signed_content, 1, signer_der};
  status = tc_credential_session_verify(&session, context, &cms, &object, work);
  if (status == TC_CREDENTIAL_VALID) {
    *out = (TC_PIV_biometric_report){.format = request->format,
                                     .metadata = metadata,
                                     .record = cbeff.record,
                                     .signer = signer_der,
                                     .profile = request->profile,
                                     .at = context->options->at,
                                     .revocation_checked = session.revocation_checked};
  }
  return status;
}

#endif
