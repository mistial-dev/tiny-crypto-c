/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The composed card check: argument validation, the phase order, the
 * mandatory object and copy checks. The certificate, signed object and
 * secure messaging phases live in their own files. */
#include <tiny_crypto/piv_card_check.h>
#if TC_PIV_NEEDS_CARD_CHUID_PROFILE
#include "twic_card_check_internal.h"

static int piv_application_profile(TC_PIV_card_profile profile)
{
  return profile == TC_PIV_CARD || profile == TC_PIVI_CARD || profile == TC_CIV_CARD;
}

static int piv_card_chuid_valid(TC_PIV_CHUID_profile chuid)
{
  return chuid == TC_CHUID_PROFILE_PIV || chuid == TC_CHUID_PROFILE_PIV_SP800_73_4;
}

TC_TLV_result TC_PIV_card_chuid_profile(TC_PIV_application_id application,
                                        TC_PIV_card_profile profile,
                                        TC_PIV_CHUID_profile piv_card_chuid,
                                        TC_PIV_CHUID_profile* out)
{
  if (!out || !piv_card_chuid_valid(piv_card_chuid))
    return TC_TLV_ARGUMENT;
  if (!piv_application_profile(profile)) {
#if TC_ENABLE_TWIC
    return tc_twic_card_chuid_profile(application, profile, out);
#else
    return TC_TLV_ARGUMENT;
#endif
  }
  if (application != TC_PIV_APPLICATION_PIV)
    return TC_TLV_ARGUMENT;
  *out = piv_card_chuid;
  return TC_TLV_OK;
}
#endif

#if TC_ENABLE_PIV_CARD_CHECK
#include "x509_time_internal.h"
#include "internal.h"
#include "piv_card_check_internal.h"
#include "tlv_internal.h"
#include "twic_profile_internal.h"
#include <string.h>

static int context_complete(const TC_validation_context* context)
{
  return context && context->options && context->workspace && context->workspace->path &&
         context->trust.certificates && context->trust.crls;
}

static int buffer_valid(TC_buffer buffer)
{
  return buffer.data || !buffer.capacity;
}

/* The credential profile fits the inventory application: PIV, PIV-I, and CIV
 * read the PIV application. tc_twic_check_profile_fits covers TWIC. */
static int profile_fits(TC_PIV_card_profile profile, const TC_PIV_inventory* inventory)
{
  if (piv_application_profile(profile))
    return inventory->link.application == TC_PIV_APPLICATION_PIV;
#if TC_ENABLE_TWIC
  return tc_twic_check_profile_fits(profile, inventory);
#else
  return 0;
#endif
}

/* The checks hash value and parse encoded, so both must name the same bytes:
 * a PRESENT entry is one definite TLV spanning encoded whose value is value.
 * An EMPTY entry has no value bytes. */
static int object_valid(const TC_PIV_object* object)
{
  const TC_bytes encoded = object->encoded;
  const TC_bytes value = object->value;
  if (!object->info.tag_length || object->info.tag_length > sizeof object->info.tag ||
      !tc_internal_span_valid(encoded.data, encoded.length) ||
      !tc_internal_span_valid(value.data, value.length))
    return 0;
  if (object->state == TC_PIV_OBJECT_EMPTY)
    return !value.length;
  if (object->state != TC_PIV_OBJECT_PRESENT)
    return 1;
  const TC_TLV_limits limits = {encoded.length, encoded.length, 1, 1};
  TC_TLV_element element;
  return tc_tlv_read_definite(encoded, TC_TLV_ISO7816, &limits, &element) == TC_TLV_OK &&
         element.encoded.length == encoded.length && element.value.length == value.length &&
         (!value.length || element.value.data == value.data);
}

static int objects_valid(const TC_PIV_object* objects, size_t count)
{
  if (count && !objects)
    return 0;
  for (size_t i = 0; i < count; ++i)
    if (!object_valid(&objects[i]))
      return 0;
  return 1;
}

/* A card check consumes the complete catalog snapshot produced by
 * TC_PIV_inventory_read. Comparing each whole entry with the catalog also
 * prevents callers from substituting metadata with the same container
 * number. The entry has no padding, so memcmp compares its members. */
typedef char tc_piv_object_info_unpadded[(sizeof(TC_PIV_object_info) == 14) ? 1 : -1];

static int inventory_complete(const TC_PIV_inventory* inventory)
{
  const size_t expected =
      TC_PIV_catalog_count(inventory->link.application, inventory->link.profile);
  if (!expected || inventory->count != expected || inventory->capacity < expected ||
      !inventory->objects || (!inventory->pool && inventory->pool_used))
    return 0;
  for (size_t i = 0; i < expected; ++i) {
    TC_PIV_object_info entry;
    if (TC_PIV_catalog_get(inventory->link.application, inventory->link.profile, i, &entry) !=
            TC_OK ||
        memcmp(&inventory->objects[i].info, &entry, sizeof entry))
      return 0;
  }
  return 1;
}

static int disjoint(const void* first, size_t first_size, const void* second, size_t second_size)
{
  return tc_internal_ranges_disjoint(first, first_size, second, second_size);
}

/* span is valid and outside everything the check writes: out, *work and the
 * workspace with its buffers. */
static int evidence_outside_writes(TC_bytes span, const TC_PIV_card_check_workspace* workspace,
                                   const size_t* work, const TC_PIV_card_report* out)
{
  return tc_internal_span_valid(span.data, span.length) &&
         disjoint(span.data, span.length, out, sizeof *out) &&
         disjoint(span.data, span.length, work, sizeof *work) &&
         disjoint(span.data, span.length, workspace, sizeof *workspace) &&
         disjoint(span.data, span.length, workspace->certificates.data,
                  workspace->certificates.capacity) &&
         disjoint(span.data, span.length, workspace->lds_content.data,
                  workspace->lds_content.capacity);
}

/* The bytes of every object, plain copy, OCSP response and card CVC. */
static int evidence_disjoint(const TC_PIV_card_check_request* request,
                             const TC_PIV_card_check_workspace* workspace, const size_t* work,
                             const TC_PIV_card_report* out)
{
  const TC_PIV_inventory* inventory = request->inventory;
  for (size_t i = 0; i < inventory->count; ++i)
    if (!evidence_outside_writes(inventory->objects[i].encoded, workspace, work, out) ||
        !evidence_outside_writes(inventory->objects[i].value, workspace, work, out))
      return 0;
  for (size_t i = 0; i < request->plain_copy_count; ++i)
    if (!evidence_outside_writes(request->plain_copies[i].encoded, workspace, work, out) ||
        !evidence_outside_writes(request->plain_copies[i].value, workspace, work, out))
      return 0;
  for (size_t i = 0; request->ocsp && i < TC_PIV_CARD_CERTIFICATES; ++i)
    if (!evidence_outside_writes(request->ocsp->responses[i], workspace, work, out))
      return 0;
  return evidence_outside_writes(request->sm_card_cvc, workspace, work, out);
}

/* Every write range (out, *work) is disjoint from every input and from the
 * workspace, and the workspace buffers are disjoint from each other and
 * from the inventory pool. */
static int storage_disjoint(const TC_PIV_card_check_request* request,
                            const TC_PIV_card_check_workspace* workspace, const size_t* work,
                            const TC_PIV_card_report* out)
{
  const TC_PIV_inventory* inventory = request->inventory;
  const TC_bytes writes[] = {{(const uint8_t*)work, sizeof *work},
                             {(const uint8_t*)out, sizeof *out}};
  const TC_bytes inputs[] = {
      {(const uint8_t*)request, sizeof *request},
      {(const uint8_t*)inventory, sizeof *inventory},
      {(const uint8_t*)inventory->objects, inventory->count * sizeof *inventory->objects},
      {inventory->pool, inventory->pool_used},
      {(const uint8_t*)request->plain_copies,
       request->plain_copy_count * sizeof *request->plain_copies},
      {(const uint8_t*)request->card, sizeof *request->card},
      {(const uint8_t*)request->content, sizeof *request->content},
      {(const uint8_t*)request->ocsp, request->ocsp ? sizeof *request->ocsp : 0},
      {(const uint8_t*)request->link, request->link ? sizeof *request->link : 0},
      request->sm_card_cvc,
      {(const uint8_t*)workspace, sizeof *workspace},
      {workspace->certificates.data, workspace->certificates.capacity},
      {workspace->lds_content.data, workspace->lds_content.capacity}};
  const TC_bytes buffers[] = {{workspace->certificates.data, workspace->certificates.capacity},
                              {workspace->lds_content.data, workspace->lds_content.capacity}};
  const TC_bytes protected_inputs[] = {{inventory->pool, inventory->pool_used},
                                       {(const uint8_t*)request, sizeof *request}};
  return tc_internal_writes_disjoint(writes, sizeof writes / sizeof *writes, inputs,
                                     sizeof inputs / sizeof *inputs) &&
         evidence_disjoint(request, workspace, work, out) &&
         tc_internal_writes_disjoint(buffers, sizeof buffers / sizeof *buffers, protected_inputs,
                                     sizeof protected_inputs / sizeof *protected_inputs);
}

static int arguments_valid(const TC_PIV_card_check_request* request,
                           const TC_PIV_card_check_workspace* workspace, const size_t* work,
                           const TC_PIV_card_report* out)
{
  if (!request || !workspace || !work || !out || !request->inventory)
    return 0;
  const TC_PIV_inventory* inventory = request->inventory;
  int order = 1;
  return inventory_complete(inventory) && objects_valid(inventory->objects, inventory->count) &&
         request->plain_copy_count <= SIZE_MAX / sizeof *request->plain_copies &&
         objects_valid(request->plain_copies, request->plain_copy_count) &&
         piv_card_chuid_valid(request->piv_card_chuid) && context_complete(request->card) &&
         context_complete(request->content) &&
         tc_x509_time_compare(&request->card->options->at, &request->content->options->at,
                              &order) == TC_TLV_OK &&
         !order && profile_fits(request->profile, inventory) &&
         tc_piv_check_card_purpose_valid(request->card->options, request->profile) &&
         buffer_valid(workspace->certificates) && buffer_valid(workspace->lds_content) &&
         storage_disjoint(request, workspace, work, out);
}

/* MANDATORY_OBJECT for each mandatory catalog entry. */
static void mandatory_objects(tc_piv_check_run* run)
{
  const TC_PIV_inventory* inventory = run->request->inventory;
  for (size_t i = 0; i < inventory->count && run->result == TC_PIV_OK; ++i) {
    const TC_PIV_object* object = &inventory->objects[i];
    if (object->info.requirement != TC_PIV_MANDATORY)
      continue;
    TC_PIV_check check =
        tc_piv_check_make(TC_PIV_CHECK_MANDATORY_OBJECT, object->info.container, 0);
    if (object->state != TC_PIV_OBJECT_PRESENT)
      tc_piv_check_unread(run, &check, object, 1);
    tc_piv_check_add(run, &check);
  }
}

static int read_in_full(const TC_PIV_object* object)
{
  return object->state == TC_PIV_OBJECT_PRESENT || object->state == TC_PIV_OBJECT_EMPTY;
}

/* COPY_MATCH: each plain copy equals the inventory entry of its container
 * byte for byte. */
static void copy_matches(tc_piv_check_run* run)
{
  const TC_PIV_card_check_request* request = run->request;
  for (size_t i = 0; i < request->plain_copy_count && run->result == TC_PIV_OK; ++i) {
    const TC_PIV_object* copy = &request->plain_copies[i];
    const TC_PIV_object* object = TC_PIV_inventory_find(request->inventory, copy->info.container);
    TC_PIV_check check = tc_piv_check_make(TC_PIV_CHECK_COPY_MATCH, copy->info.container, 0);
    if (!read_in_full(copy))
      tc_piv_check_unread(run, &check, copy, 0);
    else if (!object)
      tc_piv_check_not_checkable(&check, TC_PIV_REASON_NOT_REQUESTED);
    else if (!read_in_full(object))
      tc_piv_check_unread(run, &check, object, 0);
    else if (copy->encoded.length != object->encoded.length ||
             (copy->encoded.length &&
              memcmp(copy->encoded.data, object->encoded.data, copy->encoded.length)))
      tc_piv_check_status(run, &check, TC_CREDENTIAL_INVALID);
    tc_piv_check_add(run, &check);
  }
}

TC_PIV_result TC_PIV_card_check(const TC_PIV_card_check_request* request,
                                TC_PIV_card_check_workspace* workspace, size_t* work,
                                TC_PIV_card_report* out)
{
  if (!arguments_valid(request, workspace, work, out))
    return TC_PIV_ARGUMENT;
  memset(out, 0, sizeof *out);
  out->profile = request->profile;
  out->application = request->inventory->link.application;
  out->at = request->content->options->at;
  tc_piv_check_run run = {request, workspace, work, out, 0, TC_PIV_OK, 0};
  run.twic_piv = tc_twic_card_profile(request->profile) &&
                 request->inventory->link.application == TC_PIV_APPLICATION_PIV;

  mandatory_objects(&run);
  tc_piv_check_card_certificate(&run);
  tc_piv_check_chuid(&run);
  tc_piv_check_key_certificates(&run);
  tc_piv_check_security(&run);
  tc_piv_check_biometrics(&run);
  tc_piv_check_printed(&run);
  tc_piv_check_discovery(&run);
  tc_piv_check_secure_messaging(&run);
  copy_matches(&run);
  TC_secure_zero(&workspace->scratch, sizeof workspace->scratch);
  if (run.result != TC_PIV_OK) {
    TC_secure_zero(out, sizeof *out);
    return run.result;
  }
  return TC_PIV_OK;
}
#endif
