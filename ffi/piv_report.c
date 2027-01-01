/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include "card_internal.h"
#include "x509_internal.h"
#include "piv_report_internal.h"
#include "piv_link_ffi.h"
#include <tiny_crypto/piv_card_check.h>
#include <string.h>

#if TC_PIV_NEEDS_CARD_CRL_TARGETS
#include "piv_link_internal.h"
#include "piv_inventory_internal.h"

typedef struct {
  TC_PIV_object objects[TC_FFI_PIV_INVENTORY_MAX];
  TC_PIV_object plain_copies[TC_FFI_PIV_INVENTORY_MAX];
  uint8_t certificates[65536];
  union {
#if TC_ENABLE_PIV_CARD_CHECK
    struct {
      TC_PIV_card_check_workspace workspace;
      TC_PIV_card_report report;
      TC_PIV_check_requirement requirements[TC_FFI_PIV_REQUIREMENTS_MAX];
      uint8_t content[4096];
    } check;
#endif
    struct {
      TC_PIV_crl_target_workspace workspace;
      TC_X509_crl_target targets[TC_FFI_PIV_TARGETS_MAX];
      TC_TLV_frame frames[TC_FFI_FRAME_COUNT];
      TC_bytes oids[FFI_CERTIFICATE_MAX_OIDS];
    } crl;
  } operation;
} inventory_storage;

typedef struct {
  char pad;
  inventory_storage value;
} aligned_inventory;

static int32_t inventory_inputs(uint32_t application, uint32_t profile, const uint16_t* responses,
                                const TC_FFI_bytes* data, size_t count, TC_FFI_workspace scratch,
                                TC_bytes writes[FFI_VALIDATION_WRITES], size_t* layout,
                                size_t capacity)
{
  if (count > TC_FFI_PIV_INVENTORY_MAX || scratch.capacity < sizeof(inventory_storage))
    return TC_FFI_LIMIT;
  if (!count || !layout || !writes[FFI_WRITE_WORK].data || profile > TC_FFI_CARD_CIV ||
      application < TC_PIV_APPLICATION_PIV || application > TC_PIV_APPLICATION_TWIC ||
      capacity > SIZE_MAX / sizeof *layout ||
      !ffi_workspace_valid(&scratch, TC_FFI_piv_inventory_alignment()))
    return TC_FFI_ARGUMENT;
  writes[1] = (TC_bytes){scratch.data, scratch.capacity};
  writes[2] = (TC_bytes){(const uint8_t*)layout, capacity * sizeof *layout};
  const TC_bytes reads[] = {{(const uint8_t*)responses, count * 2 * sizeof *responses},
                            {(const uint8_t*)data, count * sizeof *data}};
  if (!tc_internal_writes_disjoint(writes, FFI_VALIDATION_WRITES, reads, 2))
    return TC_FFI_ARGUMENT;
  for (size_t i = 0; i < count; ++i) {
    const TC_bytes bytes = ffi_bytes(data[i]);
    if (!tc_internal_writes_disjoint(writes, FFI_VALIDATION_WRITES, &bytes, 1))
      return TC_FFI_ARGUMENT;
  }
  return TC_FFI_OK;
}

/* The catalog controls mandatory checks and access rules. Never take metadata
 * from the capture, or skip a catalog entry when the capture is incomplete. */
static TC_result inventory_read(TC_PIV_inventory* inventory, TC_PIV_object* objects,
                                uint32_t application, TC_PIV_card_profile profile,
                                const uint16_t* responses, const TC_FFI_bytes* data, size_t count)
{
  const TC_PIV_application_id app = (TC_PIV_application_id)application;
  const TC_PIV_card_profile catalog = app == TC_PIV_APPLICATION_PIV ? TC_PIV_CARD : profile;
  const size_t slots = TC_PIV_catalog_count(app, catalog);
  if (!slots)
    return TC_RESULT_UNSUPPORTED;
  if (slots > TC_FFI_PIV_INVENTORY_MAX)
    return TC_RESULT_LIMIT;
  inventory->link.application = app;
  inventory->link.profile = catalog;
  inventory->objects = objects;
  inventory->capacity = inventory->count = slots;
  for (size_t i = 0; i < slots; ++i) {
    objects[i] = (TC_PIV_object){.state = TC_PIV_OBJECT_SKIPPED};
    const TC_result entry = TC_PIV_catalog_get(app, catalog, i, &objects[i].info);
    if (entry != TC_RESULT_OK)
      return entry;
  }
  for (size_t i = 0; i < count; ++i) {
    const TC_PIV_object* found = TC_PIV_inventory_find(inventory, responses[2 * i]);
    if (!found || found->state != TC_PIV_OBJECT_SKIPPED)
      return TC_RESULT_ARGUMENT;
    TC_PIV_object* object = &objects[found - objects];
    const uint16_t sw = responses[2 * i + 1];
    object->status = sw;
    const TC_PIV_status status = tc_piv_status_classify(sw, TC_PIV_COMMAND_GET_DATA, app, NULL);
    if (status == TC_PIV_SW_SUCCESS || status == TC_PIV_SW_END_OF_OBJECT) {
      TC_PIV_data_object parsed = {0};
      const TC_bytes tag = {object->info.tag, object->info.tag_length};
      const TC_result result = tc_piv_object_frame(app, ffi_bytes(data[i]), sw, tag, &parsed);
      if (result != TC_RESULT_OK)
        return result;
      if (!tc_piv_inventory_take(object, &parsed))
        return TC_RESULT_INVALID;
    } else if (data[i].length || !tc_piv_inventory_refusal(sw, app, &object->state)) {
      return TC_RESULT_INVALID;
    }
  }
  return TC_RESULT_OK;
}
#endif

size_t TC_FFI_CALL TC_FFI_piv_inventory_size(void)
{
#if TC_PIV_NEEDS_CARD_CRL_TARGETS
  return sizeof(inventory_storage);
#else
  return 0;
#endif
}

size_t TC_FFI_CALL TC_FFI_piv_inventory_alignment(void)
{
#if TC_PIV_NEEDS_CARD_CRL_TARGETS
  return offsetof(aligned_inventory, value);
#else
  return 0;
#endif
}

#if TC_ENABLE_PIV_CARD_CHECK
/* The proof report bound counts one row per possible native check. */
typedef char
    card_checks_fit[(size_t)TC_PIV_CARD_CHECKS_MAX <= (size_t)TC_FFI_PIV_REQUIREMENTS_MAX ? 1 : -1];
typedef char card_slots_match[(int)TC_FFI_PIV_CARD_SLOTS == (int)TC_PIV_CARD_CERTIFICATES ? 1 : -1];

/* The writable storage of one card check, then the second trust context. */
typedef struct {
  const TC_validation_context* card;
  const TC_validation_context* content;
  TC_PIV_card_check_ocsp ocsp;
  TC_PIV_inventory plain;
  int has_ocsp;
} check_evidence;

/* Evidence descriptors and bytes stay outside every writable region. So do the
 * call's own reads and the bytes of its count objects, which the caller has not
 * checked against the content workspace. */
static int32_t evidence_inputs(const TC_FFI_piv_card_evidence* evidence,
                               const TC_bytes writes[FFI_VALIDATION_WRITES],
                               const TC_FFI_workspace* job, const TC_bytes call[3],
                               const TC_FFI_bytes* data, size_t count)
{
  if (!evidence)
    return TC_FFI_OK;
  if (evidence->plain_count > TC_FFI_PIV_INVENTORY_MAX)
    return TC_FFI_LIMIT;
  const TC_FFI_workspace* content = evidence->content_validation;
  if (!evidence->content_trust != !content ||
      (evidence->plain_count && (!evidence->plain_responses || !evidence->plain_data)))
    return TC_FFI_ARGUMENT;
  TC_bytes all[FFI_VALIDATION_WRITES + 2] = {{0}};
  memcpy(all, writes, FFI_VALIDATION_WRITES * sizeof *writes);
  if (content)
    all[FFI_VALIDATION_WRITES] = (TC_bytes){content->data, content->capacity};
  if (job)
    all[FFI_VALIDATION_WRITES + 1] = (TC_bytes){job->data, job->capacity};
  const TC_bytes reads[] = {
      {(const uint8_t*)evidence, sizeof *evidence},
      {(const uint8_t*)content, content ? sizeof *content : 0},
      {(const uint8_t*)evidence->plain_responses,
       evidence->plain_count * 2 * sizeof *evidence->plain_responses},
      {(const uint8_t*)evidence->plain_data, evidence->plain_count * sizeof *evidence->plain_data},
      {(const uint8_t*)evidence->ocsp_responses,
       evidence->ocsp_responses ? TC_FFI_PIV_CARD_SLOTS * sizeof *evidence->ocsp_responses : 0}};
  if (!tc_internal_writes_disjoint(all, sizeof all / sizeof *all, reads,
                                   sizeof reads / sizeof reads[0]) ||
      !tc_internal_writes_disjoint(all, sizeof all / sizeof *all, call, 3))
    return TC_FFI_ARGUMENT;
  for (size_t i = 0; i < count; ++i) {
    const TC_bytes bytes = ffi_bytes(data[i]);
    if (!tc_internal_writes_disjoint(all, sizeof all / sizeof *all, &bytes, 1))
      return TC_FFI_ARGUMENT;
  }
  for (size_t i = 0; i < evidence->plain_count; ++i) {
    const TC_bytes bytes = ffi_bytes(evidence->plain_data[i]);
    if (!tc_internal_writes_disjoint(all, sizeof all / sizeof *all, &bytes, 1))
      return TC_FFI_ARGUMENT;
  }
  for (size_t i = 0; evidence->ocsp_responses && i < TC_FFI_PIV_CARD_SLOTS; ++i) {
    const TC_bytes bytes = ffi_bytes(evidence->ocsp_responses[i]);
    if (!tc_internal_writes_disjoint(all, sizeof all / sizeof *all, &bytes, 1))
      return TC_FFI_ARGUMENT;
  }
  return TC_FFI_OK;
}

/* Build the card and content contexts and the OCSP descriptor. Both contexts
 * are checked before either one writes its workspace. */
static int32_t evidence_contexts(check_evidence* out, const TC_FFI_piv_card_evidence* evidence,
                                 TC_FFI_bytes input, const TC_FFI_trust* trust,
                                 const TC_FFI_workspace* validation,
                                 const TC_bytes writes[FFI_VALIDATION_WRITES],
                                 const TC_FFI_workspace* job, uint32_t signing_certificate,
                                 size_t* work)
{
  const TC_FFI_workspace* content = evidence ? evidence->content_validation : NULL;
  const TC_FFI_workspace* const card_others[2] = {job, content};
  int32_t status = ffi_piv_report_inputs(input, trust, validation, writes, card_others);
  if (status == TC_FFI_OK && content) {
    const TC_FFI_workspace* const others[2] = {job, validation};
    status = ffi_piv_report_inputs(input, evidence->content_trust, content, writes, others);
  }
  if (status == TC_FFI_OK)
    status = ffi_piv_report_context(trust, validation, signing_certificate, work, &out->card);
  if (status != TC_FFI_OK)
    return status;
  out->content = out->card;
  if (content)
    status = ffi_piv_report_context(evidence->content_trust, content, signing_certificate, work,
                                    &out->content);
  if (evidence && evidence->ocsp_responses) {
    for (size_t i = 0; i < TC_FFI_PIV_CARD_SLOTS; ++i)
      out->ocsp.responses[i] = ffi_bytes(evidence->ocsp_responses[i]);
    out->ocsp.max_responses = evidence->ocsp_max_responses;
    out->ocsp.max_certificates = evidence->ocsp_max_certificates;
    out->has_ocsp = 1;
  }
  return status;
}

/* Wipe each workspace whose context was accepted. A rejected workspace can be
 * too small or hold caller input. */
static void evidence_clear(const check_evidence* checked, const TC_FFI_piv_card_evidence* evidence,
                           const TC_FFI_workspace* validation)
{
  if (checked->card)
    TC_secure_zero(validation->data, TC_FFI_validation_size());
  if (checked->content != checked->card)
    TC_secure_zero(evidence->content_validation->data, TC_FFI_validation_size());
}

/* Parse the copies read before secure messaging with the inventory's catalog
 * and keep only the supplied entries. */
static TC_result plain_copies_read(TC_PIV_inventory* plain, inventory_storage* storage,
                                   const TC_FFI_piv_card_evidence* evidence,
                                   TC_PIV_application_id application, TC_PIV_card_profile profile)
{
  if (!evidence || !evidence->plain_count)
    return TC_RESULT_OK;
  const TC_result result =
      inventory_read(plain, storage->plain_copies, (uint32_t)application, profile,
                     evidence->plain_responses, evidence->plain_data, evidence->plain_count);
  if (result != TC_RESULT_OK)
    return result;
  size_t kept = 0;
  for (size_t i = 0; i < plain->count; ++i)
    if (storage->plain_copies[i].state != TC_PIV_OBJECT_SKIPPED)
      storage->plain_copies[kept++] = storage->plain_copies[i];
  plain->count = kept;
  return TC_RESULT_OK;
}

static TC_result check_inventory(inventory_storage* storage, const TC_PIV_inventory* inventory,
                                 const TC_PIV_link* link, TC_bytes card_cvc,
                                 TC_PIV_card_profile selected, uint32_t piv_legacy,
                                 const check_evidence* evidence, size_t* work)
{
  const TC_PIV_card_check_request request = {
      .inventory = inventory,
      .link = link,
      .profile = selected,
      .card = evidence->card,
      .content = evidence->content,
      .ocsp = evidence->has_ocsp ? &evidence->ocsp : NULL,
      .sm_card_cvc = card_cvc,
      .plain_copies = evidence->plain.count ? storage->plain_copies : NULL,
      .plain_copy_count = evidence->plain.count,
      .piv_card_chuid = piv_legacy ? TC_CHUID_PROFILE_PIV_SP800_73_4 : TC_CHUID_PROFILE_PIV};
  TC_PIV_card_check_workspace* workspace = &storage->operation.check.workspace;
  workspace->certificates = (TC_buffer){storage->certificates, sizeof storage->certificates};
  workspace->lds_content =
      (TC_buffer){storage->operation.check.content, sizeof storage->operation.check.content};
  return TC_PIV_card_check(&request, workspace, work, &storage->operation.check.report);
}

static int requirements_valid(const uint16_t* requirements, size_t required)
{
  for (size_t i = 0; i < required; ++i)
    if (requirements[i * 3] > TC_PIV_CHECK_COPY_MATCH || requirements[i * 3 + 1] > UINT8_MAX)
      return 0;
  return 1;
}

static TC_result write_report(inventory_storage* storage, size_t remaining, const uint16_t* rules,
                              size_t count, size_t* layout, size_t capacity)
{
  TC_PIV_card_report* report = &storage->operation.check.report;
  TC_PIV_check_requirement* requirements = storage->operation.check.requirements;
  for (size_t i = 0; i < count; ++i)
    requirements[i] = (TC_PIV_check_requirement){(uint8_t)rules[i * 3], (uint8_t)rules[i * 3 + 1],
                                                 rules[i * 3 + 2]};
  if (capacity < 3 + count + report->count * TC_FFI_PIV_CHECK_FIELDS)
    return TC_RESULT_LIMIT;
  layout[0] = (size_t)TC_PIV_card_report_accepts(report, requirements, count);
  layout[1] = remaining;
  layout[2] = report->count;
  for (size_t i = 0; i < count; ++i) {
    const TC_PIV_check* found = TC_PIV_card_report_find(report, &requirements[i]);
    layout[3 + i] = found ? (size_t)(found - report->checks) : SIZE_MAX;
  }
  for (size_t i = 0; i < report->count; ++i) {
    const TC_PIV_check* check = &report->checks[i];
    const size_t row[] = {check->kind,       check->key_reference,
                          check->container,  check->outcome,
                          check->reason,     (size_t)ffi_result(check->status),
                          check->card_status};
    memcpy(layout + 3 + count + i * TC_FFI_PIV_CHECK_FIELDS, row, sizeof row);
  }
  return TC_RESULT_OK;
}
#endif

int32_t TC_FFI_CALL TC_FFI_piv_card_check_evidence(
    uint32_t application, uint32_t profile, uint32_t contactless, uint32_t piv_legacy,
    const uint16_t* responses, const TC_FFI_bytes* data, size_t count, const uint16_t* requirements,
    size_t required, uint32_t signing_certificate, const TC_FFI_trust* trust, size_t* work,
    const TC_FFI_workspace* validation, TC_FFI_workspace scratch, size_t* layout, size_t capacity,
    const TC_FFI_piv_card_evidence* evidence)
{
#if TC_ENABLE_PIV_CARD_CHECK
  if (!validation || contactless > 1 || piv_legacy > 1 ||
      signing_certificate > TC_FFI_CMS_SIGNING_CERTIFICATE_UNCHECKED)
    return TC_FFI_ARGUMENT;
  if (ffi_certificate_rule_gated(signing_certificate))
    return TC_FFI_UNSUPPORTED;
  if (required > TC_FFI_PIV_REQUIREMENTS_MAX)
    return TC_FFI_LIMIT;
  TC_bytes writes[FFI_VALIDATION_WRITES] = {
      {validation->data, validation->capacity}, {0}, {0}, ffi_counter(work), {0}};
  int32_t status = inventory_inputs(application, profile, responses, data, count, scratch, writes,
                                    layout, capacity);
  if (status != TC_FFI_OK)
    return status;
  const TC_bytes rules = {(const uint8_t*)requirements, required * 3 * sizeof *requirements};
  if (!tc_internal_writes_disjoint(writes, FFI_VALIDATION_WRITES, &rules, 1))
    return TC_FFI_ARGUMENT;
  if (!requirements_valid(requirements, required))
    return TC_FFI_ARGUMENT;
  const TC_FFI_bytes descriptors = {(const uint8_t*)data, count * sizeof *data};
  const TC_bytes call[3] = {
      {(const uint8_t*)responses, count * 2 * sizeof *responses}, ffi_bytes(descriptors), rules};
  status = evidence_inputs(evidence, writes, NULL, call, data, count);
  if (status != TC_FFI_OK)
    return status;
  check_evidence checked = {0};
  status = evidence_contexts(&checked, evidence, descriptors, trust, validation, writes, NULL,
                             signing_certificate, work);
  if (status != TC_FFI_OK) {
    evidence_clear(&checked, evidence, validation);
    return status;
  }
  inventory_storage* storage = scratch.data;
  TC_PIV_inventory inventory = {0};
  const TC_PIV_card_profile selected = ffi_card_profile(profile);
  TC_result result =
      inventory_read(&inventory, storage->objects, application, selected, responses, data, count);
  if (result == TC_RESULT_OK)
    result = plain_copies_read(&checked.plain, storage, evidence,
                               (TC_PIV_application_id)application, selected);
  if (result == TC_RESULT_OK) {
    inventory.link.interface = contactless ? TC_PIV_CONTACTLESS : TC_PIV_CONTACT;
    result = check_inventory(storage, &inventory, NULL, (TC_bytes){0}, selected, piv_legacy,
                             &checked, work);
    if (result == TC_PIV_OK)
      result = write_report(storage, *work, requirements, required, layout, capacity);
  }
  evidence_clear(&checked, evidence, validation);
  TC_PIV_inventory_clear(&inventory);
  TC_secure_zero(storage, sizeof *storage);
  return ffi_result(result);
#else
  (void)application;
  (void)profile;
  (void)contactless;
  (void)piv_legacy;
  (void)responses;
  (void)data;
  (void)count;
  (void)requirements;
  (void)required;
  (void)signing_certificate;
  (void)trust;
  (void)work;
  (void)validation;
  (void)scratch;
  (void)layout;
  (void)capacity;
  (void)evidence;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_card_check(
    uint32_t application, uint32_t profile, uint32_t contactless, uint32_t piv_legacy,
    const uint16_t* responses, const TC_FFI_bytes* data, size_t count, const uint16_t* requirements,
    size_t required, uint32_t signing_certificate, const TC_FFI_trust* trust, size_t* work,
    const TC_FFI_workspace* validation, TC_FFI_workspace scratch, size_t* layout, size_t capacity)
{
  return TC_FFI_piv_card_check_evidence(application, profile, contactless, piv_legacy, responses,
                                        data, count, requirements, required, signing_certificate,
                                        trust, work, validation, scratch, layout, capacity, NULL);
}

int32_t TC_FFI_CALL TC_FFI_piv_card_crl_targets(uint32_t application, uint32_t profile,
                                                uint32_t include_retired, const uint16_t* responses,
                                                const TC_FFI_bytes* data, size_t count,
                                                TC_FFI_limits limits, size_t* work,
                                                TC_FFI_workspace scratch, TC_FFI_workspace output,
                                                size_t* layout, size_t capacity)
{
#if TC_PIV_NEEDS_CARD_CRL_TARGETS
  if (include_retired > 1)
    return TC_FFI_ARGUMENT;
  TC_bytes writes[FFI_VALIDATION_WRITES] = {
      {output.data, output.capacity}, {0}, {0}, ffi_counter(work), {0}};
  const int32_t status = inventory_inputs(application, profile, responses, data, count, scratch,
                                          writes, layout, capacity);
  if (status != TC_FFI_OK)
    return status;
  inventory_storage* storage = scratch.data;
  TC_PIV_inventory inventory = {0};
  TC_result result = inventory_read(&inventory, storage->objects, application,
                                    ffi_card_profile(profile), responses, data, count);
  TC_X509_crl_target* targets = storage->operation.crl.targets;
  size_t found = 0;
  if (result == TC_PIV_OK) {
    const TC_TLV_limits bounds = ffi_limits(limits);
    TC_PIV_crl_target_workspace* workspace = &storage->operation.crl.workspace;
    workspace->certificates = (TC_buffer){storage->certificates, sizeof storage->certificates};
    workspace->parsing = (TC_X509_workspace){{storage->operation.crl.frames, TC_FFI_FRAME_COUNT},
                                             storage->operation.crl.oids,
                                             FFI_CERTIFICATE_MAX_OIDS};
    workspace->include_retired = (uint8_t)include_retired;
    result = TC_PIV_card_crl_targets(&inventory, &bounds, workspace, work, targets,
                                     TC_FFI_PIV_TARGETS_MAX, &found);
  }
  if (result == TC_PIV_OK && capacity < 2 + 4 * found)
    result = TC_PIV_LIMIT;
  size_t remaining = output.capacity;
  for (size_t i = 0; result == TC_PIV_OK && i < found; ++i) {
    if (targets[i].issuer.length > remaining ||
        targets[i].serial.length > remaining - targets[i].issuer.length)
      result = TC_PIV_LIMIT;
    else
      remaining -= targets[i].issuer.length + targets[i].serial.length;
  }
  if (result == TC_PIV_OK) {
    layout[0] = found;
    layout[1] = *work;
    size_t offset = 0;
    for (size_t i = 0; i < found; ++i) {
      const TC_bytes fields[] = {targets[i].serial, targets[i].issuer};
      for (size_t j = 0; j < 2; ++j) {
        const size_t index = 2 + 4 * i + 2 * j;
        layout[index] = offset;
        layout[index + 1] = fields[j].length;
        memcpy((uint8_t*)output.data + offset, fields[j].data, fields[j].length);
        offset += fields[j].length;
      }
    }
  }
  TC_PIV_inventory_clear(&inventory);
  TC_secure_zero(storage, sizeof *storage);
  return ffi_result(result);
#else
  (void)application;
  (void)profile;
  (void)include_retired;
  (void)responses;
  (void)data;
  (void)count;
  (void)limits;
  (void)work;
  (void)scratch;
  (void)output;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_inventory_read(const TC_FFI_workspace* job, uint32_t flags,
                                              size_t max_object_bytes, size_t* work,
                                              TC_FFI_workspace pool, size_t* layout,
                                              size_t capacity)
{
#if TC_PIV_NEEDS_INVENTORY && TC_ENABLE_PIV_COMMAND && TC_PIV_COMMAND_NEEDS_LINK
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link)
    return ffi_piv_link_missing(job);
  if (!work || !layout || !pool.capacity || capacity > SIZE_MAX / sizeof *layout ||
      (flags & ~(uint32_t)TC_PIV_INVENTORY_PAIRING_CODE))
    return TC_FFI_ARGUMENT;
  const TC_bytes writes[] = {{pool.data, pool.capacity},
                             {(const uint8_t*)layout, capacity * sizeof *layout},
                             ffi_counter(work)};
  if (!tc_internal_writes_disjoint(writes, 3, NULL, 0) ||
      !ffi_workspace_disjoint(job, work, sizeof *work) ||
      !ffi_workspace_disjoint(job, pool.data, pool.capacity) ||
      !ffi_workspace_disjoint(job, layout, capacity * sizeof *layout))
    return TC_FFI_ARGUMENT;
  if (capacity < 3 + TC_FFI_PIV_INVENTORY_MAX * TC_FFI_PIV_OBJECT_FIELDS)
    return TC_FFI_LIMIT;
  TC_PIV_object objects[TC_FFI_PIV_INVENTORY_MAX];
  TC_PIV_inventory inventory = {.objects = objects, .capacity = TC_FFI_PIV_INVENTORY_MAX};
  const TC_PIV_inventory_plan plan = {(unsigned)flags, max_object_bytes};
  const TC_result result = TC_PIV_inventory_read(link, &plan, ffi_buffer(pool), work, &inventory);
  if (result == TC_PIV_OK) {
    layout[0] = inventory.count;
    layout[1] = *work;
    layout[2] = inventory.pool_used;
    for (size_t i = 0; i < inventory.count; ++i) {
      const TC_PIV_object* object = &objects[i];
      size_t* row = layout + 3 + TC_FFI_PIV_OBJECT_FIELDS * i;
      row[0] = object->info.container;
      row[1] = object->state;
      row[2] = object->status;
      row[3] = object->secured;
      const TC_bytes fields[] = {object->encoded, object->value};
      ffi_fields(pool.data, fields, 2, row + 4);
    }
    /* Ownership of the captured bytes passes to the caller until its views expire. */
    inventory.pool = NULL;
    inventory.pool_used = 0;
  }
  TC_PIV_inventory_clear(&inventory);
  return ffi_result(result);
#else
  (void)job;
  (void)flags;
  (void)max_object_bytes;
  (void)work;
  (void)pool;
  (void)layout;
  (void)capacity;
  return TC_FFI_UNSUPPORTED;
#endif
}

#if TC_ENABLE_PIV_CARD_CHECK && TC_ENABLE_PIV_KEY_PROOF && TC_PIV_COMMAND_NEEDS_LINK
#include "piv_proof_internal.h"
#endif

int32_t TC_FFI_CALL TC_FFI_piv_inventory_prove_evidence(
    const TC_FFI_workspace* job, const uint32_t* policy, uint32_t keys,
    const TC_FFI_entropy* entropy, uint32_t* proof_work, uint32_t piv_legacy,
    const uint16_t* requirements, size_t required, uint32_t signing_certificate,
    const TC_FFI_trust* trust, size_t* work, const TC_FFI_workspace* validation,
    TC_FFI_workspace scratch, size_t* layout, size_t capacity,
    const TC_FFI_piv_card_evidence* evidence)
{
#if TC_ENABLE_PIV_CARD_CHECK && TC_ENABLE_PIV_KEY_PROOF && TC_PIV_COMMAND_NEEDS_LINK
  const uint32_t known = TC_PIV_CARD_PROVE_DIGITAL_SIGNATURE |
                         TC_PIV_CARD_PROVE_PIV_AUTHENTICATION |
                         TC_PIV_CARD_PROVE_CARD_AUTHENTICATION;
  /* A gated rule outranks the link state. */
  if (ffi_certificate_rule_gated(signing_certificate))
    return TC_FFI_UNSUPPORTED;
  TC_PIV_link* link = ffi_piv_link(job);
  if (!link)
    return ffi_piv_link_missing(job);
  if (!policy || !trust || !work || !proof_work || !validation || !entropy || !entropy->fill ||
      !layout || capacity > SIZE_MAX / sizeof *layout || piv_legacy > 1 || !keys ||
      (keys & ~known) || signing_certificate > TC_FFI_CMS_SIGNING_CERTIFICATE_UNCHECKED ||
      !ffi_workspace_valid(&scratch, TC_FFI_piv_inventory_alignment()))
    return TC_FFI_ARGUMENT;
  if (required > TC_FFI_PIV_REQUIREMENTS_MAX || scratch.capacity <= sizeof(inventory_storage) ||
      capacity < 3 + required + TC_FFI_PIV_REQUIREMENTS_MAX * TC_FFI_PIV_CHECK_FIELDS)
    return TC_FFI_LIMIT;
  TC_bytes writes[FFI_VALIDATION_WRITES] = {{validation->data, validation->capacity},
                                            {scratch.data, scratch.capacity},
                                            {(const uint8_t*)layout, capacity * sizeof *layout},
                                            ffi_counter(work),
                                            {(const uint8_t*)proof_work, sizeof *proof_work}};
  const TC_bytes reads[] = {{(const uint8_t*)policy, 9 * sizeof *policy},
                            {(const uint8_t*)entropy, sizeof *entropy},
                            {(const uint8_t*)requirements, required * 3 * sizeof *requirements}};
  if (!tc_internal_writes_disjoint(writes, FFI_VALIDATION_WRITES, reads, 3))
    return TC_FFI_ARGUMENT;
  for (size_t i = 0; i < FFI_VALIDATION_WRITES; ++i)
    if (!ffi_workspace_disjoint(job, writes[i].data, writes[i].length))
      return TC_FFI_ARGUMENT;
  for (size_t i = 0; i < 3; ++i)
    if (!ffi_workspace_disjoint(job, reads[i].data, reads[i].length))
      return TC_FFI_ARGUMENT;
  if (!requirements_valid(requirements, required))
    return TC_FFI_ARGUMENT;
  TC_PIV_key_policy selected;
  if (!ffi_piv_key_policy(policy, &selected) || policy[0] != trust->year ||
      policy[1] != trust->month || policy[2] != trust->day || policy[3] != trust->hour ||
      policy[4] != trust->minute || policy[5] != trust->second ||
      (link->application == TC_PIV_APPLICATION_TWIC &&
       keys != TC_PIV_CARD_PROVE_CARD_AUTHENTICATION))
    return TC_FFI_ARGUMENT;
  int32_t status = evidence_inputs(evidence, writes, job, reads, NULL, 0);
  if (status != TC_FFI_OK)
    return status;
  check_evidence checked = {0};
  const TC_FFI_bytes fields = {reads[0].data, reads[0].length};
  status = evidence_contexts(&checked, evidence, fields, trust, validation, writes, job,
                             signing_certificate, work);
  if (status != TC_FFI_OK) {
    evidence_clear(&checked, evidence, validation);
    return status;
  }
  inventory_storage* storage = scratch.data;
  const TC_buffer pool = {(uint8_t*)(storage + 1), scratch.capacity - sizeof *storage};
  TC_PIV_inventory inventory = {.objects = storage->objects, .capacity = TC_FFI_PIV_INVENTORY_MAX};
  TC_result result = TC_PIV_inventory_read(link, NULL, pool, work, &inventory);
  if (result == TC_PIV_OK)
    result = plain_copies_read(&checked.plain, storage, evidence, inventory.link.application,
                               selected.profile);
  if (result == TC_PIV_OK) {
    /* A secured link checks the card CVC that established its session. */
    TC_bytes card_cvc = {0};
#if TC_ENABLE_PIV_SM_APDU
    card_cvc = ffi_piv_link_peer(job)->certificate;
#endif
    result = check_inventory(storage, &inventory, link, card_cvc, selected.profile, piv_legacy,
                             &checked, work);
  }
  ffi_random source = {*entropy, 0};
  if (result == TC_PIV_OK) {
    const TC_PIV_card_proof_request request = {
        (unsigned)keys, selected, {ffi_entropy_fill, &source}, &checked.card->options->signatures};
    TC_work_budget budget = {*proof_work};
    TC_PIV_key_proof_workspace proof;
    TC_PIV_card_report* report = &storage->operation.check.report;
    result = TC_PIV_card_prove_keys(link, &request, &proof, &budget, report);
    *proof_work = budget.remaining;
    if (result == TC_PIV_OK)
      result = write_report(storage, *work, requirements, required, layout, capacity);
    if (result == TC_PIV_OK) {
      const TC_PIV_check_requirement all_keys = {TC_PIV_CHECK_KEY_PROOF, 0, 0};
      layout[0] &= (size_t)TC_PIV_card_report_accepts(report, &all_keys, 1);
    }
  }
  TC_PIV_inventory_clear(&inventory);
  TC_secure_zero(storage, sizeof *storage);
  evidence_clear(&checked, evidence, validation);
  return ffi_random_status(&source, ffi_result(result));
#else
  (void)job;
  (void)policy;
  (void)keys;
  (void)entropy;
  (void)proof_work;
  (void)piv_legacy;
  (void)requirements;
  (void)required;
  (void)signing_certificate;
  (void)trust;
  (void)work;
  (void)validation;
  (void)scratch;
  (void)layout;
  (void)capacity;
  (void)evidence;
  return TC_FFI_UNSUPPORTED;
#endif
}

int32_t TC_FFI_CALL TC_FFI_piv_inventory_prove(
    const TC_FFI_workspace* job, const uint32_t* policy, uint32_t keys,
    const TC_FFI_entropy* entropy, uint32_t* proof_work, uint32_t piv_legacy,
    const uint16_t* requirements, size_t required, uint32_t signing_certificate,
    const TC_FFI_trust* trust, size_t* work, const TC_FFI_workspace* validation,
    TC_FFI_workspace scratch, size_t* layout, size_t capacity)
{
  return TC_FFI_piv_inventory_prove_evidence(job, policy, keys, entropy, proof_work, piv_legacy,
                                             requirements, required, signing_certificate, trust,
                                             work, validation, scratch, layout, capacity, NULL);
}
