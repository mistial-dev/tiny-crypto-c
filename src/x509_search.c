/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <tiny_crypto/x509_path.h>
#include "tlv_internal.h"
#if TC_X509_NEEDS_PATH_SEARCH
#include "pki_internal.h"
#include "pki_names_internal.h"
#include "x509_path_internal.h"
#include "x509_strength_internal.h"
#include "x509_signature_internal.h"
#include "pki_status_internal.h"
#include "pki_storage_internal.h"
#include "pki_source_internal.h"

typedef struct {
  const TC_X509_store_source* source;
  const TC_X509_path_options* options;
  const TC_X509_path_workspace* validation;
  size_t* work;
  size_t initial_work;
  TC_X509_path_status failure;
  /* The caller's provider behind the key and hash strength rules. */
  const TC_X509_signature_provider* signatures;
  /* Certificates per path in this round, and whether a longer path exists. */
  size_t bound;
  uint8_t deeper;
} path_search;

static TC_TLV_result search_read(const path_search* search, TC_bytes encoded,
                                 TC_X509_certificate* certificate)
{
  const TC_X509_path_workspace* workspace = search->validation;
  TC_X509_workspace parser = {workspace->frames, workspace->oids, workspace->oid_capacity};
  if (tc_pki_work_charge(search->work, encoded.length) != TC_TLV_OK)
    return TC_TLV_LIMIT;
  return tc_x509_read(encoded, &search->options->parsing, &parser, certificate);
}

/* Read only the fixed TBSCertificate prefix up to the subject and its key, so
 * name matching can skip a full parse. Any framing error falls back to
 * tc_x509_read, which owns error status. */
static TC_TLV_result search_subject(TC_bytes encoded, const TC_TLV_limits* limits,
                                    TC_bytes* subject, TC_bytes* spki)
{
  TC_TLV_element element;
  TC_TLV_reader outer, tbs;
  TC_TLV_result result;
  if (limits->max_depth < 3 || limits->max_elements < 9)
    return TC_TLV_LIMIT;
  result = tc_tlv_read_definite(encoded, TC_TLV_DER, limits, &element);
  if (result != TC_TLV_OK)
    return result;
  if (!tc_tlv_tag_is(&element, TC_ASN1_SEQUENCE) || element.encoded.length != encoded.length)
    return TC_TLV_INVALID;
  if ((result = tc_tlv_reader_init(&outer, element.value, TC_TLV_DER, limits)) != TC_TLV_OK ||
      (result = tc_pki_field(&outer, TC_ASN1_SEQUENCE, &element)) != TC_TLV_OK ||
      (result = tc_tlv_reader_init(&tbs, element.value, TC_TLV_DER, limits)) != TC_TLV_OK ||
      (result = tc_tlv_next(&tbs, &element)) != TC_TLV_OK)
    return result;
  /* Skip the optional version, then serialNumber. */
  if (tc_tlv_tag_is(&element, 0xa0) && (result = tc_tlv_next(&tbs, &element)) != TC_TLV_OK)
    return result;
  if (!tc_tlv_tag_is(&element, 2))
    return TC_TLV_INVALID;
  /* signature, issuer, validity, subject. */
  for (unsigned field = 0; field < 4; ++field)
    if ((result = tc_pki_field(&tbs, TC_ASN1_SEQUENCE, &element)) != TC_TLV_OK)
      return result;
  *subject = element.encoded;
  if ((result = tc_pki_field(&tbs, TC_ASN1_SEQUENCE, &element)) != TC_TLV_OK)
    return result;
  *spki = element.encoded;
  return TC_TLV_OK;
}

/* Map a caller-supplied source's result. A source must not add work, and
 * its failures are errors: they say nothing about the certificates. */
static TC_X509_path_status source_status(TC_TLV_result status, size_t before, size_t* work)
{
  if (*work > before) {
    *work = 0;
    return TC_X509_PATH_ERROR;
  }
  if (status == TC_TLV_OK)
    return TC_X509_PATH_VALID;
  if (status == TC_TLV_LIMIT)
    return TC_X509_PATH_LIMIT;
  if (status == TC_TLV_UNSUPPORTED)
    return TC_X509_PATH_UNSUPPORTED;
  return TC_X509_PATH_ERROR;
}

/* A rejected branch leaves the search open. Record any incomplete
 * evaluation in case every other branch also fails. */
static TC_X509_path_status search_reject(path_search* search, TC_TLV_result result)
{
  if (result == TC_TLV_ARGUMENT)
    return TC_X509_PATH_ERROR;
  tc_x509_path_remember(tc_x509_path_status(result), &search->failure);
  return TC_X509_PATH_INVALID;
}

static TC_X509_path_status search_match(path_search* search, TC_bytes issuer, TC_bytes subject)
{
  int equal;
  TC_TLV_result result = tc_x509_name_equal(issuer, subject, &search->options->parsing,
                                            &search->validation->names, search->work, &equal);
  if (result != TC_TLV_OK)
    return search_reject(search, result);
  return equal ? TC_X509_PATH_VALID : TC_X509_PATH_INVALID;
}

static TC_X509_path_status search_try_anchor(path_search* search, TC_X509_search_frame* frame,
                                             TC_bytes* path, size_t depth,
                                             TC_X509_search_report* out)
{
  const TC_X509_store_source* source = search->source;
  const size_t anchor = frame->anchor++;
  const size_t before = *search->work;
  TC_X509_store_anchor trust = {0};
  TC_TLV_result result = source->anchor(source->context, anchor, search->work, &trust);
  TC_X509_path_status status = source_status(result, before, search->work);
  if (status != TC_X509_PATH_VALID)
    return status;
  /* TrustAnchorInfo without certPath is unusable for X.509. A usable
   * record without a name indicates a source failure. */
  if (trust.x509_unusable)
    return TC_X509_PATH_INVALID;
  if (!trust.trust.name.data || !trust.trust.name.length)
    return TC_X509_PATH_ERROR;
  status = search_match(search, frame->issuer, trust.trust.name);
  if (status != TC_X509_PATH_VALID)
    return status;
  TC_X509_search_report found;
  status = tc_x509_path_validate_anchor(path, depth, &trust, search->options, search->validation, 1,
                                        search->work, &found.validation);
  if (status == TC_X509_PATH_ERROR)
    return status;
  if (status != TC_X509_PATH_VALID) {
    tc_x509_path_remember(status, &search->failure);
    return TC_X509_PATH_INVALID;
  }
  found.path = path;
  found.count = depth;
  found.anchor_index = anchor;
  found.validation.work_used = search->initial_work - *search->work;
  *out = found;
  return TC_X509_PATH_VALID;
}

/* Reject a candidate that would form a loop. RFC 4158 section 5.2 has a
 * subject name and key pair appear once in a path, because cutting the part
 * between two of them leaves a shorter path. Renewed cross-certificates
 * otherwise multiply the paths to try. The target may share its name and key
 * with an issuer, as a cross-certificate does, so only a copy of it is a loop.
 * path[depth - 1] is the target. */
static TC_X509_path_status search_check_loop(path_search* search,
                                             const TC_X509_certificate* candidate,
                                             const TC_bytes* path, size_t depth)
{
  for (size_t i = 0; i < depth; ++i) {
    TC_bytes compared = candidate->encoded, held = path[i], subject = {NULL, 0}, spki;
    if (i + 1 < depth &&
        search_subject(path[i], &search->options->parsing, &subject, &spki) == TC_TLV_OK) {
      compared = candidate->spki;
      held = spki;
    }
    if (tc_pki_work_charge(search->work, 1) != TC_TLV_OK)
      return TC_X509_PATH_LIMIT;
    if (compared.length != held.length)
      continue;
    if (tc_pki_work_charge(search->work, held.length) != TC_TLV_OK)
      return TC_X509_PATH_LIMIT;
    if (!tc_pki_equal(compared, held))
      continue;
    if (!subject.data)
      return TC_X509_PATH_INVALID;
    const TC_X509_path_status same = search_match(search, candidate->subject, subject);
    if (same != TC_X509_PATH_INVALID)
      return same == TC_X509_PATH_VALID ? TC_X509_PATH_INVALID : same;
  }
  return TC_X509_PATH_VALID;
}

/* Verify the certificate below with a candidate's key before going deeper.
 * A certificate that only shares the issuer's name then costs one signature
 * check, where following it would multiply the paths to try (issue #120).
 * Final validation skips the signatures checked here. frame->verified keeps
 * the last candidate that passed, so the next round skips it too. */
static TC_X509_path_status search_check_signature(path_search* search, TC_bytes encoded,
                                                  const TC_X509_public_key* key)
{
  /* Validation refills this entry, and it needs one for the target anyway. */
  TC_X509_certificate* below = search->validation->certificates;
  if (!below || !search->validation->certificate_capacity)
    return search_reject(search, TC_TLV_LIMIT);
  TC_TLV_result result = search_read(search, encoded, below);
  if (result == TC_TLV_OK)
    result = tc_pki_signature_status(
        tc_x509_signature_verify(below, key, search->signatures, search->work));
  return result == TC_TLV_OK ? TC_X509_PATH_VALID : search_reject(search, result);
}

static size_t search_path_bytes(const TC_bytes* path, size_t depth)
{
  size_t bytes = 0;
  while (depth--)
    bytes += path[depth].length; /* At most max_input, checked on each addition. */
  return bytes;
}

static TC_X509_path_status search_try_candidate(path_search* search, TC_X509_search_frame* frame,
                                                TC_bytes* path, size_t depth, size_t capacity)
{
  const TC_X509_store_source* source = search->source;
  const size_t before = *search->work;
  TC_bytes candidate = {NULL, 0};
  TC_TLV_result result =
      source->candidate(source->context, frame->candidate++, search->work, &candidate);
  TC_X509_path_status status = source_status(result, before, search->work);
  if (status != TC_X509_PATH_VALID)
    return status;
  if (!candidate.data || !candidate.length)
    return TC_X509_PATH_ERROR;
  TC_bytes subject, spki;
  const int have_subject =
      search_subject(candidate, &search->options->parsing, &subject, &spki) == TC_TLV_OK;
  if (have_subject) {
    status = search_match(search, frame->issuer, subject);
    if (status != TC_X509_PATH_VALID)
      return status;
  }
  if (depth == search->bound && depth < capacity) {
    search->deeper = 1; /* The next round reads and verifies this candidate. */
    return TC_X509_PATH_INVALID;
  }
  TC_X509_certificate certificate;
  result = search_read(search, candidate, &certificate);
  if (result != TC_TLV_OK)
    return search_reject(search, result);
  if (!have_subject) {
    status = search_match(search, frame->issuer, certificate.subject);
    if (status != TC_X509_PATH_VALID)
      return status;
  }
  status = search_check_loop(search, &certificate, path, depth);
  const int verified = frame->verified == frame->candidate; /* Both count from 1 here. */
  if (status == TC_X509_PATH_VALID && !verified)
    status = search_check_signature(search, path[0], &certificate.public_key);
  if (status != TC_X509_PATH_VALID)
    return status;
  if (depth == capacity ||
      candidate.length > search->options->max_input - search_path_bytes(path, depth))
    return search_reject(search, TC_TLV_LIMIT);
  frame->verified = frame->candidate;
  /* The path grows toward the start of its array, frames toward the end. The
   * next frame keeps its verified candidate while the path below is the same. */
  path[-1] = candidate;
  frame[1] = (TC_X509_search_frame){0, 0, verified ? frame[1].verified : 0, certificate.issuer};
  return TC_X509_PATH_VALID;
}

/* Try every path of search->bound certificates, target included. INVALID when
 * none is valid. */
static TC_X509_path_status search_round(path_search* search,
                                        const TC_X509_search_workspace* storage, size_t capacity,
                                        TC_X509_search_report* out)
{
  const TC_X509_store_source* source = search->source;
  size_t depth = 1;
  while (depth) {
    TC_X509_search_frame* frame = &storage->frames[depth - 1];
    TC_bytes* path = storage->path + capacity - depth;
    TC_X509_path_status status = TC_X509_PATH_INVALID;
    if (tc_pki_work_charge(search->work, 1) != TC_TLV_OK)
      return TC_X509_PATH_LIMIT;
    if (depth == search->bound && frame->anchor < source->anchor_count) {
      status = search_try_anchor(search, frame, path, depth, out);
      if (status == TC_X509_PATH_VALID)
        return status;
    } else if (frame->candidate < source->candidate_count &&
               !(depth == search->bound && search->deeper)) {
      status = search_try_candidate(search, frame, path, depth, capacity);
      if (status == TC_X509_PATH_VALID)
        ++depth;
    } else {
      --depth;
    }
    if (status != TC_X509_PATH_VALID && status != TC_X509_PATH_INVALID)
      return status;
  }
  return TC_X509_PATH_INVALID;
}

TC_X509_path_status tc_x509_path_search_source(TC_bytes target, const TC_X509_store_source* source,
                                               const TC_X509_path_options* options,
                                               const TC_X509_path_workspace* validation,
                                               const TC_X509_search_workspace* search, size_t* work,
                                               TC_X509_search_report* out)
{
  if (!source || !options || !validation || !search || !work || !out ||
      (source->candidate_count && !source->candidate) ||
      (source->anchor_count && !source->anchor) ||
      (search->capacity && (!search->path || !search->frames)))
    return TC_X509_PATH_ERROR;
  const size_t capacity =
      search->capacity < options->max_certificates ? search->capacity : options->max_certificates;
  if (!capacity)
    return TC_X509_PATH_LIMIT;
  if (!source->anchor_count)
    return TC_X509_PATH_INVALID;
  if (target.length > options->max_input)
    return TC_X509_PATH_LIMIT;
  tc_x509_strength_guard guard;
  path_search context = {source,
                         options,
                         validation,
                         work,
                         *work,
                         TC_X509_PATH_INVALID,
                         tc_x509_strength_guard_bind(&guard, &options->signatures, options->flags),
                         0,
                         1};
  {
    TC_X509_certificate certificate;
    TC_TLV_result parsed = search_read(&context, target, &certificate);
    if (parsed != TC_TLV_OK)
      return tc_x509_path_status(parsed);
    search->path[capacity - 1] = target;
    search->frames[0] = (TC_X509_search_frame){0, 0, target.length, certificate.issuer};
  }
  /* Shorter paths first. Anyone can certify a CA's public key again, and the
   * certificates above such a copy multiply the longer paths (issue #120). */
  while (context.deeper && context.bound < capacity) {
    TC_X509_path_status status;
    ++context.bound;
    context.deeper = 0;
    search->frames[0].anchor = search->frames[0].candidate = 0;
    status = search_round(&context, search, capacity, out);
    if (status != TC_X509_PATH_INVALID)
      return status;
  }
  return context.failure;
}

enum {
  SEARCH_PATH_WRITE = TC_X509_PATH_STORAGE_COUNT,
  SEARCH_FRAMES_WRITE,
  SEARCH_RESULT_WRITE,
  SEARCH_WORK_WRITE,
  SEARCH_WRITE_COUNT
};
TC_X509_path_status tc_x509_path_build_work(TC_bytes target, const TC_X509_store_source* source,
                                            const TC_X509_path_options* options,
                                            const TC_X509_path_workspace* validation,
                                            const TC_X509_search_workspace* search, size_t* work,
                                            TC_X509_search_report* out)
{
  TC_bytes writes[SEARCH_WRITE_COUNT];
  tc_pki_source_guard checked = {source, writes, SEARCH_WRITE_COUNT};
  TC_X509_store_source guarded;
  TC_TLV_result result;
  size_t initial_work;
  if (!source || !options || !validation || !search || !work || !out ||
      (options->flags & ~(unsigned)TC_X509_PATH_SUPPORTED_FLAGS) ||
      (source->candidate_count && !source->candidate) || (source->anchor_count && !source->anchor))
    return TC_X509_PATH_ERROR;
  initial_work = *work;
  {
    tc_pki_storage_plan plan;
    /* Preflight uses private bookkeeping: work may itself alias an input. */
    tc_pki_storage_plan_begin(&plan, writes, SEARCH_WRITE_COUNT, *work);
    tc_x509_path_storage_plan(&plan, validation);
    TC_PKI_PLAN_WRITE(&plan, search->path, search->capacity);
    TC_PKI_PLAN_WRITE(&plan, search->frames, search->capacity);
    TC_PKI_PLAN_WRITE(&plan, out, 1);
    TC_PKI_PLAN_WRITE(&plan, work, 1);
    tc_pki_storage_plan_seal(&plan);
    TC_PKI_PLAN_INPUT(&plan, source, 1);
    TC_PKI_PLAN_INPUT(&plan, options, 1);
    TC_PKI_PLAN_INPUT(&plan, validation, 1);
    TC_PKI_PLAN_INPUT(&plan, search, 1);
    tc_pki_storage_plan_input_span(&plan, target);
    tc_x509_path_options_plan_inputs(&plan, options);
    result = tc_pki_storage_plan_finish(&plan, work);
    if (result != TC_TLV_OK)
      return tc_x509_path_status(result);
  }
  guarded = tc_pki_source_guard_bind(&checked);
  {
    TC_X509_path_status status =
        tc_x509_path_search_source(target, &guarded, options, validation, search, work, out);
    if (status == TC_X509_PATH_VALID)
      out->validation.work_used = initial_work - *work;
    return status;
  }
}

#if TC_X509_EXPOSE_PATH_SEARCH
TC_X509_path_status TC_X509_path_build(TC_bytes target, const TC_X509_store_source* source,
                                       const TC_X509_path_options* options,
                                       const TC_X509_path_workspace* validation,
                                       const TC_X509_search_workspace* search,
                                       TC_X509_search_report* out)
{
  size_t work;
  if (!options)
    return TC_X509_PATH_ERROR;
  work = options->max_work;
  return tc_x509_path_build_work(target, source, options, validation, search, &work, out);
}
#endif

#endif
