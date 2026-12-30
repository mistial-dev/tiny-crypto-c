/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * CRL scope processing: candidate search, grouping records that share a
 * scope, signer checks and per-scope attempts. */
#include <tiny_crypto/x509.h>
#include "pki_internal.h"
#include "internal.h"
#include "x509_time_internal.h"
#include "der_internal.h"
#if TC_X509_NEEDS_CRL_RESOLVE
#include "x509_revocation_internal.h"
#include "x509_strength_internal.h"
#include "pki_storage_internal.h"
#include "pki_spans_internal.h"
#include "pki_status_internal.h"
#include "pki_identifier_internal.h"
#include "pki_extensions_internal.h"

TC_TLV_result tc_x509_crl_scope_run(const tc_x509_crl_candidate_source* candidates,
                                    const tc_x509_crl_scope_processing* processing,
                                    const tc_x509_crl_trust* trust,
                                    const tc_x509_crl_scope_selection* selection,
                                    const TC_bytes writes[CRL_SCOPE_WRITES], int* source_failed,
                                    TC_X509_search_report* out)
{
  const TC_bytes* points = selection->points;
  const TC_X509_path_options* options = trust->options;
  const tc_pki_tree_workspace* tree = trust->tree;
  const TC_X509_path_workspace* validation = trust->validation;
  const TC_X509_store_source* path_source = trust->source;
  TC_TLV_reader point_reader;
  tc_x509_crl_certificate_fields fields = {0};
  fields.limits = &options->parsing;
  fields.tree = tree;
  fields.ca = processing->query->certificate_ca;
  if (points)
    fields.points = *points;
  TC_TLV_result result = tc_x509_crl_points_init(
      &fields, selection->from_certificate ? processing->query->certificate : NULL,
      validation->oids, validation->oid_capacity, &point_reader);
  if (result != TC_TLV_OK)
    return result;
  tc_pki_source_status_guard path_guard = {{path_source, writes, CRL_SCOPE_WRITES}, source_failed};
  tc_pki_source_status_guard candidate_guard = {{candidates->external, writes, CRL_SCOPE_WRITES},
                                                source_failed};
  const TC_X509_store_source guarded_path = {
      &path_guard, path_source->candidate_count, path_source->anchor_count,
      tc_pki_source_status_candidate, tc_pki_source_status_anchor};
  TC_X509_store_source guarded_candidates;
  tc_x509_crl_candidate_source source = *candidates;
  if (candidates->external) {
    guarded_candidates = (TC_X509_store_source){
        &candidate_guard, candidates->external->candidate_count, candidates->external->anchor_count,
        tc_pki_source_status_candidate, tc_pki_source_status_anchor};
    source.external = &guarded_candidates;
  }
  tc_x509_crl_trust guarded_trust = *trust;
  guarded_trust.source = &guarded_path;
  const tc_x509_crl_searcher searcher = {&source, tc_x509_crl_source_search};
  return tc_x509_crl_scopes(&searcher, processing, &guarded_trust, &fields, &point_reader,
                            selection->all_scopes, source_failed, out);
}

TC_TLV_result tc_x509_crl_scope_prepare(const tc_x509_crl_operation_source* candidates,
                                        const tc_x509_crl_scope_processing* processing,
                                        const tc_x509_crl_trust* trust, const TC_bytes* points,
                                        const tc_x509_crl_extra_storage* extra,
                                        const tc_x509_crl_held_path* path,
                                        TC_X509_search_report* out,
                                        TC_bytes writes[CRL_SCOPE_WRITES])
{
  tc_pki_storage_plan plan;
  if (!candidates || !candidates->candidates.search ||
      (candidates->metadata_count && !candidates->metadata))
    return TC_TLV_ARGUMENT;
  tc_pki_storage_plan_begin(&plan, writes, CRL_SCOPE_WRITES, *trust->tree->work);
  tc_x509_crl_scope_plan_writes(&plan, processing, trust, out);
  tc_x509_crl_scope_plan_outputs(&plan, extra, path);
  tc_pki_storage_plan_seal(&plan);
  if (points) {
    TC_PKI_PLAN_INPUT(&plan, points, 1);
    tc_pki_storage_plan_input_span(&plan, *points);
  }
  tc_pki_storage_plan_input_spans(&plan, candidates->metadata, candidates->metadata_count);
  if (extra)
    tc_x509_crl_extra_plan_inputs(&plan, extra);
  if (path)
    tc_x509_crl_path_plan_inputs(&plan, path);
  tc_x509_crl_scope_plan_inputs(&plan, processing, trust);
  return tc_pki_storage_plan_finish(&plan, trust->tree->work);
}

TC_TLV_result tc_x509_crl_scope_execute(const tc_x509_crl_operation_source* candidates,
                                        const tc_x509_crl_scope_processing* processing,
                                        const tc_x509_crl_trust* trust,
                                        const tc_x509_crl_scope_selection* selection,
                                        TC_X509_search_report* out)
{
  if (!selection)
    return TC_TLV_ARGUMENT;
  const int all_scopes = selection->all_scopes;
  TC_TLV_result result = tc_x509_crl_scope_arguments(processing, trust, all_scopes, out);
  if (result != TC_TLV_OK)
    return result;
  TC_bytes writes[CRL_SCOPE_WRITES];
  const size_t initial_work = *trust->tree->work;
  result = tc_x509_crl_scope_prepare(candidates, processing, trust, selection->points, NULL, NULL,
                                     out, writes);
  if (result != TC_TLV_OK)
    return result;
  int source_failed = 0;
  result = tc_x509_crl_scope_run(&candidates->candidates, processing, trust, selection, writes,
                                 &source_failed, out);
  /* The only work_used write: it covers the preflight and every attempt. */
  if (result == TC_TLV_OK && !all_scopes)
    out->validation.work_used = initial_work - *trust->tree->work;
  return result;
}

TC_TLV_result tc_x509_crl_source_search(const void* candidates,
                                        const tc_x509_crl_signer_query* query,
                                        const tc_x509_crl_trust* trust, TC_X509_search_report* out,
                                        int* source_failed)
{
  const tc_x509_crl_candidate_source* source = candidates;
  if (!source || !source->search)
    return TC_TLV_ARGUMENT;
  return source->search(source->context, source->external, query, trust, out, source_failed);
}

TC_TLV_result tc_x509_crl_store_source_search(const void* candidates,
                                              const TC_X509_store_source* external,
                                              const tc_x509_crl_signer_query* query,
                                              const tc_x509_crl_trust* trust,
                                              TC_X509_search_report* out, int* source_failed)
{
  if (!candidates)
    return TC_TLV_ARGUMENT;
  tc_pki_store_candidates cursor = *(const tc_pki_store_candidates*)candidates;
  cursor.source = external;
  return tc_x509_crl_search_candidates(&cursor, tc_pki_store_candidate_next, query, trust, out,
                                       source_failed);
}

TC_TLV_result tc_x509_crl_filter_match(const void* context, const TC_X509_certificate* candidate,
                                       const TC_TLV_limits* limits,
                                       const tc_pki_tree_workspace* tree, int* matched)
{
  const tc_x509_crl_filter* filter = context;
  if (!filter)
    return TC_TLV_ARGUMENT;
  return tc_x509_crl_candidate_matches(filter->crl, filter->extensions, candidate, limits,
                                       filter->names, tree, matched);
}

typedef struct {
  const tc_x509_crl_trust* trust;
  const tc_x509_crl_signer_query* query;
} x509_crl_search_context;

static TC_TLV_result x509_crl_attempt_candidate(const void* context,
                                                const TC_X509_certificate* candidate,
                                                TC_X509_search_report* out)
{
  const x509_crl_search_context* search = context;
  return search->query->attempt(search->query->context, candidate, search->trust, out);
}

TC_TLV_result tc_x509_crl_search_candidates(void* cursor, tc_pki_candidate_next next,
                                            const tc_x509_crl_signer_query* query,
                                            const tc_x509_crl_trust* trust,
                                            TC_X509_search_report* out, int* source_failed)
{
  if (!query || !query->crl || !query->extensions || !query->attempt ||
      !tc_x509_crl_trust_valid(trust))
    return TC_TLV_ARGUMENT;
  const tc_x509_crl_filter filter = {query->crl, query->extensions, &trust->validation->names};
  const x509_crl_search_context search = {trust, query};
  const tc_pki_candidate_checks checks = {tc_x509_crl_filter_match, &filter,
                                          x509_crl_attempt_candidate, &search};
  return tc_pki_certificate_search(cursor, next, &checks, &trust->options->parsing, trust->tree,
                                   trust->validation, out, source_failed);
}

typedef struct {
  TC_TLV_reader* points;
  const tc_pki_distribution_point* issuer;
  const tc_pki_distribution_point* alternative;
  int issuer_pending;
  tc_pki_distribution_point point;
} crl_scope_points;

/* Start at the certificate's first distribution point. issuer is the point used
 * after the explicit ones. */
static void crl_scope_points_begin(crl_scope_points* cursor,
                                   const tc_x509_crl_certificate_fields* fields,
                                   const tc_pki_distribution_point* issuer, TC_TLV_reader* points)
{
  cursor->points = fields->points.length ? points : NULL;
  cursor->issuer = issuer;
  cursor->alternative = fields->alternative.name.encoded.length ? &fields->alternative : NULL;
  cursor->issuer_pending = 1;
}

/* RFC 5280 section 6.3.3. Once explicit points are exhausted, try the
 * issuer DN (a NULL point selects the default), then issuerAltName. */
static TC_TLV_result crl_scope_point_next(crl_scope_points* cursor,
                                          const tc_pki_tree_workspace* tree,
                                          tc_x509_crl_query* query)
{
  if (cursor->points) {
    TC_TLV_result result = tc_pki_distribution_point_next(cursor->points, tree, &cursor->point);
    if (result == TC_TLV_OK)
      query->point = &cursor->point;
    if (result != TC_TLV_END)
      return result;
    cursor->points = NULL;
  }
  if (cursor->issuer_pending) {
    query->point = cursor->issuer;
    cursor->issuer_pending = 0;
  } else if (cursor->alternative) {
    query->point = cursor->alternative;
    cursor->alternative = NULL;
  } else {
    return TC_TLV_END;
  }
  return TC_TLV_OK;
}

/* Match processing->reference against the current distribution point and write
 * to *reasons the reason codes the record covers for it.
 *
 * Returns OK for a usable record, and END when its issuer or scope excludes the
 * certificate. A record with a CRL profile error returns that error when its
 * scope covers the certificate and END otherwise, so an unrelated CRL has no
 * effect (issue #121). RFC 5280 section 5.2 forbids using such a CRL to
 * determine status. */
static TC_NOINLINE TC_TLV_result
crl_scope_candidate_for_record(const tc_x509_crl_scope_processing* processing,
                               const tc_x509_crl_trust* trust, uint16_t* reasons)
{
  TC_TLV_result result = tc_pki_work_charge(trust->tree->work, 1);
  if (result != TC_TLV_OK)
    return result;
  const TC_X509_crl_record* record = &processing->index->records[processing->reference];
  const TC_X509_crl_distribution* distribution =
      record->extensions.present & TC_X509_CRL_EXT_DISTRIBUTION ? &record->extensions.distribution
                                                                : NULL;
  const tc_x509_crl_query* query = processing->query;
  const tc_x509_crl_decode decode = {&trust->options->parsing, trust->tree,
                                     &trust->validation->names, NULL, 0};
  /* Defer freshness checks until a delta has been selected. */
  result = tc_x509_crl_scope_reasons(&record->crl, distribution, query->point,
                                     query->certificate->issuer, query->certificate_ca, &decode,
                                     reasons);
  if (result == TC_TLV_OK && record->policy != TC_TLV_OK)
    return *reasons ? record->policy : TC_TLV_END;
  return result;
}

static TC_TLV_result crl_scope_representative(const tc_x509_crl_scope_processing* processing,
                                              const tc_x509_crl_trust* trust)
{
  const size_t reference = processing->reference;
  if (processing->scopes)
    return processing->scopes[reference].representative == reference ? TC_TLV_OK : TC_TLV_END;
  for (size_t previous = 0; previous < reference; ++previous) {
    if (processing->index->records[previous].policy != TC_TLV_OK)
      continue;
    int same;
    TC_TLV_result result = tc_x509_crl_same_scope(processing, previous, trust, &same);
    if (result != TC_TLV_OK)
      return result;
    if (same)
      return TC_TLV_END;
  }
  return TC_TLV_OK;
}

static TC_TLV_result crl_scope_search_one(const tc_x509_crl_searcher* searcher,
                                          const tc_x509_crl_scope_processing* processing,
                                          const tc_x509_crl_trust* trust, int* source_failed,
                                          TC_X509_search_report* found)
{
  const TC_X509_crl_record* record = &processing->index->records[processing->reference];
  const tc_x509_crl_signer_query query = {&record->crl, &record->extensions,
                                          tc_x509_crl_scope_attempt, processing};
  return searcher->search(searcher->candidates, &query, trust, found, source_failed);
}

/* UNSUPPORTED outranks INVALID when several CRLs block a result. */
static void crl_scope_block(TC_TLV_result* blocked, TC_TLV_result result)
{
  if (*blocked != TC_TLV_UNSUPPORTED)
    *blocked = result;
}

/* Add one scope's proposal to the evidence, or record why it blocks a good
 * result. */
static TC_TLV_result crl_scope_add_group(const tc_x509_crl_proposal* group,
                                         TC_X509_crl_evidence* pending, TC_TLV_result* blocked)
{
  if (group->result != TC_TLV_OK) {
    crl_scope_block(blocked, group->result);
    return TC_TLV_OK;
  }
  pending->reasons |= group->evidence.reasons;
  return tc_x509_crl_match_prefer(&group->evidence.revocation, &pending->revocation);
}

TC_TLV_result tc_x509_crl_scopes(const tc_x509_crl_searcher* searcher,
                                 const tc_x509_crl_scope_processing* input,
                                 const tc_x509_crl_trust* trust,
                                 const tc_x509_crl_certificate_fields* fields,
                                 TC_TLV_reader* point_reader, int all_scopes, int* source_failed,
                                 TC_X509_search_report* out)
{
  if (!searcher || !searcher->search || !input || !fields || !point_reader || !source_failed ||
      !tc_x509_crl_index_arguments(input->index, input->query, trust, out))
    return TC_TLV_ARGUMENT;
  const TC_X509_crl_index* index = input->index;
  const size_t reference = input->reference;
  if (reference > index->count || (!all_scopes && reference == index->count))
    return TC_TLV_ARGUMENT;
  TC_X509_revocation_status status;
  TC_X509_crl_evidence* evidence = input->evidence;
  TC_TLV_result result = tc_x509_crl_evidence_status(evidence, &status);
  if (result != TC_TLV_OK)
    return result;
  if (status != TC_X509_REVOCATION_UNDETERMINED)
    return TC_TLV_END;
  tc_x509_crl_scope_processing processing = *input;
  const tc_x509_crl_query* query = input->query;
  tc_x509_crl_query current_query = *query;
  current_query.certificate_ca = fields->ca;
  crl_scope_points cursor;
  const TC_TLV_reader first_reader = *point_reader;
  TC_X509_crl_evidence pending = *evidence;
  /* A single reference publishes a path. Grouped searches keep only
   * the chosen evidence and reuse that storage for the next group. */
  union {
    TC_X509_search_report path;
    tc_x509_crl_proposal group;
  } found = {0};
  TC_TLV_result failure = TC_TLV_END;
  /* A covering CRL that no result can ignore: authenticated and conflicting or
   * unsupported, or with a CRL profile error. */
  TC_TLV_result blocked = TC_TLV_OK;
  /* The part of blocked that authenticated CRLs caused. */
  TC_TLV_result authenticated = TC_TLV_OK;
  int contributed = 0;
  processing.evidence = &pending;
  processing.query = &current_query;
  const size_t end = all_scopes ? index->count : reference + 1;
  /* Grouped searches visit every scope that applies, so a revocation in one
   * scope is found after others have covered every reason (issue #113). */
  for (size_t i = reference; i < end; ++i) {
    processing.reference = i;
    /* A record without an issuer name covers no certificate. */
    if (!index->records[i].crl.issuer.length)
      continue;
    if (all_scopes && index->records[i].policy == TC_TLV_OK) {
      result = crl_scope_representative(&processing, trust);
      if (result == TC_TLV_END)
        continue;
      if (result != TC_TLV_OK)
        return result;
    }
    crl_scope_points_begin(&cursor, fields, query->point, point_reader);
    *point_reader = first_reader;
    /* Reasons this scope's search has already reported. */
    uint16_t searched = 0;
    while (all_scopes || status == TC_X509_REVOCATION_UNDETERMINED) {
      result = crl_scope_point_next(&cursor, trust->tree, &current_query);
      if (result == TC_TLV_END)
        break;
      if (result != TC_TLV_OK)
        return result;
      uint16_t reasons = 0;
      result = crl_scope_candidate_for_record(&processing, trust, &reasons);
      if (result == TC_TLV_OK) {
        if (!(reasons & ~(all_scopes ? searched : pending.reasons)))
          continue;
        result =
            all_scopes
                ? tc_x509_crl_group(searcher, &processing, trust, source_failed, &found.group)
                : crl_scope_search_one(searcher, &processing, trust, source_failed, &found.path);
      }
      if (result != TC_TLV_OK) {
        if (!all_scopes || *source_failed || result == TC_TLV_ARGUMENT || result == TC_TLV_LIMIT)
          return result;
        if (index->records[i].policy != TC_TLV_OK) {
          if (result != TC_TLV_END)
            crl_scope_block(&blocked, result);
        } else if (result == TC_TLV_UNSUPPORTED || (result != TC_TLV_END && failure == TC_TLV_END))
          failure = result;
        continue;
      }
      searched |= reasons;
      if (all_scopes) {
        if (found.group.result != TC_TLV_OK)
          crl_scope_block(&authenticated, found.group.result);
        result = crl_scope_add_group(&found.group, &pending, &blocked);
        if (result != TC_TLV_OK)
          return result;
      }
      contributed = 1;
      result = tc_x509_crl_evidence_status(&pending, &status);
      if (result != TC_TLV_OK)
        return result;
    }
  }
  if (processing.authenticated_block)
    *processing.authenticated_block =
        status == TC_X509_REVOCATION_REVOKED ? TC_TLV_OK : authenticated;
  if (status != TC_X509_REVOCATION_REVOKED && blocked != TC_TLV_OK)
    return blocked;
  if (status == TC_X509_REVOCATION_UNDETERMINED && failure != TC_TLV_END)
    return failure;
  if (!contributed)
    return TC_TLV_END;
  *evidence = pending;
  if (!all_scopes)
    *out = found.path;
  return TC_TLV_OK;
}

TC_TLV_result tc_x509_crl_certificate_extension(void* context, const TC_X509_extension* extension)
{
  tc_x509_crl_certificate_fields* fields = context;
  TC_TLV_result result;
  switch (tc_pki_extension_id(extension)) {
  case TC_PKI_EXT_BASIC_CONSTRAINTS: {
    TC_X509_basic_constraints basic;
    result = tc_x509_basic_constraints_read(extension->value, fields->limits, &basic);
    if (result == TC_TLV_OK)
      fields->ca = basic.ca;
    return result;
  }
  case TC_PKI_EXT_CRL_DISTRIBUTION_POINTS:
    fields->points = extension->value;
    return TC_TLV_OK;
  case TC_PKI_EXT_ISSUER_ALT_NAME: {
    TC_bytes contents;
    result = tc_der_sequence(extension->value, &contents);
    if (result != TC_TLV_OK)
      return result;
    result = tc_pki_general_names_contents_check(contents, fields->limits, fields->tree);
    if (result != TC_TLV_OK)
      return result;
    /* fullName and issuerAltName carry the same GeneralNames contents. */
    fields->alternative.name = (TC_X509_distribution_name){extension->value, contents, 0};
    return TC_TLV_OK;
  }
  default:
    return TC_TLV_OK;
  }
}

/* Find the scope of records[at] among the representatives linked from cursor. */
static TC_TLV_result crl_scope_match(const TC_X509_crl_index* index, size_t at, size_t cursor,
                                     const TC_TLV_limits* limits, const tc_pki_tree_workspace* tree,
                                     const TC_X509_name_workspace* names,
                                     TC_X509_revocation_scope* slots)
{
  const TC_X509_crl_record* record = &index->records[at];
  for (; cursor != SIZE_MAX && slots[at].representative == SIZE_MAX; cursor = slots[cursor].next) {
    const TC_X509_crl_record* previous = &index->records[cursor];
    int same;
    if (tc_pki_work_charge(tree->work, 1) != TC_TLV_OK)
      return TC_TLV_LIMIT;
    const TC_TLV_result result =
        tc_x509_crl_scope_equal(&record->crl, &record->extensions, &previous->crl,
                                &previous->extensions, limits, tree, names, &same);
    if (result != TC_TLV_OK)
      return result;
    if (same)
      slots[at].representative = cursor;
  }
  return TC_TLV_OK;
}

/* Representatives are chained by hash bucket. An issuer without a hash could
 * match any bucket, so its representative goes on the unhashed chain, which
 * every record searches. A record without a hash searches every bucket. */
TC_TLV_result tc_x509_crl_scopes_index(const TC_X509_crl_index* index, const TC_TLV_limits* limits,
                                       const tc_pki_tree_workspace* tree,
                                       const TC_X509_name_workspace* names,
                                       TC_X509_revocation_scope* slots, size_t capacity)
{
  if (!index || (index->count && !index->records) || !limits || !tree || !tree->work || !names ||
      (capacity && !slots))
    return TC_TLV_ARGUMENT;
  if (capacity < index->count)
    return TC_TLV_LIMIT;
  if (tc_pki_work_charge(tree->work, index->count) != TC_TLV_OK)
    return TC_TLV_LIMIT;
  for (size_t i = 0; i < index->count; ++i)
    slots[i].head = SIZE_MAX;
  size_t unhashed = SIZE_MAX;
  for (size_t i = 0; i < index->count; ++i) {
    const TC_X509_crl_record* record = &index->records[i];
    slots[i].representative = SIZE_MAX;
    slots[i].next = SIZE_MAX;
    if (record->policy != TC_TLV_OK)
      continue;
    const TC_bytes distribution = record->extensions.distribution_encoded;
    if (distribution.length && !distribution.data)
      return TC_TLV_ARGUMENT;
    if (tc_pki_work_charge(tree->work, distribution.length) != TC_TLV_OK)
      return TC_TLV_LIMIT;
    uint32_t issuer_hash = 0;
    const TC_TLV_result hashed =
        tc_x509_name_hash(record->crl.issuer, limits, names, tree, &issuer_hash);
    if (hashed == TC_TLV_ARGUMENT)
      return hashed;
    size_t* chain = &unhashed;
    TC_TLV_result result = crl_scope_match(index, i, unhashed, limits, tree, names, slots);
    if (hashed == TC_TLV_OK) {
      /* Presence of the distribution point extension, then the issuer. */
      const uint8_t key[] = {!!(record->extensions.present & TC_X509_CRL_EXT_DISTRIBUTION),
                             (uint8_t)issuer_hash, (uint8_t)(issuer_hash >> 8),
                             (uint8_t)(issuer_hash >> 16), (uint8_t)(issuer_hash >> 24)};
      const uint32_t hash = tc_pki_fnv1a(tc_x509_crl_bytes_hash(distribution), key, sizeof key);
      chain = &slots[(size_t)hash % index->count].head;
      if (result == TC_TLV_OK)
        result = crl_scope_match(index, i, *chain, limits, tree, names, slots);
    } else {
      if (tc_pki_work_charge(tree->work, index->count) != TC_TLV_OK)
        return TC_TLV_LIMIT;
      for (size_t bucket = 0; bucket < index->count && result == TC_TLV_OK; ++bucket)
        result = crl_scope_match(index, i, slots[bucket].head, limits, tree, names, slots);
    }
    if (result != TC_TLV_OK)
      return result;
    if (slots[i].representative == SIZE_MAX) {
      slots[i].representative = i;
      slots[i].next = *chain;
      *chain = i;
    }
  }
  return TC_TLV_OK;
}

TC_TLV_result tc_x509_crl_same_scope(const tc_x509_crl_scope_processing* processing, size_t other,
                                     const tc_x509_crl_trust* trust, int* same)
{
  const TC_X509_crl_record* a = &processing->index->records[processing->reference];
  const TC_X509_crl_record* b = &processing->index->records[other];
  return tc_x509_crl_scope_equal(&a->crl, &a->extensions, &b->crl, &b->extensions,
                                 &trust->options->parsing, trust->tree, &trust->validation->names,
                                 same);
}

/* Combine the CRLs that share processing->reference's scope.
 *
 * Each signing key proposes the newest CRL it issued for the scope. RFC 5280
 * section 6.3.3 selects a CRL by issuer name alone, and section 5.2.3 numbers
 * the CRLs of one issuer. Neither relates the numbers of two keys that share a
 * name, as after a key change. Each key is therefore its own series and every
 * key's proposal counts (issue #113):
 * - a revocation from any key is reported, chosen among several by
 *   tc_x509_crl_match_prefer;
 * - otherwise a key whose CRLs conflict or cannot be processed, or a listed
 *   revocation whose signer still lacks its own status, blocks a good result;
 * - otherwise the scope is good.
 * An unauthenticated CRL never contributes. A CRL that cannot be ranked, such as
 * one without cRLNumber, is never read for entries. It blocks with UNSUPPORTED
 * here and across scopes, so a revocation listed there cannot pass as good.
 *
 * Returns OK with out written, out->result holding OK or the blocking
 * INVALID or UNSUPPORTED. UNSUPPORTED when a signer search could not rank a
 * CRL. */
TC_TLV_result tc_x509_crl_group(const tc_x509_crl_searcher* searcher,
                                const tc_x509_crl_scope_processing* processing,
                                const tc_x509_crl_trust* trust, int* source_failed,
                                tc_x509_crl_proposal* out)
{
  tc_x509_crl_proposal chosen = {0};
  TC_TLV_result failure = TC_TLV_END;
  TC_TLV_result blocked = TC_TLV_OK;
  int unranked = 0;
  for (size_t i = 0; i < processing->index->count; ++i) {
    TC_TLV_result result = tc_pki_work_charge(trust->tree->work, 1);
    if (result != TC_TLV_OK)
      return result;
    const TC_X509_crl_record* record = &processing->index->records[i];
    if (record->policy != TC_TLV_OK)
      continue;
    int same;
    if (processing->scopes)
      same = processing->scopes[i].representative ==
             processing->scopes[processing->reference].representative;
    else {
      result = tc_x509_crl_same_scope(processing, i, trust, &same);
      if (result != TC_TLV_OK)
        return result;
    }
    if (!same)
      continue;
    TC_X509_crl_evidence empty = {0};
    tc_x509_crl_proposal candidate = {0}, unresolved = {0};
    TC_X509_search_report path;
    tc_x509_crl_scope_processing attempt = *processing;
    attempt.reference = i;
    attempt.evidence = &empty;
    attempt.proposal = &candidate;
    attempt.unresolved = &unresolved;
    const tc_x509_crl_signer_query query = {&record->crl, &record->extensions,
                                            tc_x509_crl_scope_attempt, &attempt};
    result = searcher->search(searcher->candidates, &query, trust, &path, source_failed);
    if (*source_failed || result == TC_TLV_ARGUMENT || result == TC_TLV_LIMIT)
      return result;
    /* A signer whose own status is open: its CRL blocks when it lists the
     * certificate or cannot be processed. */
    if (unresolved.selected.base &&
        (!unresolved.pending_only || unresolved.evidence.revocation.found))
      crl_scope_block(&blocked, unresolved.result);
    if (result != TC_TLV_OK) {
      if (result == TC_TLV_UNSUPPORTED && !unresolved.selected.base)
        unranked = 1;
      if (result != TC_TLV_END && failure == TC_TLV_END)
        failure = result;
      continue;
    }
    if (candidate.result != TC_TLV_OK) {
      crl_scope_block(&blocked, candidate.result);
      continue;
    }
    chosen.selected = candidate.selected;
    chosen.evidence.reasons |= candidate.evidence.reasons;
    result = tc_x509_crl_match_prefer(&candidate.evidence.revocation, &chosen.evidence.revocation);
    if (result != TC_TLV_OK)
      return result;
  }
  if (!chosen.evidence.revocation.found) {
    if (blocked != TC_TLV_OK) {
      *out = (tc_x509_crl_proposal){0};
      out->result = blocked;
      return TC_TLV_OK;
    }
    /* Resolving an unranked candidate is required before a good result. */
    if (unranked)
      return TC_TLV_UNSUPPORTED;
    if (!chosen.selected.base)
      return failure;
  }
  chosen.result = TC_TLV_OK;
  *out = chosen;
  return TC_TLV_OK;
}

TC_TLV_result tc_x509_crl_scope_attempt(const void* context, const TC_X509_certificate* signer,
                                        const tc_x509_crl_trust* trust, TC_X509_search_report* out)
{
  const tc_x509_crl_scope_processing* processing = context;
  tc_x509_crl_signature_cache cache;
  /* CRL signatures meet the same strength rules as certificate signatures. */
  tc_x509_strength_guard guard;
  const TC_X509_signature_provider* signatures =
      tc_x509_strength_guard_bind(&guard, &trust->options->signatures, trust->options->flags);
  TC_X509_search_report found = {0};
  tc_x509_crl_signer_cache* saved = processing->signer_cache;
  int reuse = 0;
  if (saved && saved->valid && saved->signer.length == signer->encoded.length) {
    if (tc_pki_work_charge(trust->tree->work, signer->encoded.length) != TC_TLV_OK)
      return TC_TLV_LIMIT;
    reuse = tc_pki_equal(saved->signer, signer->encoded);
  }
  TC_TLV_result result;
  if (reuse) {
    cache = (tc_x509_crl_signature_cache){processing->index,
                                          signer,
                                          signatures,
                                          &trust->options->parsing,
                                          &trust->validation->names,
                                          processing->states,
                                          processing->capacity,
                                          processing->scopes};
    result = tc_x509_crl_signature_cached(&cache, processing->reference, trust->tree->work);
    if (result != TC_TLV_OK)
      return result;
    found = saved->result;
    found.validation.work_used = 0;
  } else {
    if (saved)
      saved->valid = 0;
    result = tc_x509_crl_signature_cache_init(
        processing->index, signer, signatures, &trust->options->parsing, &trust->validation->names,
        (TC_buffer){processing->states, processing->capacity}, trust->tree->work, &cache);
    if (result != TC_TLV_OK)
      return result;
    result = tc_x509_path_result_status(tc_x509_crl_signer_validate(
        &processing->index->records[processing->reference].crl, signer, trust, &found));
    if (result != TC_TLV_OK)
      return result;
    /* Signer validation already checked this signature with the cache's provider. */
    cache.states[processing->reference] = CRL_SIGNATURE_VALID;
    if (saved) {
      if (found.count > saved->path_capacity ||
          found.validation.policy_count > saved->policy_capacity)
        return TC_TLV_LIMIT;
      if (tc_pki_work_charge(trust->tree->work, found.count) != TC_TLV_OK ||
          tc_pki_work_charge(trust->tree->work, found.validation.policy_count) != TC_TLV_OK)
        return TC_TLV_LIMIT;
      if (found.count)
        memcpy(saved->path, found.path, found.count * sizeof *saved->path);
      if (found.validation.policy_count)
        memcpy(saved->policies, found.validation.policies,
               found.validation.policy_count * sizeof *saved->policies);
      found.path = saved->path;
      found.validation.policies = saved->policies;
      saved->result = found;
      saved->signer = signer->encoded;
      saved->valid = 1;
    }
  }
  cache.scopes = processing->scopes;
  TC_X509_crl_evidence pending = *processing->evidence;
  tc_x509_crl_selected selected = {0};
  const tc_x509_crl_scope_context scope = {
      &cache,      processing->delta_policy, processing->order_policy,       trust->time,
      trust->tree, trust->validation->oids,  trust->validation->oid_capacity};
  result = tc_x509_crl_scope_evaluate(&scope, processing->reference, processing->query, &pending,
                                      processing->proposal || processing->check ? &selected : NULL);
  if (result == TC_TLV_ARGUMENT || result == TC_TLV_LIMIT)
    return result;
  /* UNSUPPORTED without a selected CRL means the scope's CRLs cannot be ranked,
   * such as one without cRLNumber. The verdict counts only from a signer whose own
   * status holds, so check it against the reference CRL that led here. */
  if (!selected.base && result == TC_TLV_UNSUPPORTED) {
    const TC_X509_crl_record* record = &processing->index->records[processing->reference];
    selected.base = &record->crl;
    selected.base_info = &record->extensions;
  }
  if (processing->check) {
    const size_t before = *trust->tree->work;
    TC_X509_path_status checked = processing->check->verify(
        processing->check->context, &found, selected.base ? &selected : NULL, trust->tree->work);
    if (*trust->tree->work > before) {
      *trust->tree->work = 0;
      return TC_TLV_ARGUMENT;
    }
    TC_TLV_result check_result = tc_x509_path_result_status(checked);
    if (check_result == TC_TLV_UNSUPPORTED && processing->unresolved && selected.base &&
        result != TC_TLV_END) {
      /* Every signer that reaches this check signs the reference record, so
       * the proposals differ only in whether scope checks passed. */
      if (!processing->unresolved->selected.base || result != TC_TLV_OK)
        *processing->unresolved =
            (tc_x509_crl_proposal){selected, pending, TC_TLV_UNSUPPORTED, result == TC_TLV_OK};
    }
    if (check_result != TC_TLV_OK)
      return check_result;
  }
  if (processing->proposal && selected.base &&
      (result == TC_TLV_OK || result == TC_TLV_INVALID || result == TC_TLV_UNSUPPORTED)) {
    *processing->proposal = (tc_x509_crl_proposal){selected, pending, result, 0};
    *out = found;
    return TC_TLV_OK;
  }
  if (result != TC_TLV_OK)
    return result;
  *processing->evidence = pending;
  *out = found;
  return TC_TLV_OK;
}

TC_TLV_result tc_x509_crl_candidate_matches(const TC_X509_crl* crl,
                                            const TC_X509_crl_extensions* extensions,
                                            const TC_X509_certificate* candidate,
                                            const TC_TLV_limits* limits,
                                            const TC_X509_name_workspace* names,
                                            const tc_pki_tree_workspace* tree, int* matched)
{
  if (!crl || !extensions || !candidate || !limits || !names || !tree || !tree->work || !matched)
    return TC_TLV_ARGUMENT;
  int accepted;
  TC_TLV_result result =
      tc_x509_name_equal(crl->issuer, candidate->subject, limits, names, tree->work, &accepted);
  if (result != TC_TLV_OK)
    return result;
  if (accepted && (extensions->present & TC_X509_CRL_EXT_AUTHORITY)) {
    result =
        tc_pki_authority_matches(&extensions->authority, candidate, limits, tree, names, &accepted);
    if (result != TC_TLV_OK)
      return result;
  }
  if (accepted) {
    result = tc_x509_crl_signer_usage(candidate, limits, tree->work, &accepted);
    if (result != TC_TLV_OK)
      return result;
  }
  *matched = accepted;
  return TC_TLV_OK;
}
#endif
