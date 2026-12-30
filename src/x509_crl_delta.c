/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * CRL selection within one scope: signature cache, delta pairing, the
 * effective and latest CRL, and scope evaluation (RFC 5280 section 6.3). */
#include <tiny_crypto/x509.h>
#if TC_X509_NEEDS_CRL_RESOLVE
#include "x509_time_internal.h"
#include "x509_revocation_internal.h"
#include "pki_storage_internal.h"
#include "pki_spans_internal.h"
#include "pki_status_internal.h"
#include "pki_identifier_internal.h"
#include "pki_extensions_internal.h"

/* Probes of the compatibility cache before a pair is computed uncached. */
enum { CRL_DELTA_PROBES = 4 };

/* tc_x509_crl_delta_compatible for two indexed records, cached in the scope
 * slots. A compatibility answer depends on the two records and the parsing
 * limits, which stay fixed while one scope index is in use. compared_delta holds
 * the delta index plus one above the answer bit, and zero marks a free slot. A
 * miss, a full probe run or no slots computes the answer. Only completed
 * comparisons are stored. */
static TC_TLV_result x509_crl_delta_pair(const TC_X509_crl_index* index,
                                         TC_X509_revocation_scope* slots, size_t base, size_t delta,
                                         const tc_x509_crl_decode* decode, int* compatible)
{
  TC_X509_revocation_scope* slot = NULL;
  const size_t probes = index->count < CRL_DELTA_PROBES ? index->count : CRL_DELTA_PROBES;
  for (size_t probe = 0; slots && probe < probes; ++probe) {
    TC_X509_revocation_scope* at = &slots[(base + delta + probe) % index->count];
    if (at->compared_delta && (at->compared_base != base || at->compared_delta >> 1 != delta + 1))
      continue;
    if (at->compared_delta) {
      *compatible = (int)(at->compared_delta & 1u);
      return TC_TLV_OK;
    }
    slot = at;
    break;
  }
  const TC_X509_crl_record* complete = &index->records[base];
  const TC_X509_crl_record* partial = &index->records[delta];
  const TC_TLV_result result =
      tc_x509_crl_delta_compatible(&complete->crl, &complete->extensions, &partial->crl,
                                   &partial->extensions, decode, compatible);
  if (result == TC_TLV_OK && slot) {
    slot->compared_base = base;
    slot->compared_delta = (delta + 1) << 1 | (*compatible ? 1u : 0u);
  }
  return result;
}

/* tc_x509_crl_delta_next with the compatibility cache of slots, or NULL. */
static TC_TLV_result
x509_crl_delta_scan(const TC_X509_crl_index* index, TC_X509_revocation_scope* slots, size_t base,
                    size_t* cursor, const TC_TLV_limits* limits, const tc_pki_tree_workspace* tree,
                    const TC_X509_name_workspace* names, tc_x509_crl_selected* out)
{
  if (!index || !index->records || base >= index->count || !cursor || *cursor > index->count ||
      !limits || !tree || !tree->work || !names || !out)
    return TC_TLV_ARGUMENT;
  const TC_X509_crl_record* complete = &index->records[base];
  if (complete->policy != TC_TLV_OK)
    return complete->policy;
  if (complete->extensions.present & TC_X509_CRL_EXT_DELTA)
    return TC_TLV_ARGUMENT;
  for (size_t i = *cursor; i < index->count; ++i) {
    TC_TLV_result result = tc_pki_work_charge(tree->work, 1);
    if (result != TC_TLV_OK)
      return result;
    const TC_X509_crl_record* delta = &index->records[i];
    if (i == base || delta->policy != TC_TLV_OK ||
        !(delta->extensions.present & TC_X509_CRL_EXT_DELTA))
      continue;
    int compatible;
    result = x509_crl_delta_pair(index, slots, base, i,
                                 &(tc_x509_crl_decode){limits, tree, names, NULL, 0}, &compatible);
    if (result != TC_TLV_OK)
      return result;
    if (!compatible)
      continue;
    *out = (tc_x509_crl_selected){&complete->crl, &complete->extensions, &delta->crl,
                                  &delta->extensions};
    *cursor = i + 1;
    return TC_TLV_OK;
  }
  return TC_TLV_END;
}

TC_TLV_result tc_x509_crl_delta_next(const TC_X509_crl_index* index, size_t base, size_t* cursor,
                                     const TC_TLV_limits* limits, const tc_pki_tree_workspace* tree,
                                     const TC_X509_name_workspace* names, tc_x509_crl_selected* out)
{
  return x509_crl_delta_scan(index, NULL, base, cursor, limits, tree, names, out);
}

TC_TLV_result
tc_x509_crl_signature_cache_init(const TC_X509_crl_index* index, const TC_X509_certificate* signer,
                                 const TC_X509_signature_provider* provider,
                                 const TC_TLV_limits* limits, const TC_X509_name_workspace* names,
                                 TC_buffer states, size_t* work, tc_x509_crl_signature_cache* out)
{
  TC_bytes storage;
  if (!index || (index->count && !index->records) || !signer || !limits || !names || !work ||
      !out ||
      tc_pki_storage_span(states.data, states.capacity, sizeof *states.data, &storage) != TC_TLV_OK)
    return TC_TLV_ARGUMENT;
  if (states.capacity < index->count)
    return TC_TLV_LIMIT;
  TC_TLV_result result = tc_pki_work_charge(work, index->count);
  if (result != TC_TLV_OK)
    return result;
  if (index->count)
    memset(states.data, CRL_SIGNATURE_UNCHECKED, index->count);
  *out = (tc_x509_crl_signature_cache){index, signer,      provider,        limits,
                                       names, states.data, states.capacity, NULL};
  return TC_TLV_OK;
}

int tc_x509_crl_signature_cache_valid(const tc_x509_crl_signature_cache* cache)
{
  return cache && cache->index && cache->signer && cache->limits && cache->names &&
         (!cache->index->count || (cache->index->records && cache->states)) &&
         cache->capacity >= cache->index->count;
}

TC_TLV_result tc_x509_crl_signature_cached(const tc_x509_crl_signature_cache* cache, size_t record,
                                           size_t* work)
{
  if (!tc_x509_crl_signature_cache_valid(cache) || !work || record >= cache->index->count)
    return TC_TLV_ARGUMENT;
  TC_TLV_result result = tc_pki_work_charge(work, 1);
  if (result != TC_TLV_OK)
    return result;
  if (cache->states[record] == CRL_SIGNATURE_VALID)
    return TC_TLV_OK;
  if (cache->states[record] == CRL_SIGNATURE_INVALID)
    return TC_TLV_INVALID;
  if (cache->states[record] != CRL_SIGNATURE_UNCHECKED)
    return TC_TLV_ARGUMENT;
  result = tc_pki_signature_status(tc_x509_crl_signer_check(&cache->index->records[record].crl,
                                                            cache->signer, cache->provider,
                                                            cache->limits, cache->names, work));
  if (result == TC_TLV_OK)
    cache->states[record] = CRL_SIGNATURE_VALID;
  else if (result == TC_TLV_INVALID)
    cache->states[record] = CRL_SIGNATURE_INVALID;
  return result;
}

TC_TLV_result tc_x509_crl_delta_select(const tc_x509_crl_signature_cache* signer, size_t base,
                                       const TC_X509_revocation_time* time,
                                       const tc_pki_tree_workspace* tree, int* conflict,
                                       tc_x509_crl_selected* out)
{
  tc_x509_crl_selected candidate, chosen = {0};
  TC_TLV_result result;
  size_t cursor = 0;
  int conflicting = 0;
  if (!signer || !signer->signer || !time || !tree || !out)
    return TC_TLV_ARGUMENT;
  while ((result = x509_crl_delta_scan(signer->index, signer->scopes, base, &cursor, signer->limits,
                                       tree, signer->names, &candidate)) == TC_TLV_OK) {
    tc_x509_freshness freshness;
    result = tc_x509_crl_fresh_at(candidate.delta, time, &freshness);
    if (result != TC_TLV_OK)
      return result;
    if (freshness != TC_X509_FRESH_CURRENT)
      continue;
    /* Signature states are optional. Without them each delta is verified. */
    result = signer->states ? tc_x509_crl_signature_cached(signer, cursor - 1, tree->work)
                            : tc_pki_signature_status(tc_x509_crl_signer_check(
                                  candidate.delta, signer->signer, signer->provider, signer->limits,
                                  signer->names, tree->work));
    if (result == TC_TLV_INVALID)
      continue;
    if (result != TC_TLV_OK)
      return result;
    /* RFC 5280 section 5.2.3 requires the number in every CRL. Without it the
     * delta cannot be combined, and ignoring it could lose a revocation. */
    if (!(candidate.delta_info->present & TC_X509_CRL_EXT_NUMBER))
      return TC_TLV_UNSUPPORTED;
    if (chosen.delta) {
      int order;
      result = tc_x509_crl_number_compare(candidate.delta_info->number, chosen.delta_info->number,
                                          tree->work, &order);
      if (result != TC_TLV_OK)
        return result;
      if (order < 0)
        continue;
      if (!order) {
        int equal;
        result = tc_x509_crl_content_equal(candidate.delta, chosen.delta, tree->work, &equal);
        if (result != TC_TLV_OK)
          return result;
        /* A higher authenticated number may supersede this conflict. */
        if (!equal) {
          conflicting = 1;
          result = tc_pki_work_charge(tree->work, 1);
          if (result != TC_TLV_OK)
            return result;
          result = tc_x509_time_compare(&candidate.delta->this_update, &chosen.delta->this_update,
                                        &order);
          if (result != TC_TLV_OK)
            return result;
          if (order > 0)
            chosen = candidate;
        }
        continue;
      }
    }
    chosen = candidate;
    conflicting = 0;
  }
  if (result != TC_TLV_END)
    return result;
  if (!chosen.delta)
    return TC_TLV_END;
  /* Scope selection can defer rejection until it knows the highest number. */
  if (conflicting && !conflict)
    return TC_TLV_INVALID;
  if (conflict)
    *conflict = conflicting;
  *out = chosen;
  return TC_TLV_OK;
}

TC_TLV_result tc_x509_crl_effective_next(const tc_x509_crl_scope_context* scope, size_t reference,
                                         size_t* cursor, int* conflict, tc_x509_crl_selected* out)
{
  if (!scope)
    return TC_TLV_ARGUMENT;
  const tc_x509_crl_signature_cache* cache = scope->cache;
  const TC_X509_crl_delta_policy delta_policy = scope->delta_policy;
  const TC_X509_revocation_time* time = scope->time;
  const tc_pki_tree_workspace* tree = scope->tree;
  if (!tc_x509_crl_signature_cache_valid(cache) || reference >= cache->index->count || !cursor ||
      *cursor > cache->index->count || !time || !tree || !tree->work || !out ||
      !x509_crl_delta_policy_valid(delta_policy))
    return TC_TLV_ARGUMENT;
  const TC_X509_crl_record* reference_record = &cache->index->records[reference];
  for (size_t i = *cursor; i < cache->index->count; ++i) {
    TC_TLV_result result = tc_pki_work_charge(tree->work, 1);
    if (result != TC_TLV_OK)
      return result;
    const TC_X509_crl_record* base = &cache->index->records[i];
    if (base->policy != TC_TLV_OK || (base->extensions.present & TC_X509_CRL_EXT_DELTA))
      continue;
    int same_scope;
    if (cache->scopes)
      same_scope = cache->scopes[i].representative == cache->scopes[reference].representative;
    else {
      result = tc_x509_crl_scope_equal(&reference_record->crl, &reference_record->extensions,
                                       &base->crl, &base->extensions, cache->limits, tree,
                                       cache->names, &same_scope);
      if (result != TC_TLV_OK)
        return result;
    }
    if (!same_scope)
      continue;
    tc_x509_freshness freshness;
    result = tc_x509_crl_fresh_at(&base->crl, time, &freshness);
    if (result != TC_TLV_OK)
      return result;
    if (freshness == TC_X509_FRESH_FUTURE ||
        (delta_policy == TC_X509_CRL_COMPLETE_ONLY && freshness != TC_X509_FRESH_CURRENT))
      continue;
    result = tc_x509_crl_signature_cached(cache, i, tree->work);
    if (result == TC_TLV_INVALID)
      continue;
    if (result != TC_TLV_OK)
      return result;
    tc_x509_crl_selected selected = {&base->crl, &base->extensions, NULL, NULL};
    int conflicting = 0;
    if (delta_policy != TC_X509_CRL_COMPLETE_ONLY) {
      result =
          tc_x509_crl_delta_select(cache, i, time, tree, conflict ? &conflicting : NULL, &selected);
      if (result == TC_TLV_END) {
        if (delta_policy == TC_X509_CRL_DELTA_REQUIRED || freshness != TC_X509_FRESH_CURRENT)
          continue;
      } else if (result != TC_TLV_OK)
        return result;
    }
    if (conflict)
      *conflict = conflicting;
    *out = selected;
    *cursor = i + 1;
    return TC_TLV_OK;
  }
  return TC_TLV_END;
}

TC_TLV_result tc_x509_crl_latest(const tc_x509_crl_scope_context* scope, size_t reference,
                                 tc_x509_crl_selected* out, int* conflict_out, size_t* tied)
{
  tc_x509_crl_selected selected, latest = {0};
  TC_TLV_result result;
  size_t cursor = 0, first = 0;
  int conflict, latest_conflict = 0, shared = 0;
  if (!scope || !scope->tree || !out || !x509_crl_order_policy_valid(scope->order_policy))
    return TC_TLV_ARGUMENT;
  while ((result = tc_x509_crl_effective_next(scope, reference, &cursor, &conflict, &selected)) ==
         TC_TLV_OK) {
    int order;
    result = x509_crl_order(&selected, latest.base ? &latest : &selected, scope->order_policy,
                            scope->tree->work, &order);
    if (result != TC_TLV_OK)
      return result;
    if (latest.base) {
      if (order < 0)
        continue;
      if (!order) {
        latest_conflict |= conflict;
        shared = 1;
        continue;
      }
    }
    latest = selected;
    latest_conflict = conflict;
    first = cursor - 1;
    shared = 0;
  }
  if (result != TC_TLV_END)
    return result;
  if (!latest.base)
    return TC_TLV_END;
  if (latest_conflict && !conflict_out)
    return TC_TLV_INVALID;
  if (conflict_out)
    *conflict_out = latest_conflict;
  if (tied)
    *tied = shared ? first : SIZE_MAX;
  *out = latest;
  return TC_TLV_OK;
}

/* Evidence gathered from the candidates that share the latest rank. */
typedef struct {
  TC_X509_crl_evidence evidence;
  /* thisUpdate of the CRL behind evidence, or NULL before the first one. */
  const TC_X509_time* update;
} x509_crl_ranked;

/* Apply one latest-ranked candidate. Every candidate that applies must have the
 * same thisUpdate and evidence, or the scope is INVALID. */
static TC_TLV_result x509_crl_apply_ranked(const tc_x509_crl_scope_context* scope,
                                           const tc_x509_crl_query* query,
                                           const tc_x509_crl_selected* selected,
                                           x509_crl_ranked* ranked)
{
  const tc_x509_crl_signature_cache* cache = scope->cache;
  const TC_X509_crl* effective = selected->delta ? selected->delta : selected->base;
  TC_X509_crl_evidence candidate = {0};
  TC_TLV_result result =
      tc_x509_crl_apply(selected, query, scope->time,
                        &(tc_x509_crl_decode){cache->limits, scope->tree, cache->names, scope->oids,
                                              scope->oid_capacity},
                        &candidate);
  if (result == TC_TLV_END)
    return TC_TLV_OK;
  if (result != TC_TLV_OK)
    return result;
  if (!ranked->update) {
    ranked->evidence = candidate;
    ranked->update = &effective->this_update;
    return TC_TLV_OK;
  }
  int order, equal;
  result = tc_x509_time_compare(ranked->update, &effective->this_update, &order);
  if (result != TC_TLV_OK)
    return result;
  if (order)
    return TC_TLV_INVALID;
  result = tc_x509_crl_evidence_equal(&ranked->evidence, &candidate, &equal);
  if (result != TC_TLV_OK)
    return result;
  return equal ? TC_TLV_OK : TC_TLV_INVALID;
}

TC_TLV_result tc_x509_crl_scope_evaluate(const tc_x509_crl_scope_context* scope, size_t reference,
                                         const tc_x509_crl_query* query,
                                         TC_X509_crl_evidence* evidence,
                                         tc_x509_crl_selected* preference)
{
  if (!scope)
    return TC_TLV_ARGUMENT;
  const tc_x509_crl_signature_cache* cache = scope->cache;
  const TC_X509_crl_delta_policy delta_policy = scope->delta_policy;
  const TC_X509_crl_order_policy order_policy = scope->order_policy;
  const TC_X509_revocation_time* time = scope->time;
  const tc_pki_tree_workspace* tree = scope->tree;
  TC_X509_revocation_status status;
  x509_crl_ranked ranked = {0};
  tc_x509_crl_selected latest;
  size_t tied;
  int conflict = 0;
  if (!tc_x509_crl_signature_cache_valid(cache) || reference >= cache->index->count ||
      !x509_crl_delta_policy_valid(delta_policy) || !x509_crl_order_policy_valid(order_policy) ||
      !query || !query->certificate || !query->point ||
      (query->certificate_ca != 0 && query->certificate_ca != 1) || !time || !tree || !tree->work)
    return TC_TLV_ARGUMENT;
  TC_TLV_result result = tc_x509_crl_evidence_status(evidence, &status);
  if (result != TC_TLV_OK)
    return result;
  if (status != TC_X509_REVOCATION_UNDETERMINED)
    return TC_TLV_END;
  result = tc_x509_crl_latest(scope, reference, &latest, preference ? &conflict : NULL, &tied);
  if (result != TC_TLV_OK)
    return result;
  /* A proposal retains its rank even when entries or tied records conflict. */
  if (preference)
    *preference = latest;
  if (conflict)
    return TC_TLV_INVALID;
  /* The ranking pass already selected a sole latest candidate, with its delta.
   * Only a shared rank needs the candidates enumerated again. */
  if (tied == SIZE_MAX) {
    result = x509_crl_apply_ranked(scope, query, &latest, &ranked);
    if (result != TC_TLV_OK)
      return result;
  } else {
    size_t cursor = tied;
    tc_x509_crl_selected selected;
    while ((result = tc_x509_crl_effective_next(scope, reference, &cursor, &conflict, &selected)) ==
           TC_TLV_OK) {
      int order;
      result = x509_crl_order(&selected, &latest, order_policy, tree->work, &order);
      if (result != TC_TLV_OK)
        return result;
      if (order)
        continue;
      if (conflict)
        return TC_TLV_INVALID;
      result = x509_crl_apply_ranked(scope, query, &selected, &ranked);
      if (result != TC_TLV_OK)
        return result;
    }
    if (result != TC_TLV_END)
      return result;
  }
  if (!ranked.update || !(ranked.evidence.reasons & ~evidence->reasons))
    return TC_TLV_END;
  return tc_x509_crl_evidence_add(evidence, ranked.evidence.reasons, &ranked.evidence.revocation);
}

#endif
