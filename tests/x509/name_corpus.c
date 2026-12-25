/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Name comparison and name constraint verdicts for tests/x509/imported_corpus.py:
 *   names <nameConstraints> <certificate>   TC_X509_certificate_names_check
 *   equal <name> <name>                     TC_X509_name_equal
 *   within <name> <base name>               TC_X509_name_within
 * Each argument is a DER file. One line holds the verdict. */
#include <stdio.h>
#include <string.h>
#include <tiny_crypto/x509.h>

enum { FILE_CAPACITY = 65536, TEXT_CAPACITY = 4096, ATTRIBUTE_CAPACITY = 64 };

static int load(const char* path, uint8_t* out, TC_bytes* bytes)
{
  FILE* file = fopen(path, "rb");
  size_t length;
  int complete;
  if (!file)
    return 0;
  length = fread(out, 1, FILE_CAPACITY, file);
  complete = !ferror(file) && feof(file);
  fclose(file);
  *bytes = (TC_bytes){out, length};
  return complete;
}

static const char* verdict(TC_TLV_result result, int answer, const char* yes, const char* no)
{
  switch (result) {
  case TC_TLV_OK:
    return answer ? yes : no;
  case TC_TLV_INVALID:
    return "invalid";
  case TC_TLV_UNSUPPORTED:
    return "unsupported";
  case TC_TLV_LIMIT:
    return "limit";
  default:
    return "error";
  }
}

int main(int argc, char** argv)
{
  static uint8_t bytes[2][FILE_CAPACITY], used[ATTRIBUTE_CAPACITY];
  static uint32_t first[TEXT_CAPACITY], second[TEXT_CAPACITY];
  static TC_TLV_frame frames[32];
  static TC_bytes oids[64];
  const TC_X509_name_workspace names = {first, second, TEXT_CAPACITY, used, ATTRIBUTE_CAPACITY};
  const TC_X509_workspace parser = {{frames, 32}, oids, 64};
  const TC_X509_constraint_workspace scratch = {{frames, 32}, &names};
  const TC_TLV_limits limits = {FILE_CAPACITY, FILE_CAPACITY, 8192, 32};
  TC_bytes left, right;
  size_t work = 4000000;
  TC_TLV_result result;
  int answer = 0;
  if (argc != 4 || !load(argv[2], bytes[0], &left) || !load(argv[3], bytes[1], &right))
    return 2;
  if (!strcmp(argv[1], "names")) {
    TC_X509_name_constraints constraints;
    TC_X509_certificate certificate;
    result = TC_X509_name_constraints_read(left, &limits, &constraints);
    if (result == TC_TLV_OK)
      result = TC_X509_read(right, &limits, &parser, &certificate);
    if (result == TC_TLV_OK)
      result = TC_X509_certificate_names_check(&certificate, &constraints, &limits, &scratch, &work,
                                               &answer);
    puts(verdict(result, answer, "permitted", "denied"));
  } else if (!strcmp(argv[1], "equal")) {
    result = TC_X509_name_equal(left, right, &limits, &names, &work, &answer);
    puts(verdict(result, answer, "match", "mismatch"));
  } else if (!strcmp(argv[1], "within")) {
    result = TC_X509_name_within(left, right, &limits, &names, &work, &answer);
    puts(verdict(result, answer, "match", "mismatch"));
  } else
    return 2;
  return 0;
}
