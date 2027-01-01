# SPDX-License-Identifier: GPL-2.0-or-later
#
# Checks configuration rules that config.h owns for the hash, SSKDF, DRBG, AES and SCP
# headers. Each probe includes one header with a -D profile and expects the
# build to pass, or to fail with the named config.h message.

file(MAKE_DIRECTORY "${BINARY_DIR}")

# Compile a one-line translation unit that includes header under definitions.
function(tc_header_probe name header definitions expected)
  set(probe "${BINARY_DIR}/${name}.c")
  # VALUE also evaluates TC_PROBE_VALUE, to show that a declaration exists.
  set(use "")
  if("VALUE" IN_LIST ARGN)
    set(use "int tc_header_value_${name} = TC_PROBE_VALUE;\n")
  endif()
  file(WRITE "${probe}"
    "#include <tiny_crypto/${header}>\nint tc_header_probe_${name};\n${use}")
  set(flags)
  foreach(definition IN LISTS definitions)
    list(APPEND flags "-D${definition}")
  endforeach()
  execute_process(
    COMMAND "${C_COMPILER}" -I "${SOURCE_DIR}/src" ${flags} -c "${probe}"
      -o "${BINARY_DIR}/${name}.o"
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error)
  if(expected STREQUAL "")
    if(NOT result EQUAL 0)
      message(FATAL_ERROR "${name}: ${definitions} was rejected:\n${output}${error}")
    endif()
  elseif(result EQUAL 0)
    message(FATAL_ERROR "${name}: ${definitions} was accepted")
  elseif(NOT "${output}${error}" MATCHES "${expected}")
    message(FATAL_ERROR "${name}: failed for the wrong reason:\n${output}${error}")
  endif()
endfunction()

set(no_sha TC_ENABLE_SHA1=0 TC_ENABLE_SHA224=0 TC_ENABLE_SHA256=0 TC_ENABLE_SHA384=0
  TC_ENABLE_SHA512=0 TC_ENABLE_HMAC=0)

# hash.h declares nothing in a profile without SHA and stays includable.
tc_header_probe(hash_without_sha hash.h "${no_sha}" "")

# SHAKE256 is the only CMS content digest of a build with Ed448 or ML-DSA and
# no SHA, with or without the MD5 core.
set(dispatch "../hash_dispatch_internal.h")
tc_header_probe(shake_without_sha_ed448 ${dispatch} "${no_sha};TC_ENABLE_ED448=1" "")
tc_header_probe(shake_without_sha_mldsa ${dispatch} "${no_sha};TC_ENABLE_ML_DSA=1" "")
tc_header_probe(shake_without_sha_md5 ${dispatch}
  "${no_sha};TC_ENABLE_ML_DSA=1;TC_ENABLE_MD5=1" "")

# SSKDF accepts any Table 1 hash and needs at least one.
tc_header_probe(sskdf_sha1_only sskdf.h
  "TC_ENABLE_SSKDF=1;TC_ENABLE_SHA256=0;TC_ENABLE_SHA1=1" "")
tc_header_probe(sskdf_sha512_only sskdf.h
  "TC_ENABLE_SSKDF=1;TC_ENABLE_SHA256=0;TC_ENABLE_SHA512=1" "")
tc_header_probe(sskdf_without_sha sskdf.h "TC_ENABLE_SSKDF=1;${no_sha}"
  "Single-step KDF requires an enabled SHA algorithm")

tc_header_probe(piv_cite_test_oids piv_oid.h
  "TC_ENABLE_PIV_OIDS=1;TC_PIV_CITE_TEST_OIDS=1;TC_FOOTGUN_CITE_TEST_OIDS=1" "")

# A footgun feature without its switch stops with the switch's name.
function(tc_footgun_probe name header definitions switch)
  tc_header_probe(${name}_closed ${header} "${definitions}" "requires TC_FOOTGUN_${switch}=1")
  tc_header_probe(${name}_open ${header} "${definitions};TC_FOOTGUN_${switch}=1" "")
endfunction()
tc_footgun_probe(cite_oids piv_oid.h "TC_ENABLE_PIV_OIDS=1;TC_PIV_CITE_TEST_OIDS=1"
  CITE_TEST_OIDS)
tc_footgun_probe(eax_prime aes.h "TC_AES_ENABLE_EAX_PRIME=1" EAX_PRIME)
tc_footgun_probe(weak_keys des.h "TC_ENABLE_DES=1;TC_DES_REJECT_WEAK_KEYS=0" DES_WEAK_KEYS)
tc_footgun_probe(single_des_cmac des.h
  "TC_ENABLE_DES=1;TC_DES_ENABLE_CMAC=1;TC_DES_CMAC_DES_GENERATE=1" SINGLE_DES)
tc_footgun_probe(raw_rsa rsa.h "TC_ENABLE_RSA=1;TC_RSA_RAW_PUBLIC_BITS=16" RSA_RAW)
# An opt-out value that the switch gates is undeclared without it.
set(unchecked_use "TC_PROBE_VALUE=TC_CMS_SIGNING_CERTIFICATE_UNCHECKED")
tc_header_probe(unchecked_signing_certificate_open cms.h
  "TC_FOOTGUN_UNCHECKED_SIGNING_CERTIFICATE=1;${unchecked_use}" "" VALUE)
tc_header_probe(unchecked_signing_certificate_closed cms.h "${unchecked_use}"
  "TC_CMS_SIGNING_CERTIFICATE_UNCHECKED" VALUE)
tc_footgun_probe(unsigned_chuid common.h
  "TC_ENABLE_TLV=1;TC_ENABLE_PIV_CHUID=1;TC_PIV_CHUID_ENABLE_TWIC_UNSIGNED=1"
  UNSIGNED_CHUID)
tc_header_probe(piv_cite_invalid common.h "TC_PIV_CITE_TEST_OIDS=2"
  "TC_PIV_CITE_TEST_OIDS must be 0 or 1")

# config.h checks the DRBG entropy bound for every header that includes it.
set(drbg TC_ENABLE_DRBG=1 TC_DRBG_ENABLE_HASH=1)
tc_header_probe(drbg_entropy_47 common.h "${drbg};TC_DRBG_MAX_ENTROPY_BYTES=47u"
  "TC_DRBG_MAX_ENTROPY_BYTES must hold a CTR_DRBG seed")
tc_header_probe(drbg_entropy_48 drbg.h "${drbg};TC_DRBG_MAX_ENTROPY_BYTES=48u" "")

# CMake rejects an unlisted key size before config.h runs. Direct-source
# builds reach the config.h rule.
tc_header_probe(aes_key_bits_100 aes.h "TC_AES_KEY_BITS=100"
  "TC_AES_KEY_BITS must be 128, 192, or 256")

# Enabling SCP requires at least one protocol.
set(no_scp_protocol TC_SCP_ENABLE_01=0 TC_SCP_ENABLE_02=0 TC_SCP_ENABLE_03=0 TC_SCP_ENABLE_11=0)
tc_header_probe(scp_without_protocol scp.h "TC_ENABLE_SCP=1;${no_scp_protocol}"
  "SCP requires at least one protocol")

# OSDP uses the AES core and enables its own private CBC helpers.
tc_header_probe(osdp_without_aes osdp_sc.h "TC_ENABLE_OSDP_SC=1;TC_ENABLE_AES=0"
  "OSDP Secure Channel requires AES")
tc_header_probe(osdp_without_public_modes osdp_sc.h
  "TC_ENABLE_OSDP_SC=1;TC_ENABLE_AES=1;TC_AES_ENABLE_CBC=0;TC_AES_ENABLE_ECB=0" "")
