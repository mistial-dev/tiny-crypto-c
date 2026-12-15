# Smart card readers, secure messaging and credential checks

Your reader asks a card for a certificate. The response ends in `90 00`,
which means the command succeeded. You now have a certificate that anyone
could have copied. To authenticate the card, check who issued the certificate
and ask the card to prove it holds the corresponding private key.

## Start with the exchange

A reader sends a command as an application protocol data unit (APDU).
Its header identifies the command and its parameters. The command can also
carry data and specify how many bytes the reader expects back. Keep the
response data separate from the final two status bytes.

If the application uses secure messaging, give the complete protected
response to the session that sent the command. Check the authenticated
result before passing the data to a certificate or card object parser.
A transport timeout can leave the reader and card at different points in
the exchange. Follow the protocol's recovery procedure before retrying.

**Build and decode APDUs** · [C](/c/apdu/) · [C++](/cpp/apdu/) · [Rust](/rust/apdu/) · [Python](/python/apdu/) · [.NET](/dotnet/apdu/)

## Choose the protocol for your application

The application you select on the card determines which keys, messages
and checks to use. These are separate starting points.

### MIFARE DESFire key diversification

An issuer can derive a different key for each card and application from
one master key. For NXP AN10922, get the diversification input layout from
the issuer. Check the order of the identifier bytes with the worked example
before using your own layout. A reader that reverses the application
identifier will derive a different key even with the correct master key.

**Derive a card key** · [C](/c/an10922/) · [C++](/cpp/an10922/) · [Rust](/rust/an10922/) · [Python](/python/an10922/) · [.NET](/dotnet/an10922/)

### GlobalPlatform SCP03

Save the host challenge you sent and the card challenge you received from
the same exchange. Check the card cryptogram before sending
`EXTERNAL AUTHENTICATE`. Once the card accepts that command, keep the
session state for subsequent commands and responses. Try the guide's
altered cryptogram first. The host should stop before transmitting its proof.

**Open and use a secure channel** · [C](/c/scp/) · [C++](/cpp/scp/) · [Rust](/rust/scp/) · [Python](/python/scp/) · [.NET](/dotnet/scp/)

### PIV secure messaging

For a Personal Identity Verification (PIV) application, select the card's
supported cipher suite and check the card verifiable certificate (CVC)
with the expected issuer key. Use the resulting session for protected
commands. If your access policy calls for Card Authentication, perform
that check with the card's authentication key.

**Use PIV secure messaging** · [C](/c/piv-sm/) · [C++](/cpp/piv-sm/) · [Rust](/rust/piv-sm/) · [Python](/python/piv-sm/) · [.NET](/dotnet/piv-sm/)

## Authenticate a PIV or TWIC card

Consider a door reader using the Card Authentication key in slot `9E`.
The application selects the credential profile, including Legacy or NEXGEN
for a Transportation Worker Identification Credential (TWIC). Keep the
card objects, evaluation time and trust data together for this decision.

1. Check the card key certificate against the configured issuers and
   permitted key use. Retain its public key and card identifiers.
2. For TWIC, check the full 25-byte Federal Agency Smart Credential Number
   (FASC-N) against a current Canceled Card List (CCL). A match stops the
   decision even when the certificate is valid.
3. Issue a fresh challenge and verify the proof with the accepted card key.
4. Check the signed Cardholder Unique Identifier (CHUID) using the issuers
   trusted to sign card content. Match the identifiers to the same card.
   Check any other signed objects your policy requires.
5. For TWIC, check the same CCL snapshot again before completing validation.
   Apply the site's access rules to the authenticated credential.

A certificate revocation list identifies certificates by issuer and serial
number. The TWIC list identifies credentials by FASC-N. Keep
[certificate status checks](/pki/) and card cancellation checks separate.

| Task | Language guide |
| --- | --- |
| Read PIV objects | [C](/c/piv/#piv-card) · [C++](/cpp/piv/#piv-card) · [Rust](/rust/piv/#piv-card) · [Python](/python/piv/#piv-card) · [.NET](/dotnet/piv/#piv-card) |
| Check the TWIC cancellation list | [C](/c/twic/#twic-ccl) · [C++](/cpp/twic/#twic-ccl) · [Rust](/rust/twic/#twic-ccl) · [Python](/python/twic/#twic-ccl) · [.NET](/dotnet/twic/#twic-ccl) |
| Validate the collected evidence | [C](/c/credential-validation/) · [C++](/cpp/credential-validation/) · [Rust](/rust/credential-validation/) · [Python](/python/credential-validation/) · [.NET](/dotnet/credential-validation/) |

## Test a reader

Run the [TWIC replay](/twic-replay/#cancellation-and-optional-pmo-scenarios)
with `--pmo`. The TC-23 case pairs the card identifier with a test list
that marks it canceled. Then try the [PC/SC reader example](/credential-reader/)
with a card and your own trust data. Compare the result of inspecting the
objects with the result of requesting a fresh proof. The proof is the step
that requires the card's private key.

For the corresponding specifications and test cases, see
[smart card standards](/standards/#smart-cards).
