<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Collect the objects from one card into an inventory. Select the profile
that matches the application and give all validators the same evaluation
time. Set a work allowance and reserve a separate workspace and report.
Keep the original card bytes stable for the duration of the check.

```cpp
auto status = tiny_crypto::piv_card_check(request, workspace, work, report);
```

A return value of `TC_PIV_OK` means the report is complete. Use
`piv_card_report_accepts` with the checks your application requires
to decide whether to accept the card. A check must have passed to
satisfy a requirement. Running out of work leaves the remaining checks
unresolved.

The example constructs a report with two outcomes. The card proved
possession of its slot `9E` key, but evidence for the Cardholder Unique
Identifier (CHUID) is missing. Requiring the first check alone succeeds.
Requiring the CHUID fails. Use `piv_card_report_find` to distinguish
missing evidence from a signature failure.

See the [C++ reference](/cpp/#ownership-of-other-classes) for the surrounding API.
