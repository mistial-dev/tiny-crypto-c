<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Build the request from a single inventory and select the profile explicitly. Keep the request data and workspace alive throughout the call.

```cpp
auto status = tiny_crypto::piv_card_check(request, workspace, work, report);
```

Inspect the report for every check required by the application. Distinguish missing evidence from a failed signature when reporting a card decision.

See the [C++ reference](/cpp/#ownership-of-other-classes) for the surrounding API.
