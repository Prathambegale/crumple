# Security policy

## A problem in Crumple

Please use GitHub's private reporting (Security tab, "Report a vulnerability") rather than a public issue. Include the version, what you ran, and what happened. Only the latest release gets fixes.

## A break you found in someone else's product

Crumple makes it easy to find ways through a gateway, so please handle what you find with care.

1. Check the crash file still works with `crumple replay`.
2. Send it to the maintainers privately, with the exact command you used and their version.
3. Agree on a date before publishing. Ninety days is common.
4. When you publish, say what was tested, with which settings, and what was not.

A crash file contains no real data and no working exploit against a live system. It describes how made-up data got out of a simulated company.

## Keys in this repository

Strings such as `AKIA...` in the lab, the results and the report are random and made up. If a secret scanner flags them, they are false alarms.
