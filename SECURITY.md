# Security Policy

This repository is Hamster's microVM compute driver for
[OpenShell](https://github.com/ai-openshell/openshell). Hamster maintains it and
handles security reports for it.

## Reporting a vulnerability

Report vulnerabilities through
[GitHub's private reporting form](https://github.com/gethamster/oss-openshell-kata/security/advisories/new)
(**Report a vulnerability** on the repository's Security tab), or by email to
**max@tryhamster.com**. Only you and the
Hamster maintainers can see the report. Do not disclose vulnerabilities in
public issues, discussions or pull requests.

If the problem is in OpenShell itself rather than in this driver, report it to
upstream through [their security policy](https://github.com/ai-openshell/openshell/security/policy).

Include:

- The affected commit or release.
- What the problem is, its impact, and what an attacker needs to exploit it.
  The guest VM, its root user and nested containers are treated as untrusted
  (see the [enforcement contract](docs/ENFORCEMENT_CONTRACT.md)), so an escape
  from the guest, or a way around a limit enforced outside it, is in scope.
- Reproduction steps and what you observed, or the code path that shows it.
- The relevant host and policy configuration, with secrets and personal
  information removed.

## What to expect

We acknowledge the report, assess it, and agree a disclosure date with you.
Please keep the details confidential until then. We aim to publish a GitHub
security advisory together with a fix or a mitigation.

## Supported versions

Security fixes land on `main` and ship in the next release. Older releases do
not receive backports.
