# Reporting a security problem in DCP

DCP carries orders, sign-ins and personal data between people's agents and businesses. If you find a way to break any of it (a forged message, a replay that does something twice, a session or ticket opened by someone else, a downgrade, a crash on crafted input, a difference between the Go, TypeScript and PHP SDKs that changes what a signature means), please tell us privately first.

- **Where:** GitHub's private vulnerability reporting on this repository (the Security tab, "Report a vulnerability"). Only the maintainers see the report.
- **What helps:** the SDK and version (or commit), the smallest input that shows it, and what you expected.
- **What we do:** answer within 3 working days, agree a date to publish, fix it in all three SDKs and the WordPress plugin, credit you in the release notes unless you ask us not to, and add a test that fails before the fix and passes after.
- **Please don't:** test against a business's live store without its owner's permission, or read or keep anyone's personal data.

What is in scope, and what we already know is weak, is written in [`SECURITY-REVIEW.md`](SECURITY-REVIEW.md).
