# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.x     | Yes       |
| < 1.0   | No        |

Only the latest 1.x release receives security fixes. Upgrade with `pip install -U keyscrub`.

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report it privately through GitHub instead: open the [Security tab](https://github.com/ysskrishna/keyscrub/security/advisories/new) of this repository and choose **Report a vulnerability**. Include the affected version, steps to reproduce, and the impact you expect.

A secret that keyscrub fails to redact counts as a security problem when the format is one the README says it detects. Never paste a real key into a report: describe the format, or build a fake key with the same shape.

Once a fix is released the advisory is published with credit to the reporter (unless you ask to stay anonymous).
