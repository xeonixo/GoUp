# Security policy

## Supported versions

Security fixes go into the latest release only. There are no backports to older versions, so please update before you report a problem.

| Version | Security fixes |
|---|---|
| Latest release | Yes |
| Older releases, release candidates | No |

See [Upgrading](docs/upgrading.md) for how to update safely.

## Reporting a vulnerability

Please do not open a public issue or pull request for a vulnerability.

Report it privately on GitHub: open the repository's **Security** tab and choose **Report a vulnerability**, or go directly to the [private report form](https://github.com/xeonixo/GoUp/security/advisories/new). Only you and the maintainers can see the report.

Helpful details:

- affected version (shown under **Admin → System**) and how GoUp is deployed
- what an attacker needs, for example no login, a `viewer` account or a remote node
- steps to reproduce and the impact you expect

Remove keys, tokens and customer data from logs and database files first.

Fixes are published as a new release with a note in the release notes.
