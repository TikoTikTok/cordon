# Security policy

Cordon changes adapter addresses, Windows Firewall rules and (when you turn on
HTTPS decryption) a per-user environment variable. A bug in any of those can
weaken a machine's isolation, so security reports are welcome.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository
(<https://github.com/TikoTikTok/cordon/security/advisories/new>).

Include what you ran, what you expected, what happened, and the Windows build.
You should get a first reply within a week.

## In scope

- Traffic leaving a network while its uplink is closed or no rule allows it.
- DNS answers for outside names while the resolver is isolated.
- The local control API (`127.0.0.1`) accepting requests without the session token,
  or with a non-loopback `Host` header.
- Firewall rules or the `SSLKEYLOGFILE` setting left behind after Cordon exits.
- Crashes from crafted packets in the dissectors, stream reassembly or TLS decoder.

## Out of scope

- Anything that needs an attacker who is already an administrator on the host.
- Traffic you deliberately allowed with an uplink rule.
