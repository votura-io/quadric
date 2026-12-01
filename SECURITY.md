# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's private vulnerability reporting on
this repository (the tab Security, then Report a vulnerability) or by email to
contact@votura.io, and not in a public issue. We will acknowledge the report, and agree with
you on a fix and on the time of its disclosure.

A vulnerability here is a gap between what the documentation of a crate promises and what it
does: for example a signature that verifies without the secret key, a key or signature that
differs from the reference implementation, a branch or memory address that depends on a secret
where the documentation says none does, or a secret left in memory that the documentation says
is wiped.

## Supported versions

Fixes go into a new release of the latest minor version of each crate.
