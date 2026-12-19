# Security policy

Please report vulnerabilities privately with GitHub's **Report a vulnerability** button (Security tab → Advisories). Do not open public issues for them.

In scope: anything that lets an unprivileged local user or remote input (log content, network traffic, file names) escalate privileges, execute code, bypass vigil-guard enforcement in a way the [security model](docs/security-model.md) says should be blocked, read escrowed LAPS passwords without the private key, or crash a component in a way that disables protection.

Out of scope: attacks that require root (see the security model), and the documented limitations (interpreter arguments, non-`execve` execution).

You can expect an acknowledgement within 7 days.
