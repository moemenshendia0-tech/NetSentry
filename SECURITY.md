# Security Policy

## Scope

NetSentry is a defensive, offline-first analysis project. Please report security issues affecting the application, its API, its analysis pipeline, or its handling of local evidence.

## Reporting a Vulnerability

Please do not publish exploit details, credentials, private PCAPs, malware samples, or personal data in a public issue.

Use GitHub's **Report a vulnerability** option in the repository's Security tab when private vulnerability reporting is enabled. If that option is unavailable, contact the repository maintainer privately through the contact details on the maintainer's GitHub profile and include:

- A concise description and potential impact.
- Affected version, commit, component, and environment.
- Minimal reproduction steps that do not expose sensitive data.
- Any suggested mitigation.

Please allow reasonable time for investigation and a fix before public disclosure.

## Safe-Use Boundaries

- Use only PCAPs and samples you are authorized to analyze.
- Treat alert matches, heuristic findings, and threat-intelligence metadata as investigation leads, not proof of compromise.
- Do not execute suspicious samples on a production host.
- Keep API keys, tokens, private evidence, and raw malware samples out of Git.
- The project is not a sandbox, live network monitor, or automated response system.
