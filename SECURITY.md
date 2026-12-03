# Security policy

## Supported versions

| Version | Supported |
|---|---|
| `main` and the latest image on `ghcr.io/brigghouse/secure-api-platform` | Yes |
| Anything older | No: upgrade to the latest image |

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private reporting instead:
**Security → Report a vulnerability** on this repository
([direct link](https://github.com/brigghouse/secure-api-platform/security/advisories/new)).

Include what you found, how to reproduce it (a request or a failing test is ideal), and
the impact you expect. I aim to acknowledge within 3 working days and to agree a fix and
disclosure date with you within 14 days. Credit is given in the advisory unless you prefer
otherwise.

In scope: the API code, the container image, `compose.yaml` and the CI/CD workflows.
Out of scope: findings that need a compromised `SECRET_KEY` or database, and the
accepted risks listed in [docs/threat-model.md](docs/threat-model.md#accepted-risks-and-what-would-change-them).

## Verifying an image

Images pushed from `main` are signed with cosign (keyless, GitHub OIDC) and carry SLSA
build provenance and a CycloneDX SBOM attestation:

```bash
IMAGE=ghcr.io/brigghouse/secure-api-platform:latest
cosign verify "$IMAGE" \
  --certificate-identity-regexp '^https://github.com/brigghouse/secure-api-platform/\.github/workflows/ci\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "oci://$IMAGE" --repo brigghouse/secure-api-platform
```
