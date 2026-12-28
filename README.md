> **Consolidated into flagship [`remmapai/remmap`](https://github.com/remmapai/remmap) (`v0.10.0+`).**
>
> All rules and capabilities from `remmap-iam-audit` (IAM001-IAM022, 22 rules) now live in the unified modular flagship CLI (`pip install remmap` / `uvx remmap`) under `remmap iam <path>` (module: `infra`).
> This standalone repository is archived for historical reference. Please open issues and pull requests in [`remmapai/remmap`](https://github.com/remmapai/remmap).

---

# remmap-iam-audit

Zero-dependency offline multi-cloud IAM least-privilege and blast-radius auditor for **AWS IAM**, **GCP IAM**, and **Azure RBAC**.

- **100% offline & zero runtime dependencies** (Python 3.10+ standard library only)
- **Auto-detects cloud provider & document format:**
  - **AWS:** IAM policy JSON, role trust policies, CloudFormation JSON templates, and Terraform `terraform show -json` / plan JSON
  - **GCP:** IAM policy bindings JSON
  - **Azure:** RBAC custom role definition JSON (flat ARM or `properties.permissions`)
- **22 high-signal rules (`IAM001`–`IAM022`)** covering wildcard admins, privilege-escalation primitives, confused-deputy trust policies, public bindings, and overly broad assignable scopes
- **Outputs:** human-readable text, JSON, and **SARIF 2.1.0** for GitHub Code Scanning

## Installation

```bash
pip install remmap-iam-audit
```

Or via Homebrew / Scoop:

```bash
brew install remmapai/tap/remmap-iam-audit
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-iam-audit
```

## Usage

```bash
remmap-iam-audit policy.json
remmap-iam-audit ./iam-configs --provider auto --format sarif --fail-on high --output iam.sarif
remmap-iam-audit policy.json --ignore IAM017 --format json
remmap-iam-audit --list-rules
```

## GitHub Action

```yaml
- uses: remmapai/remmap-iam-audit@v0.1.0
  with:
    path: ./iam
    fail-on: high
    sarif-file: iam.sarif
```

## License

MIT — RemMap (<contact@remmap.com>) · <https://remmap.com/tools>
