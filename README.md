# terraform-report-action

GitHub Action to execute Terraform static code analysis and report results in
pull requests.

## Usage

```yaml
- name: Run tftest
  uses: kapetndev/tftest-action@v0.1.0
  env:
    TF_INPUT: 0
    TF_IN_AUTOMATION: 1
  with:
    working-directory: ${{ inputs.module-directory }}
    terraform-version: ${{ inputs.tf-version }}
    additional-args: -rs --out tftest-results.json
- name: Run Trivy in IaC mode
  uses: aquasecurity/trivy-action@0.33.1
  with:
    scan-ref: ${{ inputs.module-directory }}
    scan-type: config
    hide-progress: true
    format: sarif
    output: trivy-results.sarif
    severity: ${{ inputs.trivy-severity }}
- name: Run Snyk IaC
  if: inputs.enable-snyk && env.SNYK_TOKEN != ''
  uses: snyk/actions/iac@v1.0.0
  with:
    file: ${{ inputs.module-directory }}
    sarif: true
    args: --sarif-file-output=snyk-results.sarif --report
  continue-on-error: true
- name: Report results
  if: inputs.enable-report && hashFiles('tftest-results.json') != ''
  uses: tomasbasham/terraform-report-action@v0.1.0
  with:
    module-directory: ${{ inputs.module-directory }}
```

## Inputs

| Name | Description | Default | Required |
|------|-------------|---------|:--------:|
| `module-directory` | Base directory for reported modules | `.` | no |

## License

This project is licensed under the [MIT License](LICENSE).
