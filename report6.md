# INCIDENT REPORT #6 — Phase 4: Detection-as-code with Terraform

## Summary
The detection stack from report #5 (Microsoft Sentinel + two analytics rules)
was built by clicking in the portal. Phase 4 rebuilds the same stack **from
code**: a single Terraform file defines the Log Analytics workspace, Sentinel
onboarding, and both detection rules, so the entire detection setup is
reproducible, version-controlled, and reviewable like application code.

- **Goal:** manage the Sentinel detection stack as infrastructure-as-code.
- **Outcome:** a clean `terraform apply` stands up a fresh workspace with the
  Kerberoasting and password-spraying rules deployed and enabled — no manual
  portal steps.

## Why detection-as-code
Clicking rules together in a portal doesn't scale and leaves no history. As code:
- Every change is a **reviewable diff** in Git (a threshold, a query, a severity).
- The whole stack is **reproducible** — tear down and rebuild identically.
- It fits a **CI/CD / DevSecOps** workflow: detection changes go through pull
  requests and `terraform plan` the same way code changes do.

## What the code defines
A single [`main.tf`](./Terraform/main.tf) (azurerm provider) declares:
- a resource group (`rg-adlab-tf`) and a Log Analytics workspace (`law-adlab-tf`),
- Microsoft Sentinel onboarding on that workspace,
- two `azurerm_sentinel_alert_rule_scheduled` resources — **Kerberoasting**
  (4769 / RC4, T1558.003) and **password spraying** (4771 / 0x18, T1110.003) —
  each with its KQL query, 5-minute schedule, MITRE tactics, **entity mapping**
  and **alert grouping**.

The password-spraying rule also normalises the source IP (`::ffff:192.168.56.1`
→ `192.168.56.1`) with a KQL `extract` so it maps cleanly as an IP entity.

## Deploy
```bash
az login                 # authenticate (personal Azure subscription)
az provider register --namespace Microsoft.OperationalInsights
az provider register --namespace Microsoft.OperationsManagement
az provider register --namespace Microsoft.SecurityInsights

terraform init           # downloads the azurerm provider
terraform plan           # shows: 5 to add
terraform apply          # builds rg-adlab-tf with the whole stack
```

## Verification
`terraform apply` created the resource group, workspace, Sentinel onboarding and
both rules in ~2 minutes. In the portal, both rules appear under Sentinel →
Analytics → Active rules, **Enabled**, deployed entirely from code:

![Both detection rules deployed to Sentinel from Terraform](images/Sk%C3%A4rmbild%202026-11-29%20201947.png)

Changing a rule is now a one-line edit → `terraform plan` (which prints exactly
what will change, e.g. *1 to change*) → `terraform apply`. The stack tears down
with `terraform destroy` and rebuilds in seconds.

## Operational notes
- **Provider registration.** On first run, azurerm tries to register every Azure
  resource provider, which hangs on slow ones (e.g. `Microsoft.AVS`). Setting
  `skip_provider_registration = true` and registering only the three needed
  namespaces (above) avoids this.
- **Block naming.** `incident_configuration` is deprecated in favour of the
  `incident` block with `create_incident_enabled`; the code uses the newer form.
- **Separate workspace.** This Terraform stack is a clean demonstration — the
  DC's logs still flow to the portal-built workspace (`law-adlab`), so the coded
  rules would only fire on live data if a data collection rule were pointed at
  `law-adlab-tf` too. Phase 4 proves the stack builds and versions as code, not
  that it runs a second live pipeline.

## Part 2 — CI/CD pipeline (GitHub Actions + OIDC)
The Terraform code is deployed automatically by a GitHub Actions workflow
([`.github/workflows/terraform.yml`](.github/workflows/terraform.yml)):
`terraform plan` runs on every pull request that touches `Terraform/`, and
`terraform apply` runs on merge to `main`. A detection change now goes through
the same review flow as application code.

Authentication uses **OpenID Connect (OIDC)** — GitHub and Azure trust each other
through a federated identity credential, so **no secrets or keys are stored in
the repo**. Terraform state lives in an Azure Storage backend so the pipeline and
a local machine share one state.

![Terraform pipeline running in GitHub Actions](images/image.png)

Setting this up surfaced three real-world gotchas, each fixed:
- the runner is case-sensitive, so the folder had to be lowercase `terraform/` to
  match the workflow's `working-directory` and `paths` filter;
- the path filter only auto-triggers on changes under `terraform/`;
- the federated credential subject had to match exactly what GitHub presents
  (this org presents repo and owner numeric IDs, e.g.
  `repo:<owner>@<id>/<repo>@<id>:pull_request`).

## Next steps
- Fold the portal-built workspace into Terraform with terraform import, or point a data collection rule at law-adlab-tf to run the coded rules live.
- Add terraform fmt -check and a policy scanner (e.g. Checkov) as extra pipeline gates.

## Notes
- Lab only, isolated network. The subscription ID is kept out of the committed
  file; auth comes from `az login` (or the `ARM_SUBSCRIPTION_ID` env var).
- Run `terraform destroy` when finished to avoid ongoing cost.
