# ============================================================================
#  AD lab - Phase 4: detection-as-code
#  Builds a Log Analytics workspace, onboards Microsoft Sentinel, and deploys
#  the two detection rules from phase 3 (Kerberoasting + password spraying)
#  as Terraform code.
#
#  Auth: run `az login` first (the azurerm provider uses your Azure CLI login).
#  Deploy: terraform init -> terraform plan -> terraform apply
#  Tear down: terraform destroy
#  test of CI-pipeline
# ============================================================================

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.116"
    }
  }
}

provider "azurerm" {
  features {}

  # Don't auto-register every Azure resource provider (slow, and some like
  # Microsoft.AVS hang). Register the few we need manually with `az` (see notes).
  skip_provider_registration = true
}

# ---------------------------------------------------------------------------
#  Variables
# ---------------------------------------------------------------------------
variable "location" {
  default = "swedencentral"
}

variable "prefix" {
  default = "adlab-tf"
}

# ---------------------------------------------------------------------------
#  Resource group - a fresh one, separate from the portal-built lab
# ---------------------------------------------------------------------------
resource "azurerm_resource_group" "rg" {
  name     = "rg-adlab-tf"
  location = var.location
}

# ---------------------------------------------------------------------------
#  Log Analytics workspace + Sentinel onboarding
# ---------------------------------------------------------------------------
resource "azurerm_log_analytics_workspace" "law" {
  name                = "law-${var.prefix}"
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
}

resource "azurerm_sentinel_log_analytics_workspace_onboarding" "sentinel" {
  workspace_id = azurerm_log_analytics_workspace.law.id
}

# ---------------------------------------------------------------------------
#  Detection rule 1 - Kerberoasting (4769 with RC4 / 0x17)   T1558.003
# ---------------------------------------------------------------------------
resource "azurerm_sentinel_alert_rule_scheduled" "kerberoasting" {
  name                       = "kerberoasting-rc4"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.law.id
  display_name               = "Kerberoasting (RC4 service ticket)"
  severity                   = "Medium"
  enabled                    = true

  query = <<-QUERY
    SecurityEvent
    | where EventID == 4769
    | extend TicketEncryptionType = extract('<Data Name="TicketEncryptionType">([^<]+)</Data>', 1, EventData)
    | where TicketEncryptionType == "0x17"
    | where ServiceName !endswith "$"
    | where ServiceName != "krbtgt"
    | project TimeGenerated, Account, ServiceName, TicketEncryptionType, IpAddress, Computer
  QUERY

  query_frequency   = "PT5M"
  query_period      = "PT1H"
  trigger_operator  = "GreaterThan"
  trigger_threshold = 0

  tactics    = ["CredentialAccess"]
  techniques = ["T1558"] # parent of T1558.003; some provider versions accept the sub-technique

  entity_mapping {
    entity_type = "Account"
    field_mapping {
      identifier  = "Name"
      column_name = "Account"
    }
  }
  entity_mapping {
    entity_type = "IP"
    field_mapping {
      identifier  = "Address"
      column_name = "IpAddress"
    }
  }
  entity_mapping {
    entity_type = "Host"
    field_mapping {
      identifier  = "HostName"
      column_name = "Computer"
    }
  }

  # Group all alerts from this rule into one incident (alert-fatigue tuning).
  incident {
    create_incident_enabled = true
    grouping {
      enabled                = true
      lookback_duration      = "PT5H"
      entity_matching_method = "AnyAlert"
    }
  }

  depends_on = [azurerm_sentinel_log_analytics_workspace_onboarding.sentinel]
}

# ---------------------------------------------------------------------------
#  Detection rule 2 - Password spraying (many 4771 / 0x18 from one source)
#  T1110.003.  CleanIP normalises the ::ffff: IPv4-in-IPv6 format so the IP
#  maps as an entity.
# ---------------------------------------------------------------------------
resource "azurerm_sentinel_alert_rule_scheduled" "password_spraying" {
  name                       = "password-spraying"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.law.id
  display_name               = "Password spraying - many 4771 from one source"
  severity                   = "Medium"
  enabled                    = true

  query = <<-QUERY
    SecurityEvent
    | where EventID == 4771
    | extend Status = extract('<Data Name="Status">([^<]+)</Data>', 1, EventData)
    | where Status == "0x18"
    | extend CleanIP = extract(@'(\d+\.\d+\.\d+\.\d+)$', 1, IpAddress)
    | summarize FailedAccounts = dcount(TargetAccount), Accounts = make_set(TargetAccount) by CleanIP, bin(TimeGenerated, 10m)
    | where FailedAccounts >= 5
  QUERY

  query_frequency   = "PT5M"
  query_period      = "PT1H"
  trigger_operator  = "GreaterThan"
  trigger_threshold = 0

  tactics    = ["CredentialAccess"]
  techniques = ["T1110"]

  entity_mapping {
    entity_type = "IP"
    field_mapping {
      identifier  = "Address"
      column_name = "CleanIP"
    }
  }

  incident {
    create_incident_enabled = true
    grouping {
      enabled                = true
      lookback_duration      = "PT5H"
      entity_matching_method = "AnyAlert"
    }
  }

  depends_on = [azurerm_sentinel_log_analytics_workspace_onboarding.sentinel]
}

# ---------------------------------------------------------------------------
#  Outputs
# ---------------------------------------------------------------------------
output "workspace_name" {
  value = azurerm_log_analytics_workspace.law.name
}

output "resource_group" {
  value = azurerm_resource_group.rg.name
}
