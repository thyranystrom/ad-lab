# Remote state in Azure Storage, so GitHub Actions and your laptop share the
# same Terraform state. Create the storage account/container once (see setup
# commands), then run `terraform init` to migrate local state up to it.
#
# Place this file next to main.tf in the terraform/ folder.

terraform {
  backend "azurerm" {
    resource_group_name  = "rg-tfstate"
    storage_account_name = "statfadlab2026" # must be globally unique
    container_name       = "tfstate"
    key                  = "adlab.tfstate"
  }
}
