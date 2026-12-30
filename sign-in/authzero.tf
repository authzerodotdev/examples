terraform {
  required_version = ">= 1.11"
  required_providers {
    authzero = {
      source  = "authzerodotdev/authzero"
      version = "~> 0.3"
    }
  }
}

variable "tenant" {
  type        = string
  description = "The first part of the address of your tenant."
}

resource "authzero_application" "website" {
  tenant                     = var.tenant
  name                       = "Invoices"
  redirect_uris              = ["http://127.0.0.1:3000/callback"]
  token_endpoint_auth_method = "none"
}

output "client_id" {
  value = authzero_application.website.client_id
}
