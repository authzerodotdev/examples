terraform {
  required_version = ">= 1.11"
  required_providers {
    authzero = {
      source  = "authzerodotdev/authzero"
      version = "~> 0.4.0"
    }
  }
}

variable "application" {
  type        = string
  description = "The first part of the address of your application."
}

resource "authzero_client" "website" {
  application                = var.application
  name                       = "Invoices"
  redirect_uris              = ["http://127.0.0.1:3000/callback"]
  token_endpoint_auth_method = "none"
}

output "client_id" {
  value = authzero_client.website.client_id
}
