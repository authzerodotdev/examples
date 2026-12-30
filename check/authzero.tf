# The application that stands in for an MCP client.
terraform {
  required_providers {
    authzero = {
      source  = "authzerodotdev/authzero"
      version = "~> 0.3"
    }
  }
}

resource "authzero_application" "client" {
  tenant                     = "examples"
  name                       = "MCP client"
  redirect_uris              = ["http://127.0.0.1:9999/callback"]
  token_endpoint_auth_method = "none"
}

output "client_id" {
  value = authzero_application.client.client_id
}
