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

variable "mcp_server" {
  type        = string
  description = "The address of the MCP server, as it is registered in the tenant."
}

resource "authzero_application" "agent" {
  tenant                     = var.tenant
  name                       = "Document agent"
  grant_types                = ["client_credentials"]
  token_endpoint_auth_method = "private_key_jwt"
  jwks                       = file("${path.module}/public-key.json")
}

# Nobody gives consent for an agent that works for itself, so its access is written down here.
resource "authzero_service_access" "documents" {
  tenant    = var.tenant
  client_id = authzero_application.agent.client_id
  api       = var.mcp_server
  scopes    = ["documents:read"]
}

output "client_id" {
  value = authzero_application.agent.client_id
}
