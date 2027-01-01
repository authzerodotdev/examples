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

variable "mcp_server" {
  type        = string
  description = "The address of the MCP server, as it is registered in the application."
}

resource "authzero_client" "agent" {
  application                = var.application
  name                       = "Document agent"
  grant_types                = ["client_credentials"]
  token_endpoint_auth_method = "private_key_jwt"
  jwks                       = file("${path.module}/public-key.json")
}

# Nobody gives consent for an agent that works for itself, so its access is written down here.
resource "authzero_service_access" "documents" {
  application = var.application
  client_id   = authzero_client.agent.client_id
  api         = var.mcp_server
  scopes      = ["documents:read"]
}

output "client_id" {
  value = authzero_client.agent.client_id
}
