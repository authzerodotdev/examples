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

variable "resource" {
  type        = string
  description = "The address that clients connect to, such as https://mcp.example.com/mcp. It can never be changed."
}

resource "authzero_api" "documents" {
  tenant     = var.tenant
  identifier = var.resource
  name       = "Documents"
  scopes     = ["documents:read", "documents:write"]
  mcp_server = true
}
