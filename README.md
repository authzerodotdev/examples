<a href="https://authzero.dev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-light.png"><img src="https://raw.githubusercontent.com/authzerodotdev/authzerodotdev/main/logo-dark.png" alt="AuthZero" width="228"></picture></a>

# Examples

[![check](https://github.com/authzerodotdev/examples/actions/workflows/check.yaml/badge.svg)](https://github.com/authzerodotdev/examples/actions/workflows/check.yaml)

Small programs that use [AuthZero](https://authzero.dev), each complete enough to start from.

| Example | What it shows | Written in |
| --- | --- | --- |
| [sign-in](sign-in) | People sign in to a website with OpenID Connect and get a session | Node.js, without a dependency |
| [mcp-server](mcp-server) | A remote MCP server that people connect their AI client to, with a scope for each tool | Go, with the MCP SDK |
| [agent](agent) | An agent that works for itself and calls the MCP server with its own identity | Go, with Genkit |

## Before you start

You need an application. [Create one in the console](https://console.authzero.dev), it is free. Choose the type `development` for trying things out.

Each folder has an `authzero.tf` that sets up its part of the application with [Terraform](https://developers.authzero.dev/terraform). The README of each folder also says how to do the same in the console by hand.

## How they are checked

Every change, and every Monday, GitHub Actions starts a real AuthZero in containers, applies each `authzero.tf`, and runs all three programs against it. A person signs in with a code from an email, an MCP client asks for consent, and the agent tries a tool that it may not use. [check](check) has all of it.

Questions and security reports: [isroil@authzero.dev](mailto:isroil@authzero.dev). The license is [Apache 2.0](LICENSE).
