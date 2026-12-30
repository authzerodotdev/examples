# Protect an MCP server

A remote MCP server with two tools. An AI application connects, finds your tenant by itself, a person signs in and gives consent, and every call carries a token that this server checks.

| File | What it does |
| --- | --- |
| [guard.go](guard.go) | Publishes the metadata, checks the token and asks for the scope of the tool |
| [documents.go](documents.go) | The tools. The user always comes from the token, never from an argument |
| [main_test.go](main_test.go) | Seven kinds of tokens that have to be refused, and more |

`list_documents` needs the scope `documents:read`, `create_document` needs `documents:write`. If a scope is missing, the answer says which one, so the application can ask the person for more.

## Run it

You need Go 1.25 or later, and an HTTPS address that leads to `127.0.0.1:4000`. For work on your own computer, use a tunnel.

1. Register the server under **Agents & MCP**, then **Resources**, with that address and `/mcp` at the end, or use Terraform. The address can never be changed later:

   ```bash
   terraform init
   terraform apply -var tenant=YOUR-TENANT -var resource=https://mcp.example.com/mcp
   ```

2. Start it:

   ```bash
   AUTHZERO_ISSUER=https://YOUR-TENANT.authzero.dev RESOURCE=https://mcp.example.com/mcp go run .
   ```

3. A new tenant lets in no application that you have not registered. Say which ones you trust under **Agents & MCP**, then **Admission**, for example the domain of your AI application.

4. Connect your AI application to `https://mcp.example.com/mcp`.

## Before you use it for real

- Keep the documents in your database. Here they are in memory.
- A scope limits the application. It gives the person nothing. If people in your product have different rights, ask AuthZero [for each tool](https://developers.authzero.dev/clearance/tools).

More: [MCP servers](https://developers.authzero.dev/mcp).
