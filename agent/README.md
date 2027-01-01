# An agent with its own identity

An agent that works without a person, such as a nightly job. It has no password and no API key for the MCP server. It signs a short statement with its own private key, gets a token for one hour, and may only do what you wrote down for it.

| File | What it does |
| --- | --- |
| [tokens.go](tokens.go) | Gets a token with the key and keeps it until shortly before it ends |
| [agent.go](agent.go) | Gives the tools of the MCP server to the model, with [Genkit](https://genkit.dev) |
| [agent_test.go](agent_test.go) | Runs the agent with a scripted model that tries more than it may |

This agent may only read. When the model tries `create_document`, the MCP server refuses, and the model is told so.

## Run it

You need Go 1.26 or later, the [MCP server](../mcp-server) and a model. Any service that speaks the chat completions API works, also one on your own computer.

1. Create a key. The private key stays with the agent:

   ```bash
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out private-key.pem
   node public-key.mjs > public-key.json
   ```

2. Register the agent with the public key and give it `documents:read`. In the console, that is **Agents & MCP**, then **Clients**. Or use Terraform:

   ```bash
   terraform init
   terraform apply -var application=YOUR-APPLICATION -var mcp_server=https://mcp.example.com/mcp
   ```

3. Give it a task:

   ```bash
   export AUTHZERO_ISSUER=https://YOUR-APPLICATION.authzero.dev
   export AUTHZERO_CLIENT_ID=THE-CLIENT-ID
   export PRIVATE_KEY_FILE=private-key.pem
   export MCP_SERVER=https://mcp.example.com/mcp
   export MODEL_URL=THE-ADDRESS-OF-THE-MODEL-SERVICE
   export MODEL=THE-NAME-OF-THE-MODEL
   export MODEL_KEY=YOUR-KEY
   go run . "Which documents do I have?"
   ```

## Before you use it for real

- On a platform that signs tokens for its jobs, the agent needs no key at all: see [sandboxes](https://developers.authzero.dev/sandboxes).
- Give the agent an [owner and a purpose](https://developers.authzero.dev/agent-identity), so that somebody answers for it.

More: [services](https://developers.authzero.dev/service-clients).
