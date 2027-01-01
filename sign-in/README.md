# Sign in to a website

People sign in at your application and come back with a session. It uses OpenID Connect with PKCE and only what Node.js brings along, so you can read every step. In a real client a login library can take the place of `oidc.mjs`.

| File | What it does |
| --- | --- |
| [app.mjs](app.mjs) | The website: pages, sessions, signing out |
| [oidc.mjs](oidc.mjs) | The sign-in: sends the person to the application, exchanges the code, checks the ID token |
| [oidc.test.mjs](oidc.test.mjs) | What has to be refused |

## Run it

You need Node.js 22 or later.

1. Register the client. In the console, open **Agents & MCP**, then **Clients**, and register one with the authentication **Public** and the redirect address `http://127.0.0.1:3000/callback`. Or use Terraform:

   ```bash
   terraform init
   terraform apply -var application=YOUR-APPLICATION
   ```

2. Copy `env.example` to `.env` and fill in the address of your application and the client ID.

3. Start it and open http://127.0.0.1:3000:

   ```bash
   npm start
   ```

## Before you use it for real

- Keep the sessions in your database. Here they are in memory and end with the program.
- Serve it over HTTPS, call the cookie `__Host-session` and add `Secure`.
- Use the ID of the person as the key in your database. An address can change, the ID cannot.

More: [OpenID Connect](https://developers.authzero.dev/openid-connect), [sessions](https://developers.authzero.dev/sessions).
