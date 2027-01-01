import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { connect } from "./oidc.mjs";

const { AUTHZERO_ISSUER, AUTHZERO_CLIENT_ID, PORT = "3000" } = process.env;
if (!AUTHZERO_ISSUER || !AUTHZERO_CLIENT_ID) {
  console.error("Set AUTHZERO_ISSUER and AUTHZERO_CLIENT_ID, see README.md");
  process.exit(1);
}

const home = `http://127.0.0.1:${PORT}`;
const application = await connect({ issuer: AUTHZERO_ISSUER, clientID: AUTHZERO_CLIENT_ID, redirectURI: `${home}/callback` });

// In memory, so a restart signs everybody out. Use your database in a real client.
const sessions = new Map();
const day = 24 * 60 * 60;

function open(res, session) {
  const id = randomBytes(32).toString("base64url");
  sessions.set(id, { ...session, ends: Date.now() + day * 1000 });
  // Behind HTTPS, call the cookie __Host-session and add Secure.
  res.setHeader("Set-Cookie", `session=${id}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${day}`);
}

function sessionOf(req) {
  const id = /(?:^|; )session=([\w-]+)/.exec(req.headers.cookie ?? "")?.[1];
  const session = sessions.get(id);
  if (!session || session.ends > Date.now()) return { id, ...session };
  sessions.delete(id);
  return {};
}

const safe = (text) => String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function page(res, status, title, content) {
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
  });
  res.end(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>${safe(title)}</title><style>body{font:17px/1.6 system-ui;max-width:34rem;margin:18vh auto;padding:0 1.5rem}button{font:inherit;padding:.5rem 1rem}</style>
<h1>${safe(title)}</h1>${content}</html>`);
}

const routes = {
  "GET /": (req, res) => {
    const { person } = sessionOf(req);
    if (!person) return page(res, 200, "Invoices", `<p>You are signed out.</p><p><a href="/signin">Sign in</a></p>`);
    page(res, 200, "Invoices", `<p>Signed in as ${safe(person.email ?? person.id)}.</p><p><a href="/invoices">Your invoices</a></p><form method="post" action="/signout"><button>Sign out</button></form>`);
  },

  "GET /signin": (req, res) => {
    const { url, pending } = application.start();
    open(res, { pending });
    res.writeHead(302, { Location: url }).end();
  },

  "GET /callback": async (req, res, query) => {
    const { id, pending } = sessionOf(req);
    sessions.delete(id);
    const person = await application.finish(query, pending);
    // A new session after signing in, so that nobody can plant one before.
    open(res, { person });
    res.writeHead(302, { Location: "/" }).end();
  },

  "GET /invoices": (req, res) => {
    const { person } = sessionOf(req);
    if (!person) return res.writeHead(302, { Location: "/signin" }).end();
    // person.id never changes and is never reused. Load the data of this person with it.
    page(res, 200, "Your invoices", `<p>No invoices for ${safe(person.id)} yet.</p><p><a href="/">Back</a></p>`);
  },

  "POST /signout": (req, res) => {
    if (req.headers.origin && req.headers.origin !== home) return page(res, 403, "Not from here", "");
    sessions.delete(sessionOf(req).id);
    res.writeHead(303, { Location: "/", "Set-Cookie": "session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" }).end();
  },
};

createServer(async (req, res) => {
  const url = new URL(req.url, home);
  const route = routes[`${req.method} ${url.pathname}`];
  if (!route) return page(res, 404, "Not found", `<p><a href="/">Start</a></p>`);
  try {
    await route(req, res, url.searchParams);
  } catch (e) {
    console.error(e);
    page(res, 400, "You are not signed in", `<p>${safe(e.message)}.</p><p><a href="/signin">Try again</a></p>`);
  }
}).listen(PORT, "127.0.0.1", () => console.log(`Open ${home}`));
