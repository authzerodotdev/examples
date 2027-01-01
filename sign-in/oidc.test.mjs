import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import { after, before, test } from "node:test";
import { connect } from "./oidc.mjs";

const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const stranger = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
const part = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");

function idToken(claims, { key = privateKey, alg = "ES256", typ = "JWT" } = {}) {
  const input = `${part({ alg, typ, kid: "1" })}.${part(claims)}`;
  return `${input}.${sign("sha256", Buffer.from(input), { key, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
}

let server, issuer, next, asked;

before(async () => {
  server = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    if (req.url === "/token") asked = new URLSearchParams(body);
    const answers = {
      "/.well-known/openid-configuration": { issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/keys` },
      "/keys": { keys: [{ ...publicKey.export({ format: "jwk" }), kid: "1" }] },
      "/token": { id_token: next },
    };
    res.end(JSON.stringify(answers[req.url]));
  }).listen(0, "127.0.0.1");
  await new Promise((done) => server.once("listening", done));
  issuer = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const client = () => connect({ issuer, clientID: "website", redirectURI: "http://127.0.0.1:3000/callback" });
const claims = (nonce, change) => ({ iss: issuer, aud: "website", sub: "user-1", email: "person@example.com", nonce, exp: Date.now() / 1000 + 60, ...change });
const back = (pending, change) => new URLSearchParams({ state: pending.state, iss: issuer, code: "abc", ...change });

test("a person signs in", async () => {
  const application = await client();
  const { url, pending } = application.start();
  const sent = new URL(url).searchParams;
  assert.equal(sent.get("code_challenge_method"), "S256");
  assert.equal(sent.get("state"), pending.state);
  assert.ok(!url.includes(pending.verifier));
  next = idToken(claims(pending.nonce));
  assert.deepEqual(await application.finish(back(pending), pending), { id: "user-1", email: "person@example.com", name: undefined });
  assert.equal(asked.get("code_verifier"), pending.verifier);
});

test("an answer from elsewhere is refused before the code is used", async () => {
  const application = await client();
  const { pending } = application.start();
  asked = undefined;
  for (const [query, kept] of [
    [back(pending, { state: "x" }), pending],
    [back(pending, { iss: "https://other.example.com" }), pending],
    [back(pending), undefined],
    [back(pending), application.start().pending],
  ]) {
    await assert.rejects(application.finish(query, kept), /does not belong/);
  }
  await assert.rejects(application.finish(back(pending, { error: "access_denied" }), pending), /access_denied/);
  assert.equal(asked, undefined);
});

test("a wrong ID token is refused", async () => {
  const application = await client();
  const { pending } = application.start();
  const wrong = {
    "another issuer": idToken(claims(pending.nonce, { iss: "https://other.example.com" })),
    "another client": idToken(claims(pending.nonce, { aud: "other" })),
    expired: idToken(claims(pending.nonce, { exp: 1 })),
    "another sign-in": idToken(claims("x")),
    signature: idToken(claims(pending.nonce), { key: stranger }),
    "another form than": idToken(claims(pending.nonce), { alg: "none" }),
    "another form": idToken(claims(pending.nonce), { typ: "at+jwt" }),
  };
  for (const [why, token] of Object.entries(wrong)) {
    next = token;
    await assert.rejects(application.finish(back(pending), pending), new RegExp(why), why);
  }
});
