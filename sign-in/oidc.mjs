import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify } from "node:crypto";

const random = () => randomBytes(32).toString("base64url");
const same = (a, b) => typeof a === "string" && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const decoded = (part) => JSON.parse(Buffer.from(part, "base64url"));

async function json(what, address, options) {
  const answer = await fetch(address, { ...options, signal: AbortSignal.timeout(10_000) });
  const body = await answer.json().catch(() => ({}));
  if (!answer.ok) throw new Error(`${what} answered ${answer.status} ${body.error ?? ""} ${body.error_description ?? ""}`.trim());
  return body;
}

// One application and one client of it. The addresses come from the application's own metadata.
export async function connect({ issuer, clientID, redirectURI }) {
  const provider = await json("The application", `${issuer}/.well-known/openid-configuration`);
  if (provider.issuer !== issuer) throw new Error(`The metadata belongs to ${provider.issuer}, not to ${issuer}`);
  let keys = [];

  async function keyFor(kid) {
    // An unknown key means that the application has a new one.
    if (!keys.some((k) => k.kid === kid)) keys = (await json("The application", provider.jwks_uri)).keys;
    const key = keys.find((k) => k.kid === kid && k.kty === "EC");
    if (!key) throw new Error("The ID token is signed with an unknown key");
    return createPublicKey({ key, format: "jwk" });
  }

  async function personOf(idToken, nonce) {
    const [head, body, signature] = idToken.split(".");
    const { alg, typ, kid } = decoded(head);
    // Never let the token choose how it is checked.
    if (alg !== "ES256" || (typ && typ !== "JWT")) throw new Error("The ID token has another form than expected");
    const signed = verify("sha256", Buffer.from(`${head}.${body}`), { key: await keyFor(kid), dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "base64url"));
    if (!signed) throw new Error("The signature of the ID token is wrong");
    const claims = decoded(body);
    if (claims.iss !== issuer) throw new Error("The ID token comes from another issuer");
    if (claims.aud !== clientID) throw new Error("The ID token is for another client");
    if (!(claims.exp > Date.now() / 1000)) throw new Error("The ID token has expired");
    if (!same(claims.nonce, nonce)) throw new Error("The ID token belongs to another sign-in");
    return { id: claims.sub, email: claims.email, name: claims.name };
  }

  return {
    // Keep `pending` in the session of the browser that starts, and nowhere else.
    start() {
      const pending = { state: random(), nonce: random(), verifier: random() };
      const url = new URL(provider.authorization_endpoint);
      url.search = new URLSearchParams({
        response_type: "code",
        client_id: clientID,
        redirect_uri: redirectURI,
        scope: "openid email",
        state: pending.state,
        nonce: pending.nonce,
        code_challenge: createHash("sha256").update(pending.verifier).digest("base64url"),
        code_challenge_method: "S256",
      });
      return { url: url.href, pending };
    },

    async finish(query, pending) {
      if (!pending || !same(query.get("state"), pending.state) || query.get("iss") !== issuer) {
        throw new Error("This answer does not belong to a sign-in that started in this browser");
      }
      if (query.has("error")) throw new Error(query.get("error_description") || query.get("error"));
      const tokens = await json("The application", provider.token_endpoint, {
        method: "POST",
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: clientID,
          code: query.get("code") ?? "",
          redirect_uri: redirectURI,
          code_verifier: pending.verifier,
        }),
      });
      return personOf(tokens.id_token, pending.nonce);
    },
  };
}
