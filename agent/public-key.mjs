import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";

const key = createPublicKey(readFileSync(process.argv[2] ?? "private-key.pem")).export({ format: "jwk" });
console.log(JSON.stringify({ keys: [{ ...key, kid: "key-1" }] }, null, 2));
