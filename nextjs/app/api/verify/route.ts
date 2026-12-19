// POST /api/verify { tap, token, jwk }: the server verifies a compact JWS the browser signed
// (RFC 7515 §5.2), with the browser's public JWK.
//
// The allow-list is the server's own and never comes from the token's header (RFC 8725 §3.1).
// A fixed table gives each key type one algorithm: ES256 for an EC key (RFC 7518 §3.4) and
// ML-DSA-65 for an AKP key (RFC 9964 §5); any other key type is refused with BadRequest. So a
// token whose `alg` is `none` (RFC 8725 §3.2), or any algorithm other than the one the table
// gives the key's type (ES384 with a P-384 key, for example), fails with AlgorithmNotAllowed
// before its signature is looked at, and a changed token fails with InvalidSignature
// (RFC 7515 §5.2 step 8).
//
// A real service would take the key from its own registry of clients, not from the request.
// The demo takes it from the request to show the crossing; the allow-list still decides.
import { jwsVerifyCompact, type JwkObject } from "@polyjose/node";

import { MESSAGES, ML_DSA_SIGNING_ALG, SIGNING_ALG } from "../../../lib/shared";
import { RequestError, handlePost, jwkSummary, publicJwkField, stringField } from "../_server/http";

export const runtime = "nodejs";

/** The only algorithm this route accepts for each key type (RFC 7517 §4.1, RFC 9964 §3). */
const ALLOWED_ALGS: Readonly<Record<string, readonly string[]>> = {
  EC: [SIGNING_ALG],
  AKP: [ML_DSA_SIGNING_ALG],
};

/** The allow-list for `jwk`'s key type; BadRequest for a key type the table doesn't have. */
function allowedAlgsFor(jwk: JwkObject): readonly string[] {
  const kty = jwk.kty;
  const allowed = typeof kty === "string" && Object.hasOwn(ALLOWED_ALGS, kty) ? ALLOWED_ALGS[kty] : undefined;
  if (allowed === undefined) throw new RequestError("BadRequest");
  return allowed;
}

export async function POST(request: Request): Promise<Response> {
  return handlePost(request, "verify", async (body, log) => {
    const token = stringField(body, "token");
    const jwk = publicJwkField(body, "jwk");
    const allowedAlgs = allowedAlgsFor(jwk);
    log.step("input", { op: "jws-verify", store: "software", allowedAlgs: allowedAlgs.join(",") });
    log.step("jwk", {}, jwkSummary(jwk));
    const verified = await log.call("jwsVerifyCompact", () => jwsVerifyCompact(token, jwk, { allowedAlgs }));
    const payload = new TextDecoder().decode(verified.payload);
    const equal = payload === MESSAGES.browserSigns ? "equal" : "differs";
    log.step("verify", { alg: verified.alg, bytes: verified.payload.length, payload: equal }, "ok");
    // Only the app's fixed demo message is answered: any other payload is refused, so the route
    // never echoes text it verified.
    if (payload !== MESSAGES.browserSigns) throw new RequestError("BadRequest");
    return { alg: verified.alg, payload: MESSAGES.browserSigns };
  });
}
