import {
  createLocalJWKSet,
  createRemoteJWKSet,
  customFetch,
  decodeJwt,
  errors,
  jwtVerify,
} from "jose";
import type { JSONWebKeySet } from "jose";
import { z } from "zod";
import type { Principal } from ".";
import { tokenHash } from "../grants/tokens";
import { integrationId } from "../config";
import type { TrustedIssuer } from "../config";
import { defaultTenant, tenantId, tenantRole } from "../tenants/identity";
import type { TenantRole } from "../tenants/identity";

const claims = z.object({
  sub: z.string().regex(/^[\x20-\x7e]{1,128}$/),
  tenant: tenantId,
  role: tenantRole,
  integrations: z.array(integrationId).max(100).optional(),
});

/** The hosted control plane's RPC entrypoint that serves its token-signing public keys. */
export interface IssuerKeyService {
  jwks(request: { issuer: string }): Promise<JSONWebKeySet>;
}

export interface TrustedIssuerBindings {
  /** Present only on a hosted broker bound to the control plane. */
  ISSUER_KEYS?: IssuerKeyService;
}

const keysets = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

type LocalKeys = ReturnType<typeof createLocalJWKSet>;

const serviceKeyLifetime = 60_000;

// A key the cached set lacks may be newly rotated in; ask again, but at most this often.
const serviceKeyRefetchGap = 5_000;

const serviceKeys = new Map<string, { fetched: number; keys: LocalKeys }>();

async function loadServiceKeys(entry: TrustedIssuer, service: IssuerKeyService) {
  const keys = createLocalJWKSet(await service.jwks({ issuer: entry.issuer }));

  serviceKeys.set(entry.issuer, { fetched: Date.now(), keys });

  return keys;
}

// Keys from the control plane's RPC binding; a public fetch to it from this account fails.
function serviceIssuerKeys(entry: TrustedIssuer, service: IssuerKeyService | undefined) {
  return async (...input: Parameters<LocalKeys>) => {
    if (!service) throw new Error("Trusted issuer keys need the ISSUER_KEYS binding");

    const cached = serviceKeys.get(entry.issuer);
    const age = cached ? Date.now() - cached.fetched : Infinity;

    const keys =
      cached && age < serviceKeyLifetime ? cached.keys : await loadServiceKeys(entry, service);

    try {
      return await keys(...input);
    } catch (error) {
      if (
        !(error instanceof errors.JWKSNoMatchingKey) ||
        keys !== cached?.keys ||
        age < serviceKeyRefetchGap
      )
        throw error;

      return (await loadServiceKeys(entry, service))(...input);
    }
  };
}

function issuerKeys(entry: TrustedIssuer) {
  const id = JSON.stringify([entry.issuer, entry.jwksUri]);
  const cached = keysets.get(id);

  if (cached) return cached;

  let failedUntil = 0;

  const keys = createRemoteJWKSet(new URL(entry.jwksUri), {
    timeoutDuration: 2_000,
    [customFetch]: async (url, options) => {
      if (Date.now() < failedUntil) throw new Error("Issuer keys temporarily unavailable");

      try {
        const response = await fetch(url, options);

        if (response.status !== 200) failedUntil = Date.now() + 5_000;

        return response;
      } catch (error) {
        failedUntil = Date.now() + 5_000;
        throw error;
      }
    },
  });

  if (keysets.size >= 16) keysets.delete(keysets.keys().next().value!);
  keysets.set(id, keys);

  return keys;
}

export async function trustedPrincipal(
  token: string,
  entries: readonly TrustedIssuer[],
  tenant: string,
  role: TenantRole,
  audience: string,
  bindings: TrustedIssuerBindings = {},
): Promise<Principal | undefined> {
  if (entries.length === 0 || token.split(".").length !== 3) return;

  try {
    const hint = decodeJwt(token);
    const entry = entries.find((candidate) => candidate.issuer === hint.iss);

    if (!entry || entry.audience !== audience || !entry.roles.includes(role)) return;

    const expectedTenant = tenant === defaultTenant ? entry.tenant : tenant;

    if (
      !expectedTenant ||
      hint.tenant !== expectedTenant ||
      hint.role !== role ||
      hint.aud !== entry.audience
    )
      return;

    const { payload } = await jwtVerify(
      token,
      entry.keysFromService ? serviceIssuerKeys(entry, bindings.ISSUER_KEYS) : issuerKeys(entry),
      {
        issuer: entry.issuer,
        audience: entry.audience,
        algorithms: ["ES256"],
        requiredClaims: ["iss", "aud", "sub", "iat", "exp", "tenant", "role"],
        maxTokenAge: 600,
      },
    );

    const result = claims.safeParse(payload);

    if (
      !result.success ||
      result.data.tenant !== expectedTenant ||
      result.data.role !== role ||
      payload.aud !== entry.audience
    )
      return;

    return {
      kind: "trusted",
      owner: `trusted:${await tokenHash(entry.issuer)}:${result.data.sub}`,
      integrations: result.data.integrations,
    };
  } catch {
    return;
  }
}
