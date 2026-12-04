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
import { githubGrantScope, integrationId } from "../config";
import type { TrustedIssuer } from "../config";
import { defaultTenant, tenantId, tenantRole } from "../tenants/identity";
import type { TenantRole } from "../tenants/identity";

const claims = z.object({
  sub: z.string().regex(/^[\x20-\x7e]{1,128}$/),
  tenant: tenantId,
  role: tenantRole,
  integrations: z.array(integrationId).max(100).optional(),
  githubScope: githubGrantScope.optional(),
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

// The binding is asked at most this often per issuer, counted from when a request starts, so
// concurrent misses share one call and a failing service isn't retried in a tight loop.
const serviceKeyCooldown = 5_000;

// While the service can't answer, keys this old still verify; tokens live at most 10 minutes.
const serviceKeyMaxStale = 600_000;

interface ServiceKeyState {
  keys?: LocalKeys;
  fetched: number;
  requested: number;
  loading?: Promise<LocalKeys | undefined>;
}

const serviceKeys = new Map<string, ServiceKeyState>();

function serviceKeyState(issuer: string) {
  const existing = serviceKeys.get(issuer);

  if (existing) return existing;

  const created: ServiceKeyState = { fetched: 0, requested: 0 };

  serviceKeys.set(issuer, created);

  return created;
}

function usableKeys(state: ServiceKeyState) {
  return state.keys && Date.now() - state.fetched < serviceKeyMaxStale ? state.keys : undefined;
}

// Starts at most one call per cooldown; otherwise answers with what is cached.
function refreshServiceKeys(issuer: string, service: IssuerKeyService, state: ServiceKeyState) {
  if (state.loading) return state.loading;

  if (Date.now() - state.requested < serviceKeyCooldown) return Promise.resolve(usableKeys(state));

  state.requested = Date.now();

  state.loading = service
    .jwks({ issuer })
    .then(
      (jwks) => {
        state.keys = createLocalJWKSet(jwks);
        state.fetched = Date.now();

        return state.keys;
      },
      () => usableKeys(state),
    )
    .finally(() => {
      state.loading = undefined;
    });

  return state.loading;
}

// Keys from the control plane's RPC binding; a public fetch to it from this account fails.
function serviceIssuerKeys(entry: TrustedIssuer, service: IssuerKeyService | undefined) {
  return async (...input: Parameters<LocalKeys>) => {
    if (!service) throw new Error("Trusted issuer keys need the ISSUER_KEYS binding");

    const state = serviceKeyState(entry.issuer);

    const keys =
      state.keys && Date.now() - state.fetched < serviceKeyLifetime
        ? state.keys
        : await refreshServiceKeys(entry.issuer, service, state);

    if (!keys) throw new Error("Trusted issuer keys unavailable");

    try {
      return await keys(...input);
    } catch (error) {
      // A key the cached set lacks may be newly rotated in.
      if (!(error instanceof errors.JWKSNoMatchingKey)) throw error;

      const renewed = await refreshServiceKeys(entry.issuer, service, state);

      if (!renewed || renewed === keys) throw error;

      return renewed(...input);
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
      ...(result.data.githubScope && { githubScope: result.data.githubScope }),
    };
  } catch {
    return;
  }
}
