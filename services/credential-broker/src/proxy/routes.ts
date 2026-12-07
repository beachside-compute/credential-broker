import { endpointBaseURL, safeEndpointPath } from "../../../../src/endpoint";
import type { GitHubAccessPreset } from "../config";
import { bearer, grantTokenPattern } from "../grants/tokens";
import type { ModelDefinition } from "../../../../src/integrations";
import { brokerIntegration, grantKeyHeaders } from "../integrations/definitions";
import type { GrantKeyHeader } from "../integrations/definitions";
import type { IntegrationTarget } from "../integrations/types";

const repo = "[A-Za-z0-9_.-]+";

const repository = `(?:repos/${repo}/${repo}|repositories/[0-9]+)`;

const repoRead = new RegExp(
  `^/${repository}(?:/(?:branches(?:/[A-Za-z0-9_.-]+)?|commits(?:/[A-Za-z0-9_.-]+)?|labels(?:/[^/]+)?|milestones(?:/[0-9]+)?|issues(?:/comments/[0-9]+|/[0-9]+(?:/(?:comments|labels|assignees|timeline))?)?|pulls(?:/[0-9]+(?:/(?:comments|commits|files|reviews|requested_reviewers))?)?))?$`,
);

const repoWrite = new RegExp(
  `^/${repository}/(?:issues(?:/comments/[0-9]+|/[0-9]+(?:/(?:comments|labels|assignees))?)?|pulls(?:/[0-9]+(?:/(?:comments|reviews|requested_reviewers|merge|update-branch))?)?)$`,
);

const repoMerge = new RegExp(`^/${repository}/pulls/[0-9]+/(?:merge|update-branch)$`);

const gitPath = new RegExp(`^(/${repo}/${repo})/(info/refs|git-upload-pack|git-receive-pack)$`);

const gatewayPath = /^\/gateway\/([a-z][a-z0-9-]{0,31})(\/.*)?$/;

const gatewayBlockedMethods = new Set(["CONNECT", "TRACE", "TRACK"]);

const safePath = /^(?:\/(?:[A-Za-z0-9_.~:-]|%(?:20|[89a-f][0-9a-f]))+)+\/?$/i;

const sensitiveQuery =
  /^(?:access[_-]?token|api[_-]?key|auth(?:orization)?|client[_-]?secret|credential|key|password|signature|token)$/i;

export interface Route {
  type: "api" | "git" | "ai" | "http";
  integration: IntegrationTarget;
  url: URL;
}

export type RequestRoute =
  | { type: "api" | "git"; url: URL }
  | { type: "gateway"; id: string; path: string; search: string; method: string };

export function route(requestUrl: URL, method: string): RequestRoute | undefined {
  const { pathname, search } = requestUrl;

  const gateway = pathname.match(gatewayPath);

  if (gateway) {
    const [, id, path = ""] = gateway;

    if (gatewayBlockedMethods.has(method.toUpperCase()) || !safeEndpointPath(path)) return;

    return { type: "gateway", id, path, search, method };
  }

  if (hasSensitiveQuery(requestUrl.searchParams)) return;

  if (pathname === "/api/graphql" && method === "POST" && !search) {
    return { type: "api", url: new URL("https://api.github.com/graphql") };
  }

  if (pathname === "/api/v3" || pathname.startsWith("/api/v3/")) {
    const path = pathname.slice("/api/v3".length) || "/";

    if (!githubAllowed(path, method)) return;

    return {
      type: "api",
      url: new URL(`https://api.github.com${path}${search}`),
    };
  }

  const git = pathname.match(gitPath);

  if (!git) return;

  const [, repositoryPath, endpoint] = git;

  if (endpoint === "info/refs") {
    if (method !== "GET" || !/^\?service=git-(upload|receive)-pack$/.test(search)) return;
  } else if (method !== "POST" || search) {
    return;
  }

  const remote = repositoryPath.endsWith(".git") ? repositoryPath : `${repositoryPath}.git`;

  return {
    type: "git",
    url: new URL(`https://github.com${remote}/${endpoint}${search}`),
  };
}

export function upstreamRoute(
  request: RequestRoute,
  integration: IntegrationTarget,
): Route | undefined {
  const definition = brokerIntegration(integration.kind);

  if (request.type !== "gateway") {
    return definition.family === "github" ? { ...request, integration } : undefined;
  }

  const { path, search, method, id } = request;

  if (definition.family === "github" || id !== integration.id) return;

  if (definition.family === "endpoint") {
    const base = integration.endpoint && endpointBaseURL(integration.endpoint.baseURL);

    return base
      ? { type: "http", integration, url: new URL(`${base}${path}${search}`) }
      : undefined;
  }

  if (!modelAllowed(definition, path, method) || hasSensitiveQuery(new URLSearchParams(search)))
    return;

  return {
    type: "ai",
    integration,
    url: new URL(`${definition.upstreamPrefix}${path}${search}`, definition.origin),
  };
}

function hasSensitiveQuery(params: URLSearchParams): boolean {
  for (const key of params.keys()) {
    if (sensitiveQuery.test(key)) return true;
  }

  return false;
}

function modelAllowed(definition: ModelDefinition, path: string, method: string): boolean {
  if ((method === "GET" || method === "HEAD") && definition.models.test(path)) return true;

  if (method !== "POST") return false;

  return definition.generate.test(path);
}

function githubAllowed(path: string, method: string): boolean {
  // Reject any encoding that could change route interpretation at the upstream.
  if (path !== "/" && !safePath.test(path)) return false;

  if (method === "GET" || method === "HEAD") {
    return (
      [
        "/",
        "/user",
        "/user/repos",
        "/search/issues",
        "/search/repositories",
        "/rate_limit",
      ].includes(path) ||
      /^\/orgs\/[A-Za-z0-9-]+\/repos$/.test(path) ||
      /^\/users\/[A-Za-z0-9-]+\/repos$/.test(path) ||
      repoRead.test(path)
    );
  }

  return ["POST", "PUT", "PATCH", "DELETE"].includes(method) && repoWrite.test(path);
}

/** Proxy-level defense in depth for scoped GitHub grants. */
export function githubPresetAllowed(
  target: RequestRoute,
  method: string,
  preset: GitHubAccessPreset | undefined,
): boolean {
  if (!preset || preset === "write" || target.type === "gateway") return true;

  if (target.type === "git") {
    const isReceivePack =
      target.url.pathname.endsWith("/git-receive-pack") ||
      (target.url.pathname.endsWith("/info/refs") &&
        target.url.searchParams.get("service") === "git-receive-pack");

    return !isReceivePack;
  }

  // GraphQL serves read queries for `gh`. GitHub enforces permissions on minted GitHub App tokens;
  // static PAT/worker-secret integrations do not receive token-level GraphQL narrowing.
  if (target.url.pathname === "/graphql") return true;

  if (method === "GET" || method === "HEAD") return true;

  if (preset === "read-only") return false;

  return !repoMerge.test(target.url.pathname);
}

export interface SandboxToken {
  token: string;
  /** The provider API-key header the grant came in, or undefined for `authorization`. */
  keyHeader?: GrantKeyHeader;
}

/** A grant in exactly one of `authorization` or, on gateway routes, a provider API-key header. */
export function sandboxToken(request: Request, target: RequestRoute): SandboxToken | undefined {
  const authorization = request.headers.get("authorization");
  const keys = grantKeyHeaders.filter((name) => request.headers.has(name));

  if (keys.length + (authorization === null ? 0 : 1) > 1) return;

  if (authorization === null) {
    const [keyHeader] = keys;
    const token = keyHeader && request.headers.get(keyHeader);

    return target.type === "gateway" && token && grantTokenPattern.test(token)
      ? { token, keyHeader }
      : undefined;
  }

  let token = bearer(authorization);

  if (!token && target.type === "git") token = gitBasic(authorization);

  if (!token && target.type === "api") token = authorization.match(/^token ([!-~]+)$/i)?.[1];

  return token && grantTokenPattern.test(token) ? { token } : undefined;
}

function gitBasic(authorization: string | null): string | undefined {
  const encoded = authorization?.match(/^Basic ([A-Za-z0-9+/=]{1,192})$/i)?.[1];

  if (!encoded) return;

  try {
    return atob(encoded).match(/^x-access-token:([!-~]+)$/)?.[1];
  } catch {
    return;
  }
}

export function brokerLink(value: string, target: Route): string | undefined {
  if (target.type === "http") return;

  const upstreamLink = URL.parse(value, target.url.href);

  if (
    !upstreamLink ||
    upstreamLink.origin !== target.url.origin ||
    upstreamLink.username ||
    upstreamLink.password ||
    upstreamLink.hash
  )
    return;

  let path = upstreamLink.pathname;

  if (target.type === "api") {
    if (path === "/graphql") return;
    path = `/api/v3${path}`;
  } else if (target.type === "ai") {
    const definition = brokerIntegration(target.integration.kind);
    const prefix = definition.family === "model" ? definition.upstreamPrefix : "";

    if (!path.startsWith(`${prefix}/v1`)) return;
    path = `/gateway/${target.integration.id}${path.slice(prefix.length)}`;
  }

  const candidate = `${path}${upstreamLink.search}`;
  const parsed = route(new URL(candidate, "https://broker.invalid"), "GET");
  const redirected = parsed && upstreamRoute(parsed, target.integration);

  return redirected?.url.href === upstreamLink.href && redirected.type === target.type
    ? candidate
    : undefined;
}
