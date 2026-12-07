/** Upstream credentials go in one header, with an optional value prefix such as `Bearer `. */
export interface HeaderAuth {
  readonly header: string;
  readonly prefix: string;
}

/** GitHub's REST, GraphQL and Git routes, served at fixed broker paths. */
export interface GitHubDefinition {
  readonly family: "github";
  readonly origin: string;
}

/** A model API reached through `/gateway/<id>` with a fixed origin and path allowlist. */
export interface ModelDefinition {
  readonly family: "model";
  readonly origin: string;
  /** Inserted before every upstream path, for providers that serve `/v1` below a prefix. */
  readonly upstreamPrefix: string;
  /** Appended to the gateway URL to give a client's base URL. */
  readonly clientPath: string;
  /** POST paths a grant may call. */
  readonly generate: RegExp;
  /** GET and HEAD paths that list or describe models. */
  readonly models: RegExp;
  readonly auth: HeaderAuth;
  /** Sent when the client does not send its own. */
  readonly defaultHeaders: Readonly<Record<string, string>>;
  /** Extra variables a sandbox gets with the base URL, for clients that read another name. */
  readonly baseURLEnvAliases: readonly string[];
}

/** An administrator-configured HTTPS endpoint with its own headers. */
export interface EndpointDefinition {
  readonly family: "endpoint";
}

export type IntegrationDefinition = GitHubDefinition | ModelDefinition | EndpointDefinition;

const openAIPaths = /^\/v1\/(?:chat\/completions|responses|embeddings)$/;

const bearer: HeaderAuth = { header: "authorization", prefix: "Bearer " };

const v1Models = /^\/v1\/models(?:\/[a-zA-Z0-9_.:-]+)?$/;

// Gemini names the model in the path and the method after a colon, as in
// `/v1beta/models/gemini-2.5-flash:streamGenerateContent`.
const geminiMethods =
  /^\/v1(?:beta)?\/models\/[a-zA-Z0-9_.-]+:(?:generateContent|streamGenerateContent|countTokens|embedContent|batchEmbedContents)$/;

export const integrationKindNames = [
  "github",
  "anthropic",
  "openai",
  "openrouter",
  "gemini",
  "http",
] as const;

export type IntegrationKindName = (typeof integrationKindNames)[number];

export const integrationDefinitions = {
  github: { family: "github", origin: "https://github.com" },
  anthropic: {
    family: "model",

    origin: "https://api.anthropic.com",
    upstreamPrefix: "",
    clientPath: "",
    generate: /^\/v1\/messages(?:\/count_tokens)?$/,
    auth: { header: "x-api-key", prefix: "" },
    defaultHeaders: { "anthropic-version": "2023-06-01" },
    models: v1Models,
    baseURLEnvAliases: [],
  },
  openai: {
    family: "model",

    origin: "https://api.openai.com",
    upstreamPrefix: "",
    clientPath: "/v1",
    generate: openAIPaths,
    auth: bearer,
    defaultHeaders: {},
    models: v1Models,
    baseURLEnvAliases: [],
  },
  openrouter: {
    family: "model",

    origin: "https://openrouter.ai",
    upstreamPrefix: "/api",
    clientPath: "/v1",
    generate: openAIPaths,
    auth: bearer,
    defaultHeaders: {},
    models: v1Models,
    baseURLEnvAliases: [],
  },
  gemini: {
    family: "model",

    origin: "https://generativelanguage.googleapis.com",
    upstreamPrefix: "",
    clientPath: "",
    generate: geminiMethods,
    auth: { header: "x-goog-api-key", prefix: "" },
    defaultHeaders: {},
    models: /^\/v1(?:beta)?\/models(?:\/[a-zA-Z0-9_.-]+)?$/,
    // Gemini CLI, the Antigravity CLI (agy) and the Google Gen AI SDKs read this name.
    baseURLEnvAliases: ["GOOGLE_GEMINI_BASE_URL"],
  },
  http: { family: "endpoint" },
} as const satisfies Record<IntegrationKindName, IntegrationDefinition>;

export function integrationDefinition(kind: IntegrationKindName): IntegrationDefinition {
  return integrationDefinitions[kind];
}

export function isIntegrationKind(value: string): value is IntegrationKindName {
  return integrationKindNames.some((kind) => kind === value);
}
