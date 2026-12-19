import { expect, test } from "bun:test";
import { formatDuration, parseDuration, runBrokerCli } from "./commands";

test("parses grant lifetimes from seconds to seven days", () => {
  expect(parseDuration("900")).toBe(900);
  expect(parseDuration("15m")).toBe(900);
  expect(parseDuration("12h")).toBe(43_200);
  expect(parseDuration("7d")).toBe(604_800);

  for (const value of ["0", "8d", "604801", "1.5h", "-1", "1w"])
    expect(() => parseDuration(value)).toThrow("--ttl must be 1s to 7d");

  expect(formatDuration(604_800)).toBe("7d");
  expect(formatDuration(5_400)).toBe("90m");
  expect(formatDuration(61)).toBe("61s");
});

test("reports usage errors with the embedding prefix and the shared exit codes", async () => {
  const out: string[] = [];
  const err: string[] = [];

  const io = {
    env: {},
    stdout: (text: string) => out.push(text),
    stderr: (text: string) => err.push(text),
    prefix: "beachside broker",
  };

  expect(await runBrokerCli(["--help"], io)).toBe(0);
  expect(out.join("\n")).toContain("Usage: beachside broker <command>");
  expect(await runBrokerCli(["grant", "list"], io)).toBe(2);
  expect(err.at(-1)).toContain("BEACHSIDE_BROKER_URL");
  expect(await runBrokerCli(["grant", "list", "--url", "https://b.example.com"], io)).toBe(2);
  expect(err.at(-1)).toContain("issuer key");
  expect(await runBrokerCli(["issuer", "allow", "--ttl", "1m", "x"], io)).toBe(2);
  expect(err.at(-1)).toContain("--ttl is not accepted by issuer allow");
  expect(await runBrokerCli(["nope"], { ...io, stderr: () => {} })).toBe(2);
  expect(await runBrokerCli(["--version", "--json"], io)).toBe(0);
  expect(JSON.parse(out.at(-1)!)).toHaveProperty("version");
});

test("asks for the key a command needs when no setting supplies it", async () => {
  const seen: (string | null)[] = [];

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      seen.push(request.headers.get("authorization"));

      return new URL(request.url).pathname === "/v1/grants"
        ? Response.json({ grants: [] })
        : Response.json({ apiVersion: 2, role: "admin", limits: { maxGrantTtlSeconds: 604_800 } });
    },
  });

  try {
    const asked: string[] = [];

    const io = {
      env: { BEACHSIDE_BROKER_URL: `http://127.0.0.1:${server.port}` },
      stdout: () => {},
      stderr: () => {},
      promptKey: async (role: "admin" | "issuer") => {
        asked.push(role);

        return `typed-${role}-key-${"k".repeat(32)}`;
      },
    };

    expect(await runBrokerCli(["status"], io)).toBe(0);
    expect(await runBrokerCli(["grant", "list"], io)).toBe(0);
    expect(asked).toEqual(["admin", "issuer"]);
    expect(seen).toEqual([
      `Bearer typed-admin-key-${"k".repeat(32)}`,
      `Bearer typed-issuer-key-${"k".repeat(32)}`,
    ]);
  } finally {
    await server.stop(true);
  }
});

test("plants a canary as the variables a sandbox grant would set, and adds alert destinations", async () => {
  const token = `bsg_${"a".repeat(64)}`;
  const bodies: unknown[] = [];

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const { pathname } = new URL(request.url);

      if (request.method === "DELETE") {
        bodies.push({ deleted: pathname });

        return new Response(null, { status: 204 });
      }

      const body: { integrations?: string[] } = await request.json();
      bodies.push(body);

      return pathname === "/v1/admin/canaries"
        ? Response.json(
            {
              id: "0b0e6f6c-5f4e-4c3e-8a9b-1c2d3e4f5a6b",
              token,
              expiresAt: "2026-11-30T00:00:00.000Z",
              integrations: body.integrations,
              kinds: Object.fromEntries(
                (body.integrations ?? []).map((id) => [
                  id,
                  id.startsWith("github") ? "github" : id,
                ]),
              ),
            },
            { status: 201 },
          )
        : Response.json(
            {
              id: "pager",
              kind: "webhook",
              host: "alerts.example.com",
              headerNames: ["Authorization"],
              createdAt: "2026-11-23T00:00:00.000Z",
              lastAlertAt: null,
              lastDeliveryAt: null,
              lastStatus: null,
              signingSecret: "whsec_c2VjcmV0",
            },
            { status: 201 },
          );
    },
  });

  try {
    const out: string[] = [];
    const origin = `http://127.0.0.1:${server.port}`;

    const io = {
      env: {
        BEACHSIDE_BROKER_URL: origin,
        BEACHSIDE_BROKER_ADMIN_KEY: `admin-key-${"k".repeat(32)}`,
        PAGER_TOKEN: "Bearer from-env",
      },
      stdout: (text: string) => out.push(text),
      stderr: () => {},
    };

    expect(
      await runBrokerCli(
        ["canary", "issue", "github", "openrouter", "--label", "decoy", "--env"],
        io,
      ),
    ).toBe(0);
    expect(bodies.at(-1)).toEqual({ integrations: ["github", "openrouter"], label: "decoy" });
    expect(out.at(-1)).toContain(`OPENROUTER_BASE_URL=${origin}/gateway/openrouter/v1`);
    expect(out.at(-1)).toContain(`OPENROUTER_API_KEY=${token}`);
    expect(out.at(-1)).toContain(`GH_ENTERPRISE_TOKEN=${token}`);

    expect(await runBrokerCli(["canary", "issue", "github", "github-work", "--env"], io)).toBe(2);
    expect(bodies.at(-1)).toEqual({
      deleted: "/v1/admin/canaries/0b0e6f6c-5f4e-4c3e-8a9b-1c2d3e4f5a6b",
    });

    expect(
      await runBrokerCli(
        [
          "alert",
          "add",
          "webhook",
          "pager",
          "--to",
          "https://alerts.example.com/hook",
          "--header",
          "Authorization=env:PAGER_TOKEN",
        ],
        io,
      ),
    ).toBe(0);
    expect(bodies.at(-1)).toEqual({
      id: "pager",
      kind: "webhook",
      url: "https://alerts.example.com/hook",
      headers: { Authorization: "Bearer from-env" },
    });
    expect(out.at(-1)).toContain("whsec_c2VjcmV0");
    expect(
      await runBrokerCli(["alert", "add", "slack", "chat", "--to", "https://example.com/x"], io),
    ).toBe(2);
    expect(
      await runBrokerCli(["alert", "add", "email", "inbox", "--to", "oncall@example.com"], io),
    ).toBe(0);
    expect(bodies.at(-1)).toEqual({ id: "inbox", kind: "email", to: "oncall@example.com" });
  } finally {
    await server.stop(true);
  }
});

test("adds a workflow by repository and file, looking up GitHub's numeric IDs", async () => {
  const bodies: unknown[] = [];

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const url = new URL(request.url);

      if (url.pathname === "/repos/beachside-compute/cloud") {
        expect(request.headers.get("authorization")).toBe("Bearer gh-fixture");

        return Response.json({ id: 102, owner: { id: 200 } });
      }

      bodies.push(request.method === "DELETE" ? url.search : await request.json());

      return Response.json({ source: "runtime", audience: "broker", workflows: [] });
    },
  });

  try {
    const origin = `http://127.0.0.1:${server.port}`;

    const io = {
      env: {
        BEACHSIDE_BROKER_URL: origin,
        BEACHSIDE_BROKER_ADMIN_KEY: "a".repeat(40),
        GITHUB_API_URL: origin,
        GH_TOKEN: "gh-fixture",
      },
      stdout: () => {},
      stderr: () => {},
    };

    const args = ["workflow", "add", "beachside-compute/cloud", "pr-review.yml", "kilo", "github"];

    expect(await runBrokerCli([...args, "--event", "pull_request_target"], io)).toBe(0);
    expect(bodies).toEqual([
      {
        workflow: {
          repositoryId: "102",
          repositoryOwnerId: "200",
          repository: "beachside-compute/cloud",
          ref: "refs/heads/main",
          workflowRef: "beachside-compute/cloud/.github/workflows/pr-review.yml@refs/heads/main",
          event: "pull_request_target",
          integrations: ["kilo", "github"],
        },
      },
    ]);
    const remove = ["workflow", "delete", "beachside-compute/cloud", "pr-review.yml"];

    expect(await runBrokerCli([...remove, "--ref", "refs/tags/v1", "--event", "push"], io)).toBe(0);
    expect(bodies.at(-1)).toBe(
      `?${new URLSearchParams({ workflowRef: "beachside-compute/cloud/.github/workflows/pr-review.yml@refs/tags/v1", event: "push" })}`,
    );

    const triager = ["workflow", "add", "beachside-compute/cloud", "issue-triager.yml", "router"];
    expect(await runBrokerCli([...triager, "--event", "issues"], io)).toBe(0);
    expect(bodies.at(-1)).toMatchObject({
      workflow: {
        workflowRef: "beachside-compute/cloud/.github/workflows/issue-triager.yml@refs/heads/main",
        event: "issues",
        integrations: ["router"],
      },
    });
    expect(await runBrokerCli([...triager, "--event", "issue_comment"], io)).toBe(2);
    expect(bodies).toHaveLength(3);
  } finally {
    await server.stop(true);
  }
});

test("runs status and issuer grant commands with a bearer issuerToken provider", async () => {
  const seen: { method: string; path: string; auth: string | null }[] = [];
  const jwt = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyXzEifQ.signature";
  const grantId = "685daa5a-0771-4ef8-9e41-3a5a913e7a04";

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const { pathname } = new URL(request.url);
      seen.push({
        method: request.method,
        path: pathname,
        auth: request.headers.get("authorization"),
      });

      if (pathname === "/v1/status")
        return Response.json({
          apiVersion: 2,
          role: "issuer",
          limits: { maxGrantTtlSeconds: 604_800 },
        });

      if (pathname === "/v1/grants" && request.method === "GET")
        return Response.json({ grants: [] });

      if (pathname === "/v1/grants" && request.method === "POST")
        return Response.json(
          {
            id: grantId,
            token: `bsg_${"a".repeat(64)}`,
            expiresAt: "2030-01-01T00:00:00.000Z",
            integrations: ["openrouter"],
            kinds: { openrouter: "openrouter" },
          },
          { status: 201 },
        );

      if (pathname === `/v1/grants/${grantId}/renew`)
        return Response.json({
          id: grantId,
          integrations: ["openrouter"],
          label: null,
          createdAt: null,
          expiresAt: "2030-01-02T00:00:00.000Z",
          requests: 0,
          lastUsedAt: null,
        });

      if (pathname === `/v1/grants/${grantId}` && request.method === "DELETE")
        return new Response(null, { status: 204 });

      return new Response(null, { status: 404 });
    },
  });

  try {
    const out: string[] = [];
    const err: string[] = [];
    const requestedOrigins: string[] = [];
    const expectedOrigin = `http://127.0.0.1:${server.port}`;

    const io = {
      env: { BEACHSIDE_BROKER_URL: expectedOrigin },
      stdout: (text: string) => out.push(text),
      stderr: (text: string) => err.push(text),
      tokenValue: jwt,
      async issuerToken(_signal: AbortSignal, origin: string) {
        requestedOrigins.push(origin);

        return this.tokenValue;
      },
    };

    expect(await runBrokerCli(["status"], io)).toBe(0);
    expect(out.at(-1)).toContain("key       issuer");
    expect(await runBrokerCli(["grant", "list"], io)).toBe(0);
    expect(await runBrokerCli(["grant", "issue", "openrouter", "--token"], io)).toBe(0);
    expect(await runBrokerCli(["grant", "renew", grantId, "--ttl", "1h"], io)).toBe(0);
    expect(await runBrokerCli(["grant", "revoke", grantId], io)).toBe(0);
    expect(requestedOrigins).toEqual(Array(5).fill(expectedOrigin));
    expect(seen).toEqual([
      { method: "GET", path: "/v1/status", auth: `Bearer ${jwt}` },
      { method: "GET", path: "/v1/grants", auth: `Bearer ${jwt}` },
      { method: "POST", path: "/v1/grants", auth: `Bearer ${jwt}` },
      { method: "POST", path: `/v1/grants/${grantId}/renew`, auth: `Bearer ${jwt}` },
      { method: "DELETE", path: `/v1/grants/${grantId}`, auth: `Bearer ${jwt}` },
    ]);

    expect(
      await runBrokerCli(["status"], {
        ...io,
        env: { ...io.env, BEACHSIDE_BROKER_ADMIN_KEY: "a".repeat(40) },
      }),
    ).toBe(0);
    expect(seen.at(-1)).toEqual({ method: "GET", path: "/v1/status", auth: `Bearer ${jwt}` });

    const beforeRedirect = requestedOrigins.length;
    expect(await runBrokerCli(["status", "--url", "https://other.example.com"], io)).toBe(2);
    expect(err.at(-1)).toContain("--url cannot redirect an issuer token");
    expect(requestedOrigins.length).toBe(beforeRedirect);

    expect(await runBrokerCli(["grant", "list", "--all"], io)).toBe(2);
    expect(err.at(-1)).toContain("admin key");
  } finally {
    await server.stop(true);
  }
});
