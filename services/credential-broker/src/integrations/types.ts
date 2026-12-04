import type { BrokerEndpoint } from "../../../../src/endpoint";
import { integrationKindNames } from "../../../../src/integrations";
import type { IntegrationKindName } from "../../../../src/integrations";
import { z } from "zod";
import type { CredentialReference } from "../credentials/source";

export const integrationKind = z.enum(integrationKindNames);

export type IntegrationKind = IntegrationKindName;

export interface IntegrationRevision {
  identity: string;
  id: string;
  kind: IntegrationKind;
  credentialVersion: number;
  endpoint?: BrokerEndpoint | null;
}

export interface HttpIntegrationRevision extends IntegrationRevision {
  kind: "http";
  endpoint: BrokerEndpoint;
}

export interface StoredIntegration extends IntegrationRevision {
  endpoint: BrokerEndpoint | null;
  enabled: boolean;
  credential: CredentialReference;
  keyHint: string | null;
  createdAt: number;
  updatedAt: number;
}

export interface IntegrationMetadata extends Omit<
  StoredIntegration,
  "identity" | "credential" | "createdAt" | "updatedAt" | "endpoint" | "keyHint"
> {
  endpoint?: BrokerEndpoint;
  keyHint?: string;
  credentialSource: CredentialReference["source"];
  createdAt: string;
  updatedAt: string;
}

export type IntegrationTarget = Pick<StoredIntegration, "id" | "kind" | "endpoint">;

export type IntegrationSelector = { type: "github" } | { type: "gateway"; id: string };

export const maxIntegrations = 100;
