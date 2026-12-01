import { z } from "zod";
import { workerSecretBinding } from "../config";

export const credentialValue = z.string().regex(/^[\x21-\x7e]{1,4096}$/);

const workerSecretReference = z.strictObject({
  source: z.literal("worker-secret"),
  binding: workerSecretBinding,
});

// An installation of the hosted control plane's GitHub App; the control plane mints its tokens.
const githubAppReference = z.strictObject({
  source: z.literal("github-app"),
  installationId: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
});

export const credentialInput = z.discriminatedUnion("source", [
  workerSecretReference,
  z.strictObject({ source: z.literal("encrypted-store"), value: credentialValue }),
  githubAppReference,
]);

export type CredentialInput = z.infer<typeof credentialInput>;

export type WorkerSecretReference = z.infer<typeof workerSecretReference>;

export type GitHubAppReference = z.infer<typeof githubAppReference>;

export interface EncryptedCredential {
  source: "encrypted-store";
  keyVersion: string;
  nonce: string;
  ciphertext: string;
}

export type CredentialReference = WorkerSecretReference | EncryptedCredential | GitHubAppReference;

export interface ResolvedCredential {
  value: string;
}

export interface CredentialSource<Reference> {
  resolve(reference: Reference): Promise<ResolvedCredential | undefined>;
}
