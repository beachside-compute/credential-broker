---
"@beachside/credential-client": minor
"@beachside-internal/credential-broker": minor
---

Add a built-in `gemini` integration kind for the Gemini API (`generativelanguage.googleapis.com`). Sandboxes may present the grant in `x-goog-api-key`, the header Gemini clients and the Antigravity CLI (`agy`) send, and the broker injects the real key in that header. Grants get `GEMINI_BASE_URL`, `GEMINI_API_KEY` and `GOOGLE_GEMINI_BASE_URL`; `broker.sandbox()` also takes a `gemini` shorthand. `integration setup` offers Google Gemini. The gateway forwards model listing, `generateContent`, `streamGenerateContent`, `countTokens`, `embedContent` and `batchEmbedContents` on `/v1` and `/v1beta`. Grants in a `?key=` query parameter are refused.
