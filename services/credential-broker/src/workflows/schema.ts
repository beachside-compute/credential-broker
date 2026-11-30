import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";
import type { GithubActionsPolicy } from "../config";

/** The built-in broker's workflow policy once an admin manages it; hosted tenants keep theirs in `tenant.config`. */
export const githubActionsPolicy = sqliteTable("github_actions_policy", {
  id: integer().primaryKey(),
  policy: text({ mode: "json" }).$type<GithubActionsPolicy>(),
  updatedAt: integer("updated_at").notNull(),
});
