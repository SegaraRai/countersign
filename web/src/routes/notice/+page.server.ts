import { maybe } from "#lib/server/ui.ts";
import type { Notice } from "#lib/types.ts";

import type { PageServerLoad } from "./$types";

// Signing in or out (Rust's /login, /auth/callback and /logout) comes here
// with what to say, left in a short-lived cookie. Without one (it expired,
// or the page was opened directly) the page says there is nothing to show:
// not an error, and not a redirect, which after signing out would sign the
// browser straight back in.
export const load = (async () => ({
  notice: await maybe<Notice>("/notice"),
})) satisfies PageServerLoad;
