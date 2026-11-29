// The service worker's `pushsubscriptionchange`: the browser replaced this
// device's subscription, so register the new one in place of the old.

import { json } from "@sveltejs/kit";

import { post } from "#lib/server/ui.ts";

import type { RequestHandler } from "./$types";

export const POST: RequestHandler = async ({ request }) => {
  const body = (await request.json().catch(() => null)) as {
    subscription?: unknown;
    old_endpoint?: unknown;
  } | null;
  if (!body || typeof body.subscription !== "object" || body.subscription === null) {
    return json({ error: "invalid", message: "No subscription." }, { status: 400 });
  }
  const params = new URLSearchParams({ subscription: JSON.stringify(body.subscription) });
  if (typeof body.old_endpoint === "string") {
    params.set("old_endpoint", body.old_endpoint);
  }
  const res = await post("/devices/subscribe", params);
  return new Response(res.body, {
    status: res.status,
    headers: { "content-type": "application/json" },
  });
};
