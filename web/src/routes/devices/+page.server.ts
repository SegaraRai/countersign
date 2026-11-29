import { act, read } from "#lib/server/ui.ts";
import type { Device, Devices } from "#lib/types.ts";

import type { Actions, PageServerLoad } from "./$types";
import { THIS_DEVICE_COOKIE } from "./this-device.ts";

export const load = (async (event) => {
  const thisDeviceId = event.cookies.get(THIS_DEVICE_COOKIE) || null;
  return {
    ...(await read<Devices>(event, "/devices")),
    /** Last known id of this browser's device; the page re-checks it in the browser. */
    thisDeviceId,
  };
}) satisfies PageServerLoad;

const id = (data: FormData) => String(data.get("id") ?? "");
/** Results of a row's buttons show next to that row. */
const row = (data: FormData) => `device:${id(data)}`;
const devicePath = (action: string) => (data: FormData) =>
  `/devices/${encodeURIComponent(id(data))}/${action}`;

/** The API's `{ form, done }` with what to say, or its failure as is. */
async function say<T>(result: Promise<T>, message: string) {
  const r = await result;
  return r && typeof r === "object" && "done" in r ? { ...r, message } : r;
}

export const actions: Actions = {
  /** Registers this browser. The subscription JSON is filled in by the page script. */
  subscribe: (event) =>
    say(
      act<Device>(event, "subscribe", "/devices/subscribe"),
      "Notifications enabled on this device.",
    ),
  rename: (event) => say(act(event, row, devicePath("rename")), "Saved."),
  test: (event) => say(act(event, row, devicePath("test")), "Test notification sent."),
  delete: (event) => say(act(event, row, devicePath("delete")), "Removed."),
};
