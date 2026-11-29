import type { NoticeKind } from "#lib/types.ts";

/** How a notice looks: its colour and icon. */
export type Look = "done" | "failed" | "denied" | "down" | "stale" | "idle";

/** What the main button does. */
export type Action = "sign-in" | "retry" | "switch-account" | "home" | "open";

export interface NoticeText {
  heading: string;
  body: string;
  look: Look;
  /** None when there is nothing useful to do from here. */
  action?: Action;
  /** Label for `detail`, when this kind has one. */
  detail?: string;
  /** `detail` is worth copying (to hand to an administrator). */
  copy?: boolean;
}

/** What each kind of notice says. Rust only says which one happened. */
export const NOTICES: Record<NoticeKind, NoticeText> = {
  "signed-out": {
    heading: "Signed out",
    body: "You have signed out of Countersign on this browser.",
    look: "done",
    action: "sign-in",
  },
  "sign-out-refused": {
    heading: "Still signed in",
    body: "The sign-out form was out of date, so nothing changed. Reload the page and sign out again.",
    look: "stale",
    action: "home",
  },
  "no-idp": {
    heading: "Sign-in unavailable",
    body: "No identity provider is configured, so nobody can sign in. An administrator can set one up.",
    look: "down",
  },
  "idp-unreachable": {
    heading: "Sign-in unavailable",
    body: "The identity provider could not be reached. Try again in a moment.",
    look: "down",
    action: "retry",
  },
  "sign-in-expired": {
    heading: "Sign-in expired",
    body: "The sign-in took too long or was started in another browser. Start it again.",
    look: "failed",
    action: "retry",
  },
  "sign-in-refused": {
    heading: "Sign-in failed",
    body: "The identity provider refused the sign-in.",
    look: "failed",
    action: "retry",
    detail: "The identity provider said",
  },
  "sign-in-incomplete": {
    heading: "Sign-in failed",
    body: "The identity provider sent back an incomplete answer.",
    look: "failed",
    action: "retry",
  },
  "sign-in-unverified": {
    heading: "Sign-in failed",
    body: "The answer from the identity provider could not be verified.",
    look: "failed",
    action: "retry",
  },
  "unknown-identity": {
    heading: "No access",
    body: "You signed in, but this identity is not a person in Countersign's configuration. An administrator can add it, or you can use another account.",
    look: "denied",
    action: "switch-account",
    detail: "Identity to add",
    copy: true,
  },
  "no-role": {
    heading: "No access",
    body: "You signed in, but you are suspended or hold no role in Countersign. Ask an administrator, or use another account.",
    look: "denied",
    action: "switch-account",
  },
};

/** For a visit with no notice left to show: it expired, or nothing happened. */
export const NOTHING: NoticeText = {
  heading: "Nothing to show here",
  body: "This page tells you how signing in or out went. That was a while ago, or never happened in this browser.",
  look: "idle",
  action: "open",
};

export const ACTION_LABELS: Record<Action, string> = {
  "sign-in": "Sign in again",
  retry: "Try again",
  "switch-account": "Use another account",
  home: "Back to requests",
  open: "Go to Countersign",
};
