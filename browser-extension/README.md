# AI Access Auditor for Browser

A companion to the [desktop app](../README.md), for access that lives in the browser instead of on disk: AI
chat extensions, "browse and act" agents, and anything else installed as a browser extension.

## What it does

Opens as a popup and lists your other installed extensions, flagging the ones that look like an AI agent —
by name (ChatGPT, Claude, Gemini, Copilot, Perplexity, and similar) or by behavior (broad access to every
site plus the ability to read your tabs, cookies, or network requests, even under a generic name). Each one
shows its permissions and a risk level, with a button to turn it off or open it in your browser's extensions
page.

Turn on **"Show every extension"** to see the rest too, not just the AI-looking ones.

## Privacy

Everything happens locally, in the popup. The only API used is `chrome.management` (to list and enable/disable
other extensions) and `chrome.storage.local` (to remember whether "Show every extension" is on). No host
permissions are requested, no network request is ever made, and nothing is sent anywhere.

## Installing it (unpacked, for now)

This isn't published to a web store yet. To try it:

**Chrome, Brave, Edge, or any other Chromium browser:**

1. Open `chrome://extensions` (or `brave://extensions`, `edge://extensions`).
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and select this `browser-extension/` folder.
4. Click the shield icon in your toolbar to open it.

**Firefox:**

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…** and select `manifest.json` inside this folder.
3. Click the shield icon in your toolbar to open it.

This temporary-load method resets when Firefox restarts; a permanent install needs the extension signed by
Mozilla, which this repository doesn't do yet.

## Files

- `manifest.json` — Manifest V3, two permissions (`management`, `storage`), no background script. Includes
  `browser_specific_settings` so Firefox has a stable extension ID; Chrome ignores that key.
- `popup.html` / `popup.js` — the entire UI and logic; runs fresh each time the popup opens. Uses Firefox's
  native, Promise-based `browser.*` API when present, and `chrome.*` otherwise (also Promise-based in modern
  Chrome) — see the comment at the top of `popup.js`.
- `icons/` — generated from the desktop app's icon (`desktop/build/icon.png`).

## Testing notes

The Chrome/Brave path (default view, the "show every extension" toggle, turning an extension off and back
on, the permission chips and risk scoring) was verified end to end in a real headless Brave session against
two throwaway fixture extensions. The Firefox-specific code path (the `browser.*` branch, and the
`about:addons` link `Manage…` opens there) is written to the documented API and cross-checked against MDN,
but **has not been run in an actual Firefox** — this machine doesn't have it installed. If you try it in
Firefox and something's off, that's the part to look at first.
