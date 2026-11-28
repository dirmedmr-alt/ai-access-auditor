// AI Access Auditor for Browser — popup logic.
// Everything here runs locally in the popup; nothing is sent anywhere. The only APIs used are
// management (read other extensions' public info — name, permissions — and optionally turn one off),
// storage.local (remember the "show all" toggle) and tabs.create (open an extensions-management page).
// No host permissions are requested.
//
// Works in both Chrome-family browsers and Firefox: Firefox's native "browser.*" namespace is
// Promise-based, while its "chrome.*" compatibility alias is callback-only, so this always prefers
// "browser" when present and only falls back to "chrome" (Promise-based in modern Chrome) otherwise.
'use strict';
const api = typeof browser !== 'undefined' ? browser : chrome;
const isFirefox = typeof browser !== 'undefined';

// Extensions whose name or description names a known AI assistant/agent, or the word "agent" itself.
const AI_NAME_RE = /chat ?gpt|\bgpt[ -]?\d\b|openai|claude|anthropic|gemini|bard\b|copilot|perplexity|\bai\b.{0,15}\bassistant\b|\bassistant\b.{0,15}\bai\b|\bai[ -]?agent\b|autogpt|auto[ -]gpt|\bsider\b|monica ai|merlin ai|poe\.com|character\.ai|phind|cursor ai|codeium|tabnine|bing chat|\bchatbot\b|writesonic|jasper ai|copy\.ai|quillbot/i;

// API permissions that let an extension do more than just render a page: watch/modify traffic, read
// cookies or history, inject scripts, capture the screen, or talk to a native program.
const SENSITIVE_PERMS = ['tabs', 'webRequest', 'webRequestBlocking', 'scripting', 'cookies', 'downloads',
  'history', 'browsingData', 'debugger', 'proxy', 'clipboardRead', 'clipboardWrite', 'management', 'nativeMessaging',
  'geolocation', 'desktopCapture', 'pageCapture', 'webNavigation'];

function isBroadHost(hostPerms = []) { return hostPerms.some(h => ['<all_urls>', '*://*/*', 'http://*/*', 'https://*/*'].includes(h)); }

function riskOf(ext) {
  const broad = isBroadHost(ext.hostPermissions);
  const hot = (ext.permissions || []).filter(p => SENSITIVE_PERMS.includes(p));
  if (broad && hot.length) return 'high';
  if (broad || hot.length >= 2) return 'medium';
  return 'low';
}
function looksLikeAgent(ext) {
  if (AI_NAME_RE.test(`${ext.name} ${ext.description || ''}`)) return true;
  // not AI-branded, but behaves like one: broad reach plus more than one way to act on what it sees
  const hot = (ext.permissions || []).filter(p => SENSITIVE_PERMS.includes(p));
  return isBroadHost(ext.hostPermissions) && hot.length >= 2;
}

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const RISK_LABEL = { high: 'High access', medium: 'Medium access', low: 'Low access' };
const FALLBACK_ICON = 'data:image/svg+xml;utf8,' + encodeURIComponent(
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#999" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="4"/><path d="M8 3v18M16 3v18"/></svg>');
function iconFor(ext) {
  const list = ext.icons || [];
  const pick = list.find(i => i.size >= 24) || list[list.length - 1];
  return pick ? pick.url : FALLBACK_ICON;
}

function card(ext) {
  const risk = riskOf(ext);
  const hostChips = (ext.hostPermissions || []).slice(0, 6).map(h =>
    `<span class="chip ${isBroadHost([h]) ? 'hot' : ''}">${esc(h)}</span>`);
  const permChips = (ext.permissions || []).filter(p => SENSITIVE_PERMS.includes(p)).map(p => `<span class="chip hot">${esc(p)}</span>`);
  const chips = [...hostChips, ...permChips];
  const canDisable = ext.mayDisable && ext.enabled;
  return `<div class="card ${ext.enabled ? '' : 'off'}" data-id="${esc(ext.id)}">
    <div class="row">
      <img src="${esc(iconFor(ext))}" alt="">
      <span class="name" title="${esc(ext.name)}">${esc(ext.name)}</span>
      <span class="badge ${ext.enabled ? risk : 'off'}">${ext.enabled ? RISK_LABEL[risk] : 'Off'}</span>
    </div>
    ${chips.length ? `<div class="chips">${chips.join('')}</div>` : ''}
    <div class="acts">
      ${canDisable ? `<button class="danger" data-act="disable">Turn off</button>` : (!ext.enabled && ext.mayDisable ? `<button data-act="enable">Turn on</button>` : '')}
      <button data-act="manage">Manage…</button>
    </div>
  </div>`;
}

async function render() {
  const showAll = document.getElementById('showAll').checked;
  const all = (await api.management.getAll()).filter(e => e.id !== api.runtime.id && e.type === 'extension');
  const list = (showAll ? all : all.filter(looksLikeAgent)).sort((a, b) => {
    const order = { high: 0, medium: 1, low: 2 };
    const ra = a.enabled ? order[riskOf(a)] : 3, rb = b.enabled ? order[riskOf(b)] : 3;
    return ra - rb || a.name.localeCompare(b.name);
  });
  const el = document.getElementById('list');
  if (!list.length) {
    el.innerHTML = `<div class="empty"><b>${all.length ? 'Nothing matches' : 'No other extensions'}</b>${
      all.length ? 'None of your extensions look like an AI agent right now. Turn on "Show every extension" to see them all.'
        : 'This browser has no other extensions installed.'}</div>`;
    return;
  }
  el.innerHTML = list.map(card).join('');
  // extension-page CSP forbids inline onerror="…", so the icon fallback is wired up here instead
  el.querySelectorAll('img').forEach(img => { img.onerror = () => { img.onerror = null; img.src = FALLBACK_ICON; }; });
}

document.getElementById('showAll').addEventListener('change', async () => {
  await api.storage.local.set({ showAll: document.getElementById('showAll').checked });
  render();
});
document.getElementById('list').addEventListener('click', async e => {
  const btn = e.target.closest('button[data-act]');
  if (!btn) return;
  const id = btn.closest('[data-id]').dataset.id;
  if (btn.dataset.act === 'manage') return api.tabs.create({ url: isFirefox ? 'about:addons' : `chrome://extensions/?id=${id}` });
  if (btn.dataset.act === 'disable') { await api.management.setEnabled(id, false); return render(); }
  if (btn.dataset.act === 'enable') { await api.management.setEnabled(id, true); return render(); }
});

(async () => {
  const { showAll } = await api.storage.local.get('showAll');
  document.getElementById('showAll').checked = !!showAll;
  render();
})();
