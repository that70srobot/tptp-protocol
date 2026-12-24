'use strict';

const API_BASE = 'https://truthpipeline.com/api/consensus/custody';
const MAX_RECEIPTS = 15;

const DEFAULT_SETTINGS = Object.freeze({
  enabled: true,
  auto_submit: false,
  submitter_label: '',
  custody_api_key: ''
});

async function getSettings() {
  const stored = await chrome.storage.local.get(Object.keys(DEFAULT_SETTINGS));
  return {
    enabled: stored.enabled !== false,
    auto_submit: stored.auto_submit === true,
    submitter_label: typeof stored.submitter_label === 'string' ? stored.submitter_label : '',
    custody_api_key: typeof stored.custody_api_key === 'string' ? stored.custody_api_key : ''
  };
}

async function saveSettings(partial = {}) {
  const cur = await getSettings();
  const next = {
    enabled: typeof partial.enabled === 'boolean' ? partial.enabled : cur.enabled,
    auto_submit: typeof partial.auto_submit === 'boolean' ? partial.auto_submit : cur.auto_submit,
    submitter_label: typeof partial.submitter_label === 'string' ? partial.submitter_label.trim().slice(0, 120) : cur.submitter_label,
    custody_api_key: typeof partial.custody_api_key === 'string' ? partial.custody_api_key.trim().slice(0, 256) : cur.custody_api_key
  };
  await chrome.storage.local.set(next);
  return next;
}

async function getReceipts() {
  const data = await chrome.storage.local.get(['recent_receipts']);
  return Array.isArray(data.recent_receipts) ? data.recent_receipts : [];
}

function summarizeReceipt(custody, linkUrl) {
  return {
    receipt_id: custody.receipt_id,
    receipt_sha384: custody.receipt_sha384 || '',
    raw_file_sha384: custody.raw_file_sha384 || '',
    file_name: custody.file_name || '',
    youtube_video_id: custody.youtube_video_id || '',
    youtube_url: custody.youtube_url || '',
    gps: custody.gps || null,
    device_make: custody.device_make || '',
    device_model: custody.device_model || '',
    trust_tier: custody.trust_tier || 'uploader_submitted',
    forensic_verdict: custody.forensic_verdict || '',
    link_url: linkUrl || `${API_BASE}/${custody.receipt_id}`,
    updated_at: custody.updated_at || new Date().toISOString()
  };
}

async function upsertReceipt(summary) {
  const list = await getReceipts();
  const filtered = list.filter((r) => r && r.receipt_id !== summary.receipt_id);
  filtered.unshift(summary);
  const capped = filtered.slice(0, MAX_RECEIPTS);
  await chrome.storage.local.set({ recent_receipts: capped });
  return capped;
}

async function handleRegisterCustody(payload = {}) {
  const settings = await getSettings();
  const headers = { 'Content-Type': 'application/json' };
  if (settings.custody_api_key) {
    headers['X-Custody-Key'] = settings.custody_api_key;
  }

  const body = {
    ...payload,
    submitter_label: String(payload.submitter_label || settings.submitter_label || '').trim().slice(0, 120)
  };

  const res = await fetch(API_BASE, {
    method: 'POST',
    headers,
    body: JSON.stringify(body)
  });
  const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
  if (!res.ok || !data.ok || !data.custody) {
    throw new Error(data.error || `Custody registration failed (HTTP ${res.status})`);
  }
  const summary = summarizeReceipt(data.custody, data.link_url);
  await upsertReceipt(summary);
  return { ok: true, custody: data.custody, link_url: summary.link_url, note: data.note || '' };
}

async function handleLinkYoutube(receiptId, youtubeUrl) {
  const rid = String(receiptId || '').trim();
  if (!/^cm_[a-f0-9]{14}$/.test(rid)) {
    throw new Error('Invalid receipt_id format.');
  }
  const settings = await getSettings();
  const headers = { 'Content-Type': 'application/json' };
  if (settings.custody_api_key) {
    headers['X-Custody-Key'] = settings.custody_api_key;
  }

  const res = await fetch(`${API_BASE}/${encodeURIComponent(rid)}/link-youtube`, {
    method: 'PATCH',
    headers,
    body: JSON.stringify({ youtube_url: String(youtubeUrl || '').trim() })
  });
  const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
  if (!res.ok || !data.ok || !data.custody) {
    throw new Error(data.error || `YouTube link failed (HTTP ${res.status})`);
  }
  const summary = summarizeReceipt(data.custody, data.link_url);
  await upsertReceipt(summary);
  return { ok: true, custody: data.custody, link_url: summary.link_url };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    try {
      if (!msg || typeof msg !== 'object') {
        sendResponse({ ok: false, error: 'Invalid message.' });
        return;
      }
      if (msg.type === 'GET_SETTINGS') {
        sendResponse({ ok: true, settings: await getSettings() });
        return;
      }
      if (msg.type === 'SAVE_SETTINGS') {
        sendResponse({ ok: true, settings: await saveSettings(msg.settings || {}) });
        return;
      }
      if (msg.type === 'GET_RECEIPTS') {
        sendResponse({ ok: true, receipts: await getReceipts() });
        return;
      }
      if (msg.type === 'REGISTER_CUSTODY') {
        sendResponse(await handleRegisterCustody(msg.payload || {}));
        return;
      }
      if (msg.type === 'LINK_YOUTUBE') {
        sendResponse(await handleLinkYoutube(msg.receipt_id, msg.youtube_url));
        return;
      }
      sendResponse({ ok: false, error: 'Unknown message type.' });
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || String(err) });
    }
  })();
  return true;
});
