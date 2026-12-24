'use strict';

import {
  analyzeAuthenticity,
  computeSha384Hex,
  parseIsoBmffForensics
} from './forensics-engine.js';

const MAX_LOCAL_BYTES = 512 * 1024 * 1024;
const $ = (id) => document.getElementById(id);

let selected = null;

function sendMsg(msg) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (chrome.runtime.lastError) {
        resolve({ ok: false, error: chrome.runtime.lastError.message });
      } else {
        resolve(resp || { ok: false, error: 'Empty response.' });
      }
    });
  });
}

function setStatus(el, text, kind = '') {
  el.textContent = text;
  el.className = 'status' + (kind ? ` ${kind}` : '');
}

function renderReceipts(receipts) {
  const wrap = $('receiptsList');
  wrap.innerHTML = '';
  if (!receipts || !receipts.length) {
    const empty = document.createElement('div');
    empty.className = 'status';
    empty.textContent = 'No receipts yet.';
    wrap.appendChild(empty);
    return;
  }

  for (const r of receipts) {
    const card = document.createElement('div');
    card.className = 'receipt-item';

    const top = document.createElement('div');
    top.className = 'receipt-top';
    const link = document.createElement('a');
    link.href = `https://truthpipeline.com/api/consensus/custody/${encodeURIComponent(r.receipt_id)}`;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.className = 'mono';
    link.textContent = `${r.receipt_id} ↗`;
    const badge = document.createElement('span');
    badge.className = 'mono';
    badge.style.fontSize = '10px';
    badge.style.color = r.youtube_video_id ? '#86efac' : '#fde68a';
    badge.textContent = r.youtube_video_id ? `YT ${r.youtube_video_id}` : 'UNLINKED';
    top.append(link, badge);

    const meta = document.createElement('div');
    meta.style.color = '#cbd5e1';
    const gpsText = r.gps && Number.isFinite(Number(r.gps.lat))
      ? `📍 ${Number(r.gps.lat).toFixed(4)}, ${Number(r.gps.lon).toFixed(4)}`
      : 'No GPS';
    meta.textContent = `${r.file_name || 'Video'} · ${gpsText}`;
    card.append(top, meta);

    if (!r.youtube_video_id) {
      const row = document.createElement('div');
      row.className = 'link-row';
      const inp = document.createElement('input');
      inp.type = 'text';
      inp.placeholder = 'Paste YouTube URL / ID';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn';
      btn.textContent = 'Link YT';
      btn.addEventListener('click', async () => {
        const yt = inp.value.trim();
        if (!yt) return;
        btn.disabled = true;
        const resp = await sendMsg({ type: 'LINK_YOUTUBE', receipt_id: r.receipt_id, youtube_url: yt });
        if (resp.ok) {
          await loadReceipts();
        } else {
          btn.disabled = false;
          setStatus($('manualStatus'), resp.error || 'Link failed.', 'err');
        }
      });
      row.append(inp, btn);
      card.appendChild(row);
    }

    wrap.appendChild(card);
  }
}

async function loadReceipts() {
  const resp = await sendMsg({ type: 'GET_RECEIPTS' });
  if (resp.ok) renderReceipts(resp.receipts || []);
}

async function loadSettings() {
  const resp = await sendMsg({ type: 'GET_SETTINGS' });
  if (!resp.ok || !resp.settings) return;
  $('optEnabled').checked = resp.settings.enabled !== false;
  $('optAutoSubmit').checked = resp.settings.auto_submit === true;
  $('optLabel').value = resp.settings.submitter_label || '';
  $('optKey').value = resp.settings.custody_api_key || '';
}

async function handleFile(file) {
  if (!file) return;
  if (file.size > MAX_LOCAL_BYTES) {
    selected = null;
    $('btnManualReg').disabled = true;
    setStatus($('manualStatus'), 'File exceeds 512 MB browser RAM cap. Use /forensics or CLI.', 'err');
    return;
  }
  setStatus($('manualStatus'), `Hashing & parsing ${file.name} locally…`);
  try {
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    const parsed = parseIsoBmffForensics(bytes);
    const analysis = analyzeAuthenticity(parsed);
    const sha384 = await computeSha384Hex(bytes);
    selected = { fileName: file.name, fileSize: file.size || 0, parsed, analysis, sha384 };
    const m = parsed.metadata || {};
    const gpsTxt = m.gps ? `GPS ${Number(m.gps.latitude).toFixed(4)}, ${Number(m.gps.longitude).toFixed(4)}` : 'No GPS in file';
    setStatus($('manualStatus'), `Ready: ${file.name} · ${sha384.slice(0, 12)}… · ${gpsTxt}`, 'ok');
    $('btnManualReg').disabled = false;
  } catch (err) {
    selected = null;
    $('btnManualReg').disabled = true;
    setStatus($('manualStatus'), `Parse error: ${err?.message || String(err)}`, 'err');
  }
}

const dz = $('dropZone');
dz.addEventListener('click', () => $('fileInput').click());
dz.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('fileInput').click(); } });
dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('drag'); });
dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
dz.addEventListener('drop', (e) => {
  e.preventDefault();
  dz.classList.remove('drag');
  if (e.dataTransfer?.files?.[0]) handleFile(e.dataTransfer.files[0]);
});
$('fileInput').addEventListener('change', (e) => {
  if (e.target.files?.[0]) handleFile(e.target.files[0]);
});

$('btnManualReg').addEventListener('click', async () => {
  if (!selected) return;
  $('btnManualReg').disabled = true;
  setStatus($('manualStatus'), 'Submitting ~2 KB metadata JSON…');
  const m = selected.parsed?.metadata || {};
  const payload = {
    raw_file_sha384: selected.sha384,
    file_name: selected.fileName,
    file_size_bytes: selected.fileSize,
    device_make: m.make || '',
    device_model: m.model || '',
    device_os: m.ios_version || '',
    creation_timestamp: m.creation_timestamp || '',
    video_codec: m.video_codec || '',
    audio_codec: m.audio_codec || '',
    resolution: m.resolution || '',
    duration_sec: m.duration_sec ?? null,
    encoder: m.encoder || '',
    forensic_verdict: selected.analysis?.verdict || '',
    youtube_url: $('manualYt').value.trim()
  };
  if (m.gps && Number.isFinite(Number(m.gps.latitude)) && Number.isFinite(Number(m.gps.longitude))) {
    payload.gps_lat = Number(m.gps.latitude);
    payload.gps_lon = Number(m.gps.longitude);
    if (m.gps.altitude_m !== null && m.gps.altitude_m !== undefined && Number.isFinite(Number(m.gps.altitude_m))) {
      payload.gps_alt = Number(m.gps.altitude_m);
    }
  }
  const resp = await sendMsg({ type: 'REGISTER_CUSTODY', payload });
  $('btnManualReg').disabled = false;
  if (!resp.ok) {
    setStatus($('manualStatus'), resp.error || 'Failed to register metadata.', 'err');
  } else {
    setStatus($('manualStatus'), `Registered ${resp.custody.receipt_id}${resp.custody.youtube_video_id ? ' · Linked ✓' : ' (unlinked)'}`, 'ok');
    await loadReceipts();
  }
});

$('btnSaveSettings').addEventListener('click', async () => {
  const resp = await sendMsg({
    type: 'SAVE_SETTINGS',
    settings: {
      enabled: $('optEnabled').checked,
      auto_submit: $('optAutoSubmit').checked,
      submitter_label: $('optLabel').value.trim(),
      custody_api_key: $('optKey').value.trim()
    }
  });
  if (resp.ok) setStatus($('settingsStatus'), 'Settings saved ✓', 'ok');
  else setStatus($('settingsStatus'), resp.error || 'Failed to save settings.', 'err');
});

loadSettings();
loadReceipts();
