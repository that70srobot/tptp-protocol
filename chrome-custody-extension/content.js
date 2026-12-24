'use strict';

(() => {
  const MAX_LOCAL_BYTES = 512 * 1024 * 1024; // 512 MB guard for browser RAM
  const VIDEO_EXT_RE = /\.(mov|mp4|m4v)$/i;
  const YT_ID_RE = /^[A-Za-z0-9_-]{11}$/;
  const YT_URL_SCAN_RE = /https?:\/\/(?:youtu\.be\/|(?:www\.|m\.)?youtube\.com\/(?:watch\?v=|shorts\/|live\/))([A-Za-z0-9_-]{11})/g;
  const HOST_ID = 'tp-custody-shield-host';

  let enginePromise = null;
  let hudState = {
    fileName: '',
    fileSize: 0,
    sha384: '',
    parsed: null,
    analysis: null,
    detectedYtId: '',
    manualYtInput: '',
    receipt: null,
    status: '',
    error: '',
    busy: false,
    autoSubmittedForSha: '',
    autoLinkedReceiptYt: ''
  };
  let ui = null;
  let pollTimer = null;
  let observer = null;

  function loadEngine() {
    if (!enginePromise) {
      enginePromise = import(chrome.runtime.getURL('forensics-engine.js'));
    }
    return enginePromise;
  }

  function sendMsg(msg) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(msg, (resp) => {
          if (chrome.runtime.lastError) {
            resolve({ ok: false, error: chrome.runtime.lastError.message });
          } else {
            resolve(resp || { ok: false, error: 'Empty response from extension worker.' });
          }
        });
      } catch (err) {
        resolve({ ok: false, error: err?.message || String(err) });
      }
    });
  }

  function isCandidateVideoFile(file) {
    if (!file || !file.name) return false;
    if (VIDEO_EXT_RE.test(file.name)) return true;
    return file.type === 'video/quicktime' || file.type === 'video/mp4';
  }

  function scanRootForYoutubeId(root, foundSet) {
    if (!root) return;
    try {
      const links = root.querySelectorAll ? root.querySelectorAll('a[href]') : [];
      for (const a of links) {
        const href = String(a.getAttribute('href') || a.href || '');
        YT_URL_SCAN_RE.lastIndex = 0;
        let m;
        while ((m = YT_URL_SCAN_RE.exec(href)) !== null) {
          if (YT_ID_RE.test(m[1])) foundSet.add(m[1]);
        }
      }
      // Also inspect visible text in upload dialog elements for youtu.be/<id>
      const dialogEls = root.querySelectorAll ? root.querySelectorAll('ytcp-uploads-dialog, ytcp-video-info, ytcp-video-share-dialog, [href*="youtu.be"]') : [];
      for (const el of dialogEls) {
        const txt = String(el.textContent || '');
        if (txt.includes('youtu.be/') || txt.includes('youtube.com/watch')) {
          YT_URL_SCAN_RE.lastIndex = 0;
          let m;
          while ((m = YT_URL_SCAN_RE.exec(txt)) !== null) {
            if (YT_ID_RE.test(m[1])) foundSet.add(m[1]);
          }
        }
      }
      const all = root.querySelectorAll ? root.querySelectorAll('*') : [];
      for (let i = 0; i < Math.min(all.length, 4000); i++) {
        const sr = all[i].shadowRoot;
        if (sr && sr !== ui?.shadow) {
          scanRootForYoutubeId(sr, foundSet);
        }
      }
    } catch {}
  }

  function detectYoutubeVideoId() {
    const pathMatch = location.pathname.match(/^\/video\/([A-Za-z0-9_-]{11})(?:\/|$)/);
    if (pathMatch && YT_ID_RE.test(pathMatch[1])) return pathMatch[1];

    const found = new Set();
    scanRootForYoutubeId(document, found);
    if (found.size === 1) return [...found][0];
    if (found.size > 1) return [...found][found.size - 1];
    return '';
  }

  function buildPayload() {
    const m = hudState.parsed?.metadata || {};
    const ytTarget = hudState.manualYtInput.trim() || hudState.detectedYtId || '';
    const payload = {
      raw_file_sha384: hudState.sha384,
      file_name: hudState.fileName,
      file_size_bytes: hudState.fileSize,
      device_make: m.make || '',
      device_model: m.model || '',
      device_os: m.ios_version || '',
      creation_timestamp: m.creation_timestamp || '',
      video_codec: m.video_codec || '',
      audio_codec: m.audio_codec || '',
      resolution: m.resolution || '',
      duration_sec: m.duration_sec ?? null,
      encoder: m.encoder || '',
      forensic_verdict: hudState.analysis?.verdict || '',
      youtube_url: ytTarget
    };
    if (m.gps && Number.isFinite(Number(m.gps.latitude)) && Number.isFinite(Number(m.gps.longitude))) {
      payload.gps_lat = Number(m.gps.latitude);
      payload.gps_lon = Number(m.gps.longitude);
      if (m.gps.altitude_m !== null && m.gps.altitude_m !== undefined && Number.isFinite(Number(m.gps.altitude_m))) {
        payload.gps_alt = Number(m.gps.altitude_m);
      }
    }
    return payload;
  }

  async function registerCustody() {
    if (!hudState.sha384 || hudState.busy) return;
    hudState.busy = true;
    hudState.error = '';
    hudState.status = 'Sending ~2 KB metadata JSON to TruthPipeline…';
    renderHud();

    const resp = await sendMsg({ type: 'REGISTER_CUSTODY', payload: buildPayload() });
    hudState.busy = false;
    if (!resp.ok) {
      hudState.error = resp.error || 'Registration failed.';
      hudState.status = '';
    } else {
      hudState.receipt = resp.custody;
      hudState.status = resp.custody.youtube_video_id
        ? `Linked ✓ to ${resp.custody.youtube_video_id}`
        : 'Registered unlinked — waiting for YouTube Studio video ID…';
    }
    renderHud();
  }

  async function linkYoutube(targetYt) {
    const receiptId = hudState.receipt?.receipt_id;
    const ytUrl = String(targetYt || hudState.manualYtInput || hudState.detectedYtId || '').trim();
    if (!receiptId || !ytUrl || hudState.busy) return;
    hudState.busy = true;
    hudState.error = '';
    hudState.status = 'Linking YouTube video ID to custody receipt…';
    renderHud();

    const resp = await sendMsg({
      type: 'LINK_YOUTUBE',
      receipt_id: receiptId,
      youtube_url: ytUrl
    });
    hudState.busy = false;
    if (!resp.ok) {
      hudState.error = resp.error || 'Failed to link YouTube ID.';
      hudState.status = '';
    } else {
      hudState.receipt = resp.custody;
      hudState.status = `Linked ✓ to ${resp.custody.youtube_video_id}`;
    }
    renderHud();
  }

  function ensureHud() {
    if (ui && document.getElementById(HOST_ID)) return ui;
    const host = document.createElement('div');
    host.id = HOST_ID;
    host.style.cssText = 'position:fixed;right:18px;bottom:18px;z-index:2147483647;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;';
    const shadow = host.attachShadow({ mode: 'open' });

    shadow.innerHTML = `
      <style>
        .card {
          width: 340px;
          max-width: calc(100vw - 32px);
          background: rgba(7, 11, 18, 0.96);
          color: #eaf6ff;
          border: 1px solid rgba(0, 240, 255, 0.45);
          border-radius: 14px;
          box-shadow: 0 22px 50px -20px rgba(0, 0, 0, 0.92);
          overflow: hidden;
          font-size: 12px;
          line-height: 1.45;
        }
        .hdr {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 8px;
          padding: 9px 12px;
          background: rgba(12, 24, 42, 0.95);
          border-bottom: 1px solid rgba(56, 189, 248, 0.25);
          font-weight: 800;
          font-size: 12px;
        }
        .hdr-left { display: flex; align-items: center; gap: 6px; color: #a5f3fc; }
        .dot { width: 8px; height: 8px; border-radius: 999px; background: #34d399; box-shadow: 0 0 8px #34d399; }
        .close {
          background: transparent; border: none; color: #94a3b8; cursor: pointer;
          font-size: 15px; line-height: 1; padding: 2px 5px; border-radius: 6px;
        }
        .close:hover { color: #fff; background: rgba(148, 163, 184, 0.18); }
        .body { padding: 11px 12px; display: grid; gap: 8px; }
        .kv { display: grid; grid-template-columns: 76px 1fr; gap: 4px 8px; font-size: 11px; }
        .k { color: #7dd3fc; font-family: ui-monospace, Menlo, monospace; text-transform: uppercase; font-size: 10px; }
        .v { color: #f8fafc; word-break: break-word; font-weight: 600; }
        .v.mono { font-family: ui-monospace, Menlo, monospace; color: #6ee7b7; }
        .v.gps { color: #86efac; font-family: ui-monospace, Menlo, monospace; }
        .input {
          width: 100%; box-sizing: border-box; padding: 6px 8px; border-radius: 8px;
          background: #040811; color: #eaf6ff; border: 1px solid rgba(148, 163, 184, 0.35);
          font-size: 11px; font-family: ui-monospace, Menlo, monospace;
        }
        .input:focus { outline: none; border-color: #00f0ff; }
        .row { display: flex; gap: 6px; flex-wrap: wrap; }
        .btn {
          flex: 1; padding: 7px 10px; border-radius: 8px; font-weight: 700; font-size: 11.5px;
          cursor: pointer; border: 1px solid rgba(52, 211, 153, 0.65);
          background: rgba(16, 185, 129, 0.22); color: #a7f3d0;
        }
        .btn:hover:not(:disabled) { background: rgba(16, 185, 129, 0.35); color: #fff; }
        .btn:disabled { opacity: 0.55; cursor: not-allowed; }
        .btn.sec {
          border-color: rgba(0, 240, 255, 0.55); background: rgba(0, 240, 255, 0.14); color: #a5f3fc;
        }
        .note { font-size: 11px; color: #9bb4cc; }
        .ok { color: #86efac; font-size: 11px; font-weight: 700; }
        .err { color: #fda4af; font-size: 11px; font-weight: 700; }
        .receipt {
          padding: 8px; border-radius: 8px; background: rgba(6, 78, 59, 0.35);
          border: 1px solid rgba(52, 211, 153, 0.55); display: grid; gap: 4px; font-size: 11px;
        }
        a { color: #67e8f9; text-decoration: none; font-weight: 700; }
        a:hover { text-decoration: underline; }
      </style>
      <div class="card">
        <div class="hdr">
          <div class="hdr-left"><span class="dot"></span><span>TruthPipeline Custody Shield</span></div>
          <button type="button" class="close" id="closeBtn" title="Dismiss">×</button>
        </div>
        <div class="body">
          <div class="kv">
            <span class="k">File</span><span class="v" id="fileVal">—</span>
            <span class="k">SHA-384</span><span class="v mono" id="shaVal">—</span>
            <span class="k">Verdict</span><span class="v" id="verdictVal">—</span>
            <span class="k">Device</span><span class="v" id="deviceVal">—</span>
            <span class="k">GPS</span><span class="v gps" id="gpsVal">—</span>
            <span class="k">YT Video</span><span class="v mono" id="ytVal">Waiting…</span>
          </div>
          <input id="ytInput" class="input" type="text" placeholder="Optional YouTube URL or 11-char ID" />
          <div class="row">
            <button type="button" class="btn" id="regBtn">🛡 Register Custody Metadata</button>
            <button type="button" class="btn sec" id="linkBtn" style="display:none;">Link YouTube URL</button>
          </div>
          <div id="statusEl" class="note">0 video bytes uploaded — metadata JSON only (~2 KB).</div>
          <div id="receiptEl" class="receipt" style="display:none;"></div>
        </div>
      </div>
    `;

    shadow.getElementById('closeBtn').addEventListener('click', () => {
      host.remove();
      ui = null;
      stopWatchingYoutube();
    });
    const ytInput = shadow.getElementById('ytInput');
    ytInput.addEventListener('input', () => {
      hudState.manualYtInput = ytInput.value;
    });
    shadow.getElementById('regBtn').addEventListener('click', () => registerCustody());
    shadow.getElementById('linkBtn').addEventListener('click', () => linkYoutube());

    document.documentElement.appendChild(host);
    ui = {
      host,
      shadow,
      fileVal: shadow.getElementById('fileVal'),
      shaVal: shadow.getElementById('shaVal'),
      verdictVal: shadow.getElementById('verdictVal'),
      deviceVal: shadow.getElementById('deviceVal'),
      gpsVal: shadow.getElementById('gpsVal'),
      ytVal: shadow.getElementById('ytVal'),
      ytInput,
      regBtn: shadow.getElementById('regBtn'),
      linkBtn: shadow.getElementById('linkBtn'),
      statusEl: shadow.getElementById('statusEl'),
      receiptEl: shadow.getElementById('receiptEl')
    };
    return ui;
  }

  function renderHud() {
    const u = ensureHud();
    u.fileVal.textContent = hudState.fileName || '—';
    u.shaVal.textContent = hudState.sha384 ? `${hudState.sha384.slice(0, 20)}…` : 'Hashing locally…';
    u.verdictVal.textContent = hudState.analysis?.label || hudState.analysis?.verdict || '—';

    const m = hudState.parsed?.metadata || {};
    const dev = [m.make, m.model, m.ios_version ? `iOS ${m.ios_version}` : ''].filter(Boolean).join(' · ');
    u.deviceVal.textContent = dev || 'Not present';

    if (m.gps && Number.isFinite(Number(m.gps.latitude))) {
      u.gpsVal.textContent = `${Number(m.gps.latitude).toFixed(5)}, ${Number(m.gps.longitude).toFixed(5)}`;
    } else {
      u.gpsVal.textContent = 'No GPS in file';
    }

    u.ytVal.textContent = hudState.receipt?.youtube_video_id
      ? `${hudState.receipt.youtube_video_id} (Linked ✓)`
      : (hudState.detectedYtId || 'Waiting for Studio URL…');

    u.regBtn.disabled = hudState.busy || !hudState.sha384;
    if (hudState.receipt && !hudState.receipt.youtube_video_id) {
      u.regBtn.style.display = 'none';
      u.linkBtn.style.display = 'inline-block';
      u.linkBtn.disabled = hudState.busy || !(hudState.manualYtInput.trim() || hudState.detectedYtId);
    } else if (hudState.receipt && hudState.receipt.youtube_video_id) {
      u.regBtn.style.display = 'none';
      u.linkBtn.style.display = 'none';
    } else {
      u.regBtn.style.display = 'inline-block';
      u.linkBtn.style.display = 'none';
    }

    if (hudState.error) {
      u.statusEl.className = 'err';
      u.statusEl.textContent = hudState.error;
    } else if (hudState.status) {
      u.statusEl.className = 'ok';
      u.statusEl.textContent = hudState.status;
    } else {
      u.statusEl.className = 'note';
      u.statusEl.textContent = '0 video bytes uploaded — metadata JSON only (~2 KB).';
    }

    if (hudState.receipt) {
      const r = hudState.receipt;
      const url = `https://truthpipeline.com/api/consensus/custody/${encodeURIComponent(r.receipt_id)}`;
      u.receiptEl.style.display = 'grid';
      u.receiptEl.innerHTML = '';

      const line1 = document.createElement('div');
      line1.textContent = `Receipt: ${r.receipt_id}`;
      line1.style.fontFamily = 'ui-monospace, Menlo, monospace';
      line1.style.color = '#a7f3d0';
      line1.style.fontWeight = '700';

      const line2 = document.createElement('div');
      line2.textContent = r.youtube_video_id
        ? `Linked ✓ · YouTube ${r.youtube_video_id}`
        : 'Pending YouTube ID (auto-links when detected)';

      const a = document.createElement('a');
      a.href = url;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = 'Verify Custody Receipt ↗';

      u.receiptEl.append(line1, line2, a);
    } else {
      u.receiptEl.style.display = 'none';
    }
  }

  function startWatchingYoutube() {
    const check = async () => {
      const found = detectYoutubeVideoId();
      if (found && found !== hudState.detectedYtId) {
        hudState.detectedYtId = found;
        if (ui) renderHud();
      }
      // Auto-link if receipt already exists unlinked and we just detected the YouTube ID
      if (
        hudState.receipt &&
        !hudState.receipt.youtube_video_id &&
        hudState.detectedYtId &&
        hudState.autoLinkedReceiptYt !== `${hudState.receipt.receipt_id}|${hudState.detectedYtId}` &&
        !hudState.busy
      ) {
        hudState.autoLinkedReceiptYt = `${hudState.receipt.receipt_id}|${hudState.detectedYtId}`;
        await linkYoutube(hudState.detectedYtId);
      }
    };
    if (!pollTimer) {
      pollTimer = setInterval(check, 1500);
    }
    if (!observer) {
      observer = new MutationObserver(() => { check(); });
      observer.observe(document.documentElement, { childList: true, subtree: true });
    }
    check();
  }

  function stopWatchingYoutube() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
    if (observer) { observer.disconnect(); observer = null; }
  }

  async function processFile(file) {
    const settingsResp = await sendMsg({ type: 'GET_SETTINGS' });
    const settings = settingsResp.ok && settingsResp.settings ? settingsResp.settings : { enabled: true, auto_submit: false };
    if (!settings.enabled) return;

    hudState = {
      fileName: file.name,
      fileSize: file.size || 0,
      sha384: '',
      parsed: null,
      analysis: null,
      detectedYtId: detectYoutubeVideoId(),
      manualYtInput: '',
      receipt: null,
      status: '',
      error: '',
      busy: false,
      autoSubmittedForSha: '',
      autoLinkedReceiptYt: ''
    };

    if (file.size > MAX_LOCAL_BYTES) {
      hudState.error = `File is ${(file.size / 1048576).toFixed(0)} MB (local browser cap is 512 MB). Use the CLI or /forensics for huge files.`;
      renderHud();
      return;
    }

    hudState.status = `Inspecting ${file.name} locally in browser RAM…`;
    renderHud();
    startWatchingYoutube();

    try {
      const engine = await loadEngine();
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      const parsed = engine.parseIsoBmffForensics(bytes);
      const analysis = engine.analyzeAuthenticity(parsed);
      const sha384 = await engine.computeSha384Hex(bytes);

      hudState.parsed = parsed;
      hudState.analysis = analysis;
      hudState.sha384 = sha384;
      hudState.status = 'Ready — click Register Custody Metadata (0 video bytes uploaded).';
      hudState.detectedYtId = detectYoutubeVideoId() || hudState.detectedYtId;
      renderHud();

      if (settings.auto_submit && hudState.autoSubmittedForSha !== sha384) {
        hudState.autoSubmittedForSha = sha384;
        await registerCustody();
      }
    } catch (err) {
      hudState.error = `Local parse error: ${err?.message || String(err)}`;
      hudState.status = '';
      renderHud();
    }
  }

  document.addEventListener('change', (ev) => {
    const path = typeof ev.composedPath === 'function' ? ev.composedPath() : [ev.target];
    for (const el of path) {
      if (el && el.tagName === 'INPUT' && el.type === 'file' && el.files && el.files.length) {
        for (const f of el.files) {
          if (isCandidateVideoFile(f)) {
            processFile(f);
            break;
          }
        }
        break;
      }
    }
  }, { capture: true });

  document.addEventListener('drop', (ev) => {
    const files = ev.dataTransfer?.files;
    if (!files || !files.length) return;
    for (const f of files) {
      if (isCandidateVideoFile(f)) {
        processFile(f);
        break;
      }
    }
  }, { capture: true });
})();
