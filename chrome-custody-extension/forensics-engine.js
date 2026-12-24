/**
 * SuperStack & TruthPipeline — Zero-Upload iPhone Video Forensic Engine
 * Pure strict ESM JavaScript (zero dependencies; works identically in browsers and Node.js 22+).
 *
 * Parses ISO-BMFF / Apple QuickTime (.mov / .mp4 / .m4v) atoms entirely in local memory:
 * - ftyp (major & compatible brands)
 * - mvhd (timescale, duration, QuickTime 1904-epoch creation/modification timestamps)
 * - hdlr (track handler types & names)
 * - stsd (video/audio codec FourCCs & pixel resolution)
 * - moov/meta/keys + ilst (Apple QuickTime mdta metadata: make, model, software, creationdate, GPS ISO-6709)
 * - moov/udta + udta/meta/ilst (encoder/writing app ©too, ©day, ©xyz, ©mak, ©mod, ©swr, ©nam)
 * - edts/elst (edit list splice detection)
 * - Client-side SHA-384, 1-byte tamper simulation, and court-ready FRE 902(14) proof generation.
 */
'use strict';

const QT_EPOCH_OFFSET_SEC = 2082844800; // Seconds between 1904-01-01 and 1970-01-01
const MAX_ATOM_DEPTH = 10;
const CONTAINER_ATOMS = new Set(['moov', 'trak', 'mdia', 'minf', 'stbl', 'udta', 'edts', 'dinf', 'ilst']);
const TRANSCODER_SIGNATURES = [
  { re: /\blavf[\d.]*/i, label: 'FFmpeg / libavformat (Lavf)' },
  { re: /\bffmpeg\b/i, label: 'FFmpeg' },
  { re: /\blibavcodec\b|\blibavformat\b/i, label: 'libav' },
  { re: /\bhandbrake\b/i, label: 'HandBrake' },
  { re: /\bcapcut\b/i, label: 'CapCut' },
  { re: /\bpremiere\b/i, label: 'Adobe Premiere' },
  { re: /\bdavinci\b|\bresolve\b/i, label: 'DaVinci Resolve' },
  { re: /\bobs\b/i, label: 'OBS Studio' },
  { re: /\bmp4box\b|\bgpac\b/i, label: 'GPAC / MP4Box' },
  { re: /\bx264\b|\bx265\b/i, label: 'x264 / x265 Software Encoder' },
  { re: /\binshot\b/i, label: 'InShot' },
  { re: /\btiktok\b/i, label: 'TikTok Re-encoder' },
  { re: /\binstagram\b/i, label: 'Instagram Re-encoder' }
];

const ATOM_NOTES = {
  ftyp: 'File type & brand compatibility',
  wide: 'QuickTime 64-bit placeholder',
  free: 'Padding / free space',
  skip: 'Unused padding',
  mdat: 'Raw media bitstream payload',
  moov: 'Movie metadata container',
  mvhd: 'Movie header (duration & timestamps)',
  trak: 'Track container',
  tkhd: 'Track header (dimensions)',
  edts: 'Edit list container',
  elst: 'Edit list (timeline splices)',
  mdia: 'Media container',
  mdhd: 'Media header',
  hdlr: 'Handler reference (Core Media / encoder)',
  minf: 'Media information container',
  stbl: 'Sample table container',
  stsd: 'Sample descriptions (codecs)',
  udta: 'User data metadata',
  meta: 'Metadata box (Apple mdta / iTunes)',
  keys: 'Metadata key table (com.apple.quicktime.*)',
  ilst: 'Metadata item value list',
  uuid: 'Extended UUID metadata'
};

const CODEC_LABELS = {
  hvc1: 'HEVC / H.265 (hvc1)',
  hev1: 'HEVC / H.265 (hev1)',
  avc1: 'H.264 / AVC (avc1)',
  avc3: 'H.264 / AVC (avc3)',
  apch: 'Apple ProRes 422 HQ (apch)',
  apcn: 'Apple ProRes 422 (apcn)',
  apcs: 'Apple ProRes 422 LT (apcs)',
  ap4h: 'Apple ProRes 4444 (ap4h)',
  av01: 'AV1 (av01)',
  mp4a: 'AAC Audio (mp4a)',
  apac: 'Apple Spatial Audio (apac)',
  lpcm: 'Linear PCM Audio (lpcm)',
  sowt: 'PCM Audio (sowt)',
  twos: 'PCM Audio (twos)',
  camm: 'Camera Motion Metadata (camm)',
  mebx: 'Timed Metadata (mebx)'
};

const textDecoderUtf8 = new TextDecoder('utf-8', { fatal: false });
const textDecoderLatin1 = new TextDecoder('latin1', { fatal: false });

function toUint8Array(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  throw new TypeError('Expected Uint8Array or ArrayBuffer');
}

function readFourCC(bytes, offset) {
  if (offset + 4 > bytes.length) return '';
  return textDecoderLatin1.decode(bytes.subarray(offset, offset + 4));
}

function readU32(view, offset) {
  if (offset + 4 > view.byteLength) return 0;
  return view.getUint32(offset, false);
}

function readU16(view, offset) {
  if (offset + 2 > view.byteLength) return 0;
  return view.getUint16(offset, false);
}

function readU64(view, offset) {
  if (offset + 8 > view.byteLength) return 0;
  const hi = view.getUint32(offset, false);
  const lo = view.getUint32(offset + 4, false);
  return hi * 4294967296 + lo;
}

function qtTimeToIso(qtSeconds) {
  if (!qtSeconds || !Number.isFinite(qtSeconds)) return null;
  const unixSec = qtSeconds - QT_EPOCH_OFFSET_SEC;
  if (unixSec <= 0 || unixSec > 4102444800) return null; // guard unreasonable dates (>2100)
  return new Date(unixSec * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function cleanString(str) {
  return String(str || '').replace(/\0/g, '').trim();
}

export function parseIso6709(raw) {
  const s = cleanString(raw);
  if (!s) return null;
  const m = s.match(/^([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?\/?$/);
  if (!m) return null;
  const lat = Number.parseFloat(m[1]);
  const lon = Number.parseFloat(m[2]);
  const alt = m[3] !== undefined ? Number.parseFloat(m[3]) : null;
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) return null;
  if (lat < -90 || lat > 90 || lon < -180 || lon > 180) return null;
  return {
    raw: s,
    latitude: Number(lat.toFixed(6)),
    longitude: Number(lon.toFixed(6)),
    altitude_m: alt !== null && Number.isFinite(alt) ? Number(alt.toFixed(2)) : null
  };
}

function readAtomHeader(bytes, view, offset, end) {
  if (offset + 8 > end) return null;
  let size = readU32(view, offset);
  const type = readFourCC(bytes, offset + 4);
  let headerSize = 8;

  if (size === 1) {
    if (offset + 16 > end) return null;
    size = readU64(view, offset + 8);
    headerSize = 16;
  } else if (size === 0) {
    size = end - offset;
  }

  if (!Number.isFinite(size) || size < headerSize || offset + size > end) {
    return null;
  }
  return { type, offset, size, headerSize, dataOffset: offset + headerSize, dataEnd: offset + size };
}

function decodeIlstDataValue(bytes, view, dataOffset, dataEnd) {
  if (dataOffset + 8 > dataEnd) return null;
  let pos = dataOffset;
  while (pos + 8 <= dataEnd) {
    const atom = readAtomHeader(bytes, view, pos, dataEnd);
    if (!atom) break;
    if (atom.type === 'data' && atom.dataOffset + 8 <= atom.dataEnd) {
      const typeIndicator = readU32(view, atom.dataOffset);
      const valBytes = bytes.subarray(atom.dataOffset + 8, atom.dataEnd);
      if (typeIndicator === 1 || typeIndicator === 0) {
        return cleanString(textDecoderUtf8.decode(valBytes));
      }
      if (typeIndicator === 2) {
        return cleanString(textDecoderUtf8.decode(valBytes));
      }
      return cleanString(textDecoderUtf8.decode(valBytes));
    }
    pos = atom.offset + atom.size;
  }
  return null;
}

function parseMetaBox(bytes, view, metaStart, metaEnd, result) {
  // QuickTime `meta` inside `moov` may omit the 4-byte version/flags header; ISO `meta` has it.
  let pos = metaStart;
  const probe = readAtomHeader(bytes, view, pos, metaEnd);
  if (!probe || !['hdlr', 'keys', 'ilst', 'dinf'].includes(probe.type)) {
    pos = metaStart + 4;
  }
  const keyTable = [];

  while (pos + 8 <= metaEnd) {
    const atom = readAtomHeader(bytes, view, pos, metaEnd);
    if (!atom) break;
    if (atom.type === 'keys' && atom.dataOffset + 8 <= atom.dataEnd) {
      const entryCount = readU32(view, atom.dataOffset + 4);
      let kPos = atom.dataOffset + 8;
      for (let i = 0; i < entryCount && kPos + 8 <= atom.dataEnd; i++) {
        const kSize = readU32(view, kPos);
        if (kSize < 8 || kPos + kSize > atom.dataEnd) break;
        const ns = readFourCC(bytes, kPos + 4);
        const keyName = cleanString(textDecoderUtf8.decode(bytes.subarray(kPos + 8, kPos + kSize)));
        keyTable.push({ namespace: ns, key: keyName });
        kPos += kSize;
      }
    } else if (atom.type === 'ilst') {
      let iPos = atom.dataOffset;
      while (iPos + 8 <= atom.dataEnd) {
        const item = readAtomHeader(bytes, view, iPos, atom.dataEnd);
        if (!item) break;
        const val = decodeIlstDataValue(bytes, view, item.dataOffset, item.dataEnd);
        if (val) {
          // Check numeric index (mdta keyTable lookup)
          const idx = readU32(view, iPos + 4);
          if (idx >= 1 && idx <= keyTable.length) {
            const keyName = keyTable[idx - 1].key;
            result.apple_keys[keyName] = val;
          } else {
            // Classic iTunes / ©tag FourCC
            result.udta_tags[item.type] = val;
          }
        }
        iPos = item.offset + item.size;
      }
    } else if (atom.type === 'hdlr') {
      parseHdlr(bytes, view, atom.dataOffset, atom.dataEnd, result);
    }
    pos = atom.offset + atom.size;
  }
}

function parseHdlr(bytes, view, start, end, result) {
  if (start + 24 > end) return;
  const componentType = readFourCC(bytes, start + 4);
  const handlerType = readFourCC(bytes, start + 8);
  const nameRaw = bytes.subarray(start + 24, end);
  // QuickTime sometimes writes a Pascal length byte before the handler name
  let name = '';
  if (nameRaw.length > 0 && nameRaw[0] === nameRaw.length - 1 && nameRaw[0] >= 1 && nameRaw[0] < 128) {
    name = cleanString(textDecoderLatin1.decode(nameRaw.subarray(1)));
  } else {
    name = cleanString(textDecoderUtf8.decode(nameRaw));
  }
  result.handlers.push({
    component_type: cleanString(componentType),
    handler_type: cleanString(handlerType),
    name
  });
}

function parseStsd(bytes, view, start, end, result) {
  if (start + 8 > end) return;
  const count = readU32(view, start + 4);
  let pos = start + 8;
  for (let i = 0; i < count && pos + 8 <= end; i++) {
    const entry = readAtomHeader(bytes, view, pos, end);
    if (!entry) break;
    const fourcc = entry.type;
    if (fourcc && !result.codecs.includes(fourcc)) {
      result.codecs.push(fourcc);
    }
    // VisualSampleEntry: after 8-byte header + 6 reserved + 2 data_ref_idx + 16 pre_defined/reserved => width/height u16
    if (['hvc1', 'hev1', 'avc1', 'avc3', 'apch', 'apcn', 'apcs', 'ap4h', 'av01'].includes(fourcc)) {
      if (entry.dataOffset + 28 <= entry.dataEnd) {
        const w = readU16(view, entry.dataOffset + 24);
        const h = readU16(view, entry.dataOffset + 26);
        if (w > 0 && h > 0 && !result.resolution) {
          result.resolution = { width: w, height: h };
        }
      }
    }
    pos = entry.offset + entry.size;
  }
}

export function parseIsoBmffForensics(inputBytes) {
  const bytes = toUint8Array(inputBytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  const result = {
    is_valid_isobmff: false,
    file_size_bytes: bytes.length,
    ftyp: null,
    mvhd: null,
    moov_offset: null,
    mdat_offset: null,
    handlers: [],
    codecs: [],
    resolution: null,
    edit_list_entries: 0,
    apple_keys: {},
    udta_tags: {},
    atoms: [],
    metadata: {
      make: '',
      model: '',
      ios_version: '',
      creation_timestamp: '',
      gps: null,
      lens_model: '',
      encoder: '',
      video_codec: '',
      audio_codec: '',
      duration_sec: null,
      resolution: ''
    }
  };

  const walk = (start, end, depth) => {
    if (depth > MAX_ATOM_DEPTH) return;
    let pos = start;
    let guard = 0;
    while (pos + 8 <= end && guard < 2000) {
      guard += 1;
      const atom = readAtomHeader(bytes, view, pos, end);
      if (!atom) break;

      if (depth <= 2) {
        result.atoms.push({
          type: atom.type,
          offset: atom.offset,
          size: atom.size,
          depth,
          note: ATOM_NOTES[atom.type] || 'ISO-BMFF box'
        });
      }

      if (atom.type === 'ftyp' && depth === 0 && atom.dataOffset + 8 <= atom.dataEnd) {
        result.is_valid_isobmff = true;
        const major = readFourCC(bytes, atom.dataOffset);
        const minor = readU32(view, atom.dataOffset + 4);
        const compatible = [];
        for (let b = atom.dataOffset + 8; b + 4 <= atom.dataEnd; b += 4) {
          const brand = readFourCC(bytes, b);
          if (brand) compatible.push(brand);
        }
        result.ftyp = { major_brand: major, minor_version: minor, compatible_brands: compatible };
      } else if (atom.type === 'moov' && depth === 0) {
        result.is_valid_isobmff = true;
        if (result.moov_offset === null) result.moov_offset = atom.offset;
      } else if (atom.type === 'mdat' && depth === 0) {
        result.is_valid_isobmff = true;
        if (result.mdat_offset === null) result.mdat_offset = atom.offset;
      } else if (atom.type === 'mvhd' && atom.dataOffset + 20 <= atom.dataEnd) {
        const version = bytes[atom.dataOffset];
        let creationQt = 0;
        let modQt = 0;
        let timescale = 0;
        let duration = 0;
        if (version === 1 && atom.dataOffset + 32 <= atom.dataEnd) {
          creationQt = readU64(view, atom.dataOffset + 4);
          modQt = readU64(view, atom.dataOffset + 12);
          timescale = readU32(view, atom.dataOffset + 20);
          duration = readU64(view, atom.dataOffset + 24);
        } else {
          creationQt = readU32(view, atom.dataOffset + 4);
          modQt = readU32(view, atom.dataOffset + 8);
          timescale = readU32(view, atom.dataOffset + 12);
          duration = readU32(view, atom.dataOffset + 16);
        }
        const durSec = timescale > 0 ? Number((duration / timescale).toFixed(2)) : null;
        result.mvhd = {
          version,
          timescale,
          duration_sec: durSec,
          creation_qt_raw: creationQt,
          modification_qt_raw: modQt,
          creation_time_utc: qtTimeToIso(creationQt),
          modification_time_utc: qtTimeToIso(modQt)
        };
      } else if (atom.type === 'hdlr') {
        parseHdlr(bytes, view, atom.dataOffset, atom.dataEnd, result);
      } else if (atom.type === 'stsd') {
        parseStsd(bytes, view, atom.dataOffset, atom.dataEnd, result);
      } else if (atom.type === 'elst' && atom.dataOffset + 8 <= atom.dataEnd) {
        result.edit_list_entries += readU32(view, atom.dataOffset + 4);
      } else if (atom.type === 'meta') {
        parseMetaBox(bytes, view, atom.dataOffset, atom.dataEnd, result);
      } else if (atom.type === 'udta') {
        // Parse direct ©tag children + recurse for nested meta
        let uPos = atom.dataOffset;
        while (uPos + 8 <= atom.dataEnd) {
          const uAtom = readAtomHeader(bytes, view, uPos, atom.dataEnd);
          if (!uAtom) break;
          if (uAtom.type === 'meta') {
            parseMetaBox(bytes, view, uAtom.dataOffset, uAtom.dataEnd, result);
          } else if (uAtom.type.startsWith('©') || uAtom.type === '\u00a9too' || uAtom.type === '\u00a9xyz') {
            const payload = uAtom.dataOffset + 4 <= uAtom.dataEnd
              ? cleanString(textDecoderUtf8.decode(bytes.subarray(uAtom.dataOffset + 4, uAtom.dataEnd)))
              : cleanString(textDecoderUtf8.decode(bytes.subarray(uAtom.dataOffset, uAtom.dataEnd)));
            if (payload) result.udta_tags[uAtom.type] = payload;
          }
          uPos = uAtom.offset + uAtom.size;
        }
      }

      if (CONTAINER_ATOMS.has(atom.type) && atom.type !== 'udta' && atom.type !== 'ilst') {
        walk(atom.dataOffset, atom.dataEnd, depth + 1);
      }

      pos = atom.offset + atom.size;
    }
  };

  walk(0, bytes.length, 0);

  // Consolidate metadata fields
  const ak = result.apple_keys;
  const ut = result.udta_tags;
  const make = ak['com.apple.quicktime.make'] || ut['\u00a9mak'] || '';
  const model = ak['com.apple.quicktime.model'] || ut['\u00a9mod'] || '';
  const software = ak['com.apple.quicktime.software'] || ut['\u00a9swr'] || '';
  const creation = ak['com.apple.quicktime.creationdate'] || ut['\u00a9day'] || result.mvhd?.creation_time_utc || '';
  const gpsRaw = ak['com.apple.quicktime.location.ISO6709'] || ut['\u00a9xyz'] || '';
  const encoder = ut['\u00a9too'] || '';
  const videoCodecCode = result.codecs.find((c) => ['hvc1', 'hev1', 'avc1', 'avc3', 'apch', 'apcn', 'apcs', 'ap4h', 'av01'].includes(c)) || '';
  const audioCodecCode = result.codecs.find((c) => ['mp4a', 'apac', 'lpcm', 'sowt', 'twos'].includes(c)) || '';

  result.metadata = {
    make,
    model,
    ios_version: software,
    creation_timestamp: creation,
    gps: parseIso6709(gpsRaw),
    lens_model: ak['com.apple.quicktime.camera.lens_model'] || '',
    encoder,
    video_codec: videoCodecCode ? (CODEC_LABELS[videoCodecCode] || videoCodecCode) : '',
    audio_codec: audioCodecCode ? (CODEC_LABELS[audioCodecCode] || audioCodecCode) : '',
    duration_sec: result.mvhd?.duration_sec ?? null,
    resolution: result.resolution ? `${result.resolution.width} × ${result.resolution.height}` : ''
  };

  return result;
}

export function analyzeAuthenticity(parsed) {
  const redFlags = [];
  const warnings = [];
  const positiveSignals = [];

  if (!parsed || !parsed.is_valid_isobmff) {
    return {
      verdict: 'METADATA_STRIPPED_OR_UNVERIFIED',
      label: 'Not a Valid QuickTime / MP4 Container',
      summary: 'No valid ISO-BMFF ftyp/moov/mdat atoms were detected. File may be corrupted or not an MP4/MOV video.',
      red_flags: ['Invalid or unrecognized video container header.'],
      warnings: [],
      positive_signals: []
    };
  }

  const m = parsed.metadata || {};
  const haystack = [
    m.encoder,
    ...parsed.handlers.map((h) => h.name),
    ...Object.values(parsed.udta_tags || {}),
    ...Object.values(parsed.apple_keys || {})
  ].join(' | ');

  // 1. Check transcoder / editing signatures
  const matchedTranscoders = [];
  for (const sig of TRANSCODER_SIGNATURES) {
    if (sig.re.test(haystack)) {
      matchedTranscoders.push(sig.label);
    }
  }
  if (matchedTranscoders.length > 0) {
    redFlags.push(`Re-encode / editing signature detected: ${[...new Set(matchedTranscoders)].join(', ')}.`);
  }

  // 2. Native Apple QuickTime signals
  const isQtBrand = parsed.ftyp?.major_brand === 'qt  ';
  const hasAppleMake = /^apple$/i.test(m.make);
  const hasAppleModel = /^(iphone|ipad|ipod)/i.test(m.model);
  const hasCoreMedia = parsed.handlers.some((h) => /core media/i.test(h.name));

  if (isQtBrand) positiveSignals.push("Native Apple QuickTime brand ('qt  ').");
  if (hasAppleMake && hasAppleModel) positiveSignals.push(`Authentic Apple device tags (${m.make} ${m.model}).`);
  if (m.ios_version) positiveSignals.push(`Operating system version recorded (${m.ios_version}).`);
  if (hasCoreMedia) positiveSignals.push('Core Media native track handler present.');
  if (m.gps) positiveSignals.push(`Embedded ISO-6709 GPS coordinates (${m.gps.latitude}, ${m.gps.longitude}).`);
  if (m.creation_timestamp) positiveSignals.push(`Creation timestamp present (${m.creation_timestamp}).`);

  // 3. Container layout & missing metadata checks
  const moovBeforeMdat = parsed.moov_offset !== null && parsed.mdat_offset !== null && parsed.moov_offset < parsed.mdat_offset;
  if (moovBeforeMdat) {
    warnings.push('moov atom precedes mdat (faststart/web re-mux layout — common after FFmpeg or social media upload).');
  } else if (parsed.moov_offset !== null && parsed.mdat_offset !== null) {
    positiveSignals.push('Native capture atom ordering (mdat precedes moov).');
  }

  if (!hasAppleMake || !hasAppleModel) {
    if (matchedTranscoders.length > 0) {
      redFlags.push('Native Apple QuickTime camera metadata (make/model) is absent.');
    } else {
      warnings.push('Apple QuickTime camera make/model tags are missing or stripped.');
    }
  }

  // 4. Timestamp anomalies
  if (parsed.mvhd) {
    if (parsed.mvhd.creation_qt_raw === 0) {
      warnings.push('mvhd creation_time is zeroed (1904 epoch) — typical of stripped or re-muxed video.');
    } else if (
      parsed.mvhd.modification_qt_raw > parsed.mvhd.creation_qt_raw + 60
    ) {
      warnings.push(
        `Container modified after creation (${parsed.mvhd.modification_time_utc} vs ${parsed.mvhd.creation_time_utc}).`
      );
    }
  }

  // 5. Edit-list splices
  if (parsed.edit_list_entries > 2) {
    warnings.push(`Edit list (elst) contains ${parsed.edit_list_entries} entries — possible timeline trimming or splicing.`);
  }

  let verdict = 'METADATA_STRIPPED_OR_UNVERIFIED';
  let label = 'Metadata Stripped / Unverified Origin';
  let summary = 'No overt re-encoder signature was found, but native Apple QuickTime camera provenance atoms are incomplete or stripped.';

  if (redFlags.length > 0) {
    verdict = 'REENCODED_OR_MODIFIED';
    label = 'Re-Encoded / Modified Container Detected';
    summary = 'Forensic red flags indicate this video was re-encoded, edited, or processed through non-native software after original recording.';
  } else if (isQtBrand && hasAppleMake && hasAppleModel && hasCoreMedia) {
    verdict = 'NATIVE_APPLE_ORIGIN';
    label = 'Consistent with Native Apple QuickTime Origin';
    summary = 'Atom layout, Core Media handlers, and Apple QuickTime camera metadata align with an un-transcoded iOS recording. Seal SHA-384 to lock bit-for-bit custody.';
  }

  return {
    verdict,
    label,
    summary,
    red_flags: redFlags,
    warnings,
    positive_signals: positiveSignals
  };
}

function bytesToHex(uint8) {
  let hex = '';
  for (let i = 0; i < uint8.length; i++) {
    hex += uint8[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function computeSha384Hex(inputBytes) {
  const bytes = toUint8Array(inputBytes);
  const digest = await globalThis.crypto.subtle.digest('SHA-384', bytes);
  return bytesToHex(new Uint8Array(digest));
}

export async function simulateOneByteTamper(inputBytes, originalSha384, customOffset = null) {
  const bytes = toUint8Array(inputBytes);
  if (bytes.length === 0) throw new Error('Cannot tamper with empty byte buffer.');
  const clone = new Uint8Array(bytes);
  const idx =
    customOffset !== null && Number.isInteger(customOffset) && customOffset >= 0 && customOffset < clone.length
      ? customOffset
      : Math.floor(clone.length / 2);
  const origByte = clone[idx];
  const tamperedByte = origByte ^ 0x01;
  clone[idx] = tamperedByte;
  const tamperedSha = await computeSha384Hex(clone);
  return {
    offset: idx,
    original_byte_hex: `0x${origByte.toString(16).padStart(2, '0')}`,
    tampered_byte_hex: `0x${tamperedByte.toString(16).padStart(2, '0')}`,
    original_sha384: String(originalSha384 || '').toLowerCase(),
    tampered_sha384: tamperedSha,
    verified: tamperedSha === String(originalSha384 || '').toLowerCase()
  };
}

function formatCentralTime(dateObj) {
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: 'America/Chicago',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
      timeZoneName: 'short'
    }).formatToParts(dateObj);
    const get = (t) => parts.find((p) => p.type === t)?.value || '';
    return `${get('year')}-${get('month')}-${get('day')} ${get('hour')}:${get('minute')}:${get('second')} ${get('timeZoneName')}`;
  } catch {
    return dateObj.toISOString();
  }
}

export function buildClientFre902Proof({
  fileName = 'evidence.mov',
  fileSize = 0,
  sha384 = '',
  parsed = null,
  analysis = null,
  custodianName = 'SuperStack Solutions, LLC — Zero-Upload Local Browser Forensic Verifier'
}) {
  const now = new Date();
  const utc = now.toISOString().replace(/\.\d{3}Z$/, 'Z');
  const central = formatCentralTime(now);
  const m = parsed?.metadata || {};
  const a = analysis || { verdict: 'UNANALYZED', label: 'Unanalyzed', summary: '', red_flags: [], warnings: [], positive_signals: [] };

  return {
    schema: 'superstack:fre-902-14-video:v1',
    rule_citation: 'Federal Rule of Evidence 902(14) — Certified Data Copied from an Electronic Device, Storage Medium, or File',
    verification_mode: 'Zero-Upload Client-Side Local RAM Inspection (No media bytes transmitted)',
    custodian: custodianName,
    sealed_at: { utc, central_time: central },
    file: {
      name: String(fileName || 'evidence.mov'),
      size_bytes: Number(fileSize || parsed?.file_size_bytes || 0),
      major_brand: parsed?.ftyp?.major_brand || '',
      compatible_brands: parsed?.ftyp?.compatible_brands || []
    },
    cryptographic_fingerprint: {
      algorithm: 'SHA-384 (NIST FIPS 180-4)',
      sha384: String(sha384 || '').toLowerCase()
    },
    apple_quicktime_metadata: {
      make: m.make || 'Not Present',
      model: m.model || 'Not Present',
      ios_version: m.ios_version || 'Not Present',
      creation_timestamp: m.creation_timestamp || 'Not Present',
      gps: m.gps || null,
      video_codec: m.video_codec || 'Not Present',
      audio_codec: m.audio_codec || 'Not Present',
      resolution: m.resolution || 'Not Present',
      duration_sec: m.duration_sec,
      encoder: m.encoder || 'Not Present'
    },
    forensic_assessment: {
      verdict: a.verdict,
      label: a.label,
      summary: a.summary,
      red_flags: a.red_flags || [],
      warnings: a.warnings || [],
      positive_signals: a.positive_signals || []
    },
    atom_summary: (parsed?.atoms || []).slice(0, 40),
    verification_instructions: [
      '1. Re-compute the SHA-384 digest of the original unmodified video file locally (e.g., `shasum -a 384 <file>`).',
      '2. Compare the computed 96-character hex digest against `cryptographic_fingerprint.sha384` above.',
      '3. A mismatch in even a single byte proves the file has been altered since this proof was sealed.',
      '4. Review `forensic_assessment` and `atom_summary` for container provenance signals (note: metadata analysis supplements, not replaces, witness authentication).'
    ]
  };
}

export function formatFre902ProofMarkdown(proof) {
  const m = proof.apple_quicktime_metadata || {};
  const fa = proof.forensic_assessment || {};
  const gpsLine = m.gps
    ? `${m.gps.latitude}, ${m.gps.longitude}${m.gps.altitude_m !== null ? ` (alt ${m.gps.altitude_m}m)` : ''} [${m.gps.raw}]`
    : 'Not Present';

  const lines = [
    '# FRE 902(14) Digital Video Forensic Proof & Hash Certificate',
    '',
    `> **Rule Citation:** ${proof.rule_citation}`,
    `> **Inspection Mode:** ${proof.verification_mode}`,
    `> **Custodian / Tool:** ${proof.custodian}`,
    '',
    '## 1. Seal Timestamps',
    `- **UTC:** \`${proof.sealed_at.utc}\``,
    `- **Texas Central Time:** \`${proof.sealed_at.central_time}\``,
    '',
    '## 2. File & SHA-384 Fingerprint',
    `- **Filename:** \`${proof.file.name}\``,
    `- **Size:** ${proof.file.size_bytes.toLocaleString()} bytes`,
    `- **Container Brand:** \`${proof.file.major_brand || 'unknown'}\``,
    `- **Algorithm:** ${proof.cryptographic_fingerprint.algorithm}`,
    `- **SHA-384:** \`${proof.cryptographic_fingerprint.sha384}\``,
    '',
    '## 3. Forensic Assessment',
    `- **Verdict:** **${fa.verdict}** — ${fa.label}`,
    `- **Summary:** ${fa.summary}`
  ];

  if (fa.red_flags?.length) {
    lines.push('', '### Red Flags');
    fa.red_flags.forEach((f) => lines.push(`- [FLAG] ${f}`));
  }
  if (fa.warnings?.length) {
    lines.push('', '### Warnings');
    fa.warnings.forEach((w) => lines.push(`- [WARN] ${w}`));
  }
  if (fa.positive_signals?.length) {
    lines.push('', '### Positive Provenance Signals');
    fa.positive_signals.forEach((p) => lines.push(`- [OK] ${p}`));
  }

  lines.push(
    '',
    '## 4. Parsed QuickTime / ISO-BMFF Metadata',
    '| Field | Value |',
    '| :--- | :--- |',
    `| Make | ${m.make} |`,
    `| Model | ${m.model} |`,
    `| iOS / Software | ${m.ios_version} |`,
    `| Creation Timestamp | ${m.creation_timestamp} |`,
    `| GPS (ISO-6709) | ${gpsLine} |`,
    `| Video Codec | ${m.video_codec} |`,
    `| Audio Codec | ${m.audio_codec} |`,
    `| Resolution | ${m.resolution} |`,
    `| Duration | ${m.duration_sec !== null && m.duration_sec !== undefined ? m.duration_sec + ' s' : 'Not Present'} |`,
    `| Encoder (©too) | ${m.encoder} |`,
    '',
    '## 5. Independent Offline Verification',
    ...proof.verification_instructions.map((s) => `- ${s}`)
  );

  return lines.join('\n');
}

/* ---- Synthetic ISO-BMFF Sample Builders (for unit tests & 1-click zero-upload demos) ---- */
const enc = new TextEncoder();

function concatBytes(...arrays) {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const a of arrays) {
    out.set(a, pos);
    pos += a.length;
  }
  return out;
}

function u32be(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, false);
  return b;
}

function u16be(n) {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n & 0xffff, false);
  return b;
}

function fourcc(s) {
  const b = new Uint8Array(4);
  for (let i = 0; i < 4; i++) b[i] = s.charCodeAt(i) & 0xff;
  return b;
}

function makeBox(type, ...payloads) {
  const body = concatBytes(...payloads);
  return concatBytes(u32be(8 + body.length), fourcc(type), body);
}

function makeMvhd(creationUnixSec, modUnixSec, durationSec, timescale = 600) {
  const buf = new Uint8Array(100);
  const v = new DataView(buf.buffer);
  v.setUint32(4, creationUnixSec > 0 ? creationUnixSec + QT_EPOCH_OFFSET_SEC : 0, false);
  v.setUint32(8, modUnixSec > 0 ? modUnixSec + QT_EPOCH_OFFSET_SEC : 0, false);
  v.setUint32(12, timescale, false);
  v.setUint32(16, Math.round(durationSec * timescale), false);
  return makeBox('mvhd', buf);
}

function makeHdlr(handlerType, name) {
  const nameBytes = enc.encode(name);
  return makeBox('hdlr', new Uint8Array(4), fourcc('mhlr'), fourcc(handlerType), new Uint8Array(12), nameBytes, new Uint8Array([0]));
}

function makeVisualStsd(codec, width, height) {
  // VisualSampleEntry: 6 reserved + 2 data_ref_idx + 16 pre_def + 2 w + 2 h + 50 rest
  const entryBody = concatBytes(
    new Uint8Array(6),
    u16be(1),
    new Uint8Array(16),
    u16be(width),
    u16be(height),
    new Uint8Array(20)
  );
  const entry = makeBox(codec, entryBody);
  return makeBox('stsd', new Uint8Array(4), u32be(1), entry);
}

function makeMdtaMeta(entries) {
  const keyBoxes = entries.map(([k]) => {
    const kb = enc.encode(k);
    return concatBytes(u32be(8 + kb.length), fourcc('mdta'), kb);
  });
  const keysBox = makeBox('keys', new Uint8Array(4), u32be(entries.length), ...keyBoxes);
  const itemBoxes = entries.map(([, val], idx) => {
    const vb = enc.encode(val);
    const dataBox = makeBox('data', u32be(1), u32be(0), vb);
    return concatBytes(u32be(8 + dataBox.length), u32be(idx + 1), dataBox);
  });
  const ilstBox = makeBox('ilst', ...itemBoxes);
  return makeBox('meta', makeHdlr('mdta', ''), keysBox, ilstBox);
}

function makeItunesUdtaMeta(tags) {
  const itemBoxes = tags.map(([tag, val]) => {
    const vb = enc.encode(val);
    const dataBox = makeBox('data', u32be(1), u32be(0), vb);
    return makeBox(tag, dataBox);
  });
  const ilstBox = makeBox('ilst', ...itemBoxes);
  return makeBox('udta', makeBox('meta', new Uint8Array(4), makeHdlr('mdir', ''), ilstBox));
}

export function buildSyntheticSampleVideo(kind = 'iphone') {
  const samplePayload = new Uint8Array(256);
  for (let i = 0; i < samplePayload.length; i++) samplePayload[i] = (i * 37 + 13) & 0xff;

  if (kind === 'ffmpeg') {
    const ftyp = makeBox('ftyp', fourcc('isom'), u32be(512), fourcc('isom'), fourcc('iso2'), fourcc('avc1'), fourcc('mp41'));
    const free = makeBox('free', new Uint8Array(8));
    const mvhd = makeMvhd(0, 0, 18.5, 1000);
    const trak = makeBox(
      'trak',
      makeBox(
        'mdia',
        makeHdlr('vide', 'VideoHandler'),
        makeBox('minf', makeBox('stbl', makeVisualStsd('avc1', 1280, 720)))
      )
    );
    const udta = makeItunesUdtaMeta([['\u00a9too', 'Lavf60.16.100']]);
    const moov = makeBox('moov', mvhd, trak, udta);
    const mdat = makeBox('mdat', samplePayload);
    return concatBytes(ftyp, free, moov, mdat);
  }

  // Default: authentic synthetic iPhone QuickTime .mov (mdat before moov)
  const createdUnix = Math.floor(Date.UTC(2026, 11, 20, 20, 22, 10) / 1000);
  const ftyp = makeBox('ftyp', fourcc('qt  '), u32be(0), fourcc('qt  '));
  const wide = makeBox('wide');
  const mdat = makeBox('mdat', samplePayload);
  const mvhd = makeMvhd(createdUnix, createdUnix, 42.3, 600);
  const videoTrak = makeBox(
    'trak',
    makeBox(
      'mdia',
      makeHdlr('vide', 'Core Media Video'),
      makeBox('minf', makeBox('stbl', makeVisualStsd('hvc1', 1920, 1080)))
    )
  );
  const meta = makeMdtaMeta([
    ['com.apple.quicktime.make', 'Apple'],
    ['com.apple.quicktime.model', 'iPhone 16 Pro Max'],
    ['com.apple.quicktime.software', '18.3.1'],
    ['com.apple.quicktime.creationdate', '2026-12-20T14:22:10-0600'],
    ['com.apple.quicktime.location.ISO6709', '+33.5779-101.8552+990.5/'],
    ['com.apple.quicktime.camera.lens_model', 'iPhone 16 Pro Max back triple camera 6.765mm f/1.78']
  ]);
  const moov = makeBox('moov', mvhd, videoTrak, meta);
  return concatBytes(ftyp, wide, mdat, moov);
}
