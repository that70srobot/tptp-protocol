# TruthPipeline Custody Shield (Chrome Extension — Manifest V3)

YouTube strips camera EXIF and QuickTime GPS metadata when you upload a video. **TruthPipeline Custody Shield** captures your raw `.mov` / `.mp4` / `.m4v` camera GPS, device atoms, and `SHA-384` fingerprint locally in browser RAM **before** YouTube strips them, then sends only a ~2 KB JSON custody receipt to `https://truthpipeline.com/api/consensus/custody`.

**Privacy guarantee:** **0 video bytes are ever uploaded.** Everything is parsed locally in your browser.

## Install (3 Steps)

1. Unzip this folder somewhere permanent (for example, `Documents/truthpipeline-custody-chrome-extension`).
2. Open Chrome and navigate to `chrome://extensions`, then turn on **Developer mode** (top-right switch).
3. Click **Load unpacked** and select the `truthpipeline-custody-chrome-extension` folder.

## How It Works

- Open `https://studio.youtube.com/` and drop or select a raw `.mov` / `.mp4` video file.
- A compact floating **TruthPipeline Custody Shield** card appears in the bottom-right corner displaying the local `SHA-384`, authenticity verdict, device atoms, and real GPS coordinates (or `No GPS in file`).
- Click **Register Custody Metadata** (or enable **Auto-submit without prompt** in the extension popup).
- As soon as YouTube Studio shows the upload's `youtu.be/<ID>` link, the extension automatically links that video ID to your custody receipt (`PATCH /api/consensus/custody/<receipt_id>/link-youtube`).
- You can also register files manually from any tab by clicking the extension icon in Chrome's toolbar.

## Links

- Forensic Inspector: https://truthpipeline.com/forensics
- Consensus News: https://truthpipeline.com/consensus
- Custody API: https://truthpipeline.com/api/consensus/custody
