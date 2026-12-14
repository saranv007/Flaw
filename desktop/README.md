# FLAW Desktop (Tauri 2)

Native Linux (`x86_64` / Ubuntu 26.04) and cross-platform desktop client sharing the FLAW Web design system.

## Security Model

- No arbitrary shell execution plugin (`tauri-plugin-shell` is intentionally excluded).
- Only narrow audited IPC commands are exposed (`flaw_get_service_status`, `flaw_start_local_service`, `flaw_stop_local_service`, `flaw_store_desktop_secret`, `flaw_read_desktop_secret`, `flaw_send_desktop_notification`).
- Local secrets file uses `0600` POSIX permissions inside `~/.flaw/`.
- Offline research mode persists locally via SQLite (`~/.flaw/flaw_desktop.db`).

## Build Prerequisites (Ubuntu 26.04)

```bash
sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget file \
  libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
npm install
npm run build
```
