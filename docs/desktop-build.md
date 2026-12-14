# Desktop Build Guide (Tauri 2)

Target platform: Ubuntu 26.04 (`x86_64`), with cross-platform Windows/macOS Tauri 2 layout.

## Install Dependencies
```bash
sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget file \
  libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

## Build Desktop Bundle
```bash
cd frontend && npm install && npm run build
cd ../desktop && npm install && npm run build
```
