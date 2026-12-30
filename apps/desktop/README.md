# GTT Standalone Native Desktop Application (`apps/desktop`)

**Status:** IMPLEMENTED & VERIFIED (Pure-Rust Native GUI via `eframe`/`egui` + AccessKit — Zero HTML, Zero Browser, Zero WebView2).
**Authoritative Requirements:** `UX-005` (Contrast & Color Tokens), `UX-007` (Light/Dark Theme Support), `UX-001` (First-Run Onboarding), `UX-002` (3-Part Independent Status Indicators), `UX-006` (Stop Confirmation with Active Guests), `FR-001` (Browser Sign-in), `PRIV-005` & `SEC-011` (Verbatim Encryption Disclosure), `SRV-001`–`SRV-018` (Host-Local Server Provisioning).

---

## 1. Running the Standalone Native Application

### Development Run
```powershell
cargo run -p gtt-desktop
```

### Standalone Release Executable (No Console Window on Windows)
```powershell
cargo build --release -p gtt-desktop
.\target\release\gtt-desktop.exe
```

Launching `gtt-desktop.exe` opens a native desktop window directly with **no HTML files, no localhost HTTP server, no Edge/browser process, and no WebView2 dependency**. All backend engine, server-manager, overlay network, and credential vault calls run directly in-process over a non-blocking worker thread.

### Headless JSON API Mode (Linux `systemd` & Automated E2E Tests)
```powershell
gtt-desktop.exe --headless --port 5173
```
Serves only the loopback JSON API (`/api/engine/*` + non-browser `/api/session`, zero HTML).

---

## 2. Running Automated Tests

```powershell
# Run all native desktop UI, engine bridge, security, and packaging tests
cargo test -p gtt-desktop

# Run the native UI requirements suite specifically (T-080..T-088, T-134)
cargo test -p gtt-desktop --test native_ui_tests

# Verify self-check (asInvoker manifest, bundled profiles, 22 WCAG AA contrast pairs)
.\target\release\gtt-desktop.exe --self-check | Out-Host
```
