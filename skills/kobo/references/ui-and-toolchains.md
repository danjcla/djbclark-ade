# Kobo E-Ink Web UI, Firmware 6.0+ & Qt 6 Cross-Compile Reference

Strictly targets **Firmware `6.0+` (`6.0.279225+`, Clara Colour `kobo12`)**. Toolchains, packaging formats, and browser fallbacks for deprecated `< 6.0` (`4.x` / `5.x`) firmware — `QtWebKit` ES5 caps, `KoboRoot.tgz`, `NickelTC`, `kobuild:nickel-qt5`, Qt 5 `NickelMenu`, upstream `NickelDBus` `v0.2.0`, and `kobopatch` — are prohibited.

## 1. Firmware `6.0+` Target Architecture

| Component | Firmware `6.0+` (`6.0.279225+`, Exclusive Target) |
|---|---|
| **OS & Userland** | ARMv7hf Yocto Linux (`4.9.77` on MT8113t Clara Colour `kobo12`), `glibc 2.35`, BusyBox, `PT_GNU_RELRO` + `DT_BIND_NOW` on `libnickel.so` |
| **GUI & Web Engine** | **Qt 6.5.2** (`CMake` / C++17+, RHI graphics stack) + **Chromium** WebEngine |
| **Update Archive** | **`.kobo/Kobo.tgz`** (extracts into `/usr/local/Kobo/` plugins; full OS updates use Zstd ext4 `update.tar`; `KoboRoot.tgz` prohibited) |
| **OTA Update Behavior** | **Full `rootfs.img` replacement** wipes `/usr/local/Kobo/`, `/etc/`, `/opt/`, while FAT32 `/mnt/onboard/.adds/` persists |
| **Plugin Auto-Loading** | Qt 6 auto-loads **every `.so`** in `/usr/local/Kobo/imageformats/` — failsafes belong one level up in `/usr/local/Kobo/` |
| **Menu / Mod Manager** | [`open-source-arena/Nickelite`](https://github.com/open-source-arena/Nickelite) + [`nicoverbruggen/NickelModManager`](https://github.com/nicoverbruggen/NickelModManager) |
| **Cross-Compile SDK** | [`nicoverbruggen/kobuild`](https://github.com/nicoverbruggen/kobuild) (pinned `ghcr.io/nicoverbruggen/kobuild@sha256:<audited-64-hex-digest>` for `nickel-qt6` + QEMU ARM harness) |

## 2. E-Ink Picklist Web Pattern (`6.0+` Chromium WebEngine)

Nickel `6.0+` renders `nickel_browser:modal` in Chromium WebEngine. Baseline every interactive view on **server-rendered HTML + `<form method="POST">`** so zero JS is required to read or submit decisions, while enhancing freely with clean standard DOM/Fetch JS supported by Chromium (no `QtWebKit` ES5 fallbacks needed):

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Paseo Picklists</title>
  <style>
    body { margin: 12px; background: #fff; color: #000; font-family: sans-serif; font-size: 20px; line-height: 1.35; }
    .card { border: 3px solid #000; padding: 12px; margin-bottom: 14px; }
    .opt { display: block; border: 2px solid #000; padding: 14px; margin: 10px 0; min-height: 48px; }
    .opt input { width: 24px; height: 24px; vertical-align: middle; margin-right: 10px; }
    .btn { display: inline-block; background: #000; color: #fff; border: 3px solid #000; padding: 14px 22px; font-size: 20px; font-weight: bold; min-height: 48px; }
  </style>
</head>
<body>
  <div class="card">
    <p><strong>1/1</strong> — Choose deployment target (escaped plain text only).</p>
    <form method="POST" action="/submit">
      <input type="hidden" name="request_id" value="req_opaque_id">
      <input type="hidden" name="revision" value="1">
      <label class="opt"><input type="radio" name="choice" value="1" required> 1. Option A (Recommended)</label>
      <label class="opt"><input type="radio" name="choice" value="2"> 2. Option B</label>
      <label class="opt"><input type="radio" name="choice" value="other"> 3. Other</label>
      <input type="text" name="other" aria-label="Other answer" placeholder="Select Other, then type your answer">
      <p><button type="submit" class="btn">Submit</button></p>
    </form>
  </div>
</body>
</html>
```

**Design checklist:**
- Pure `#000` on `#fff`, 2–3px solid borders, >=48px tap targets, pagination instead of scrollbars, and zero animations, shadows, or gradients that ghost on Kaleido 3 / e-ink.
- Require explicit `POST` **Submit** (never auto-submit on tap or preselect a destructive default) and reject stale/duplicate `request_id`/`revision` tokens on the server.
- Put drafts and other items needing Daniel's decision (for example, a reply ready to post) in a picklist, not only as prose. Use code blocks only for text he must copy and paste himself, never for things the agent can post or do itself.
- Use the `other` text only when `choice` is `other`; reject a missing choice and an empty or whitespace-only Other answer on the server.
- Optional `Nickelite` CSS injection (`nickel_browser:modal:<url> <css>`) hides extraneous browser chrome while preserving the modal close button (verify per firmware build before hiding controls).

## 3. Host Paseo Bridge (`djbclark-ade`)

Reuse `~/src/djbclark-ade/bin/ade_paseo_client.py` (`PaseoClient`, `McpClient`, `WsClient`) and `~/src/djbclark-ade/bin/ade_send_guard.py` rather than hand-rolling daemon socket discovery or auth headers:
- `PaseoClient().list_agents(...)`, `list_pending_permissions(...)`, `respond_to_permission(...)` (with automatic `/ws` fallback on local-credential MCP 401), and `McpClient.send_agent_prompt(...)` / `PaseoClient().mcp.send_agent_prompt(...)` (note `mcp` is a property; MCP prompt sending requires `http://`/`unix://` `/mcp/agents` and fails on `ws://`-only targets or `local-credential`-only auth without `/ws` fallback, so prefer `paseo send --json --no-wait` or `ade_send_guard.py` when sending guarded peer/prompt replies).
- Check `~/ops/site-public-djbclark/registry/ports.yml` before binding any persistent HTTP port, or use `paseo.json` on-demand `type: "service"` scripts (`${HOST:-127.0.0.1}:${PASEO_PORT}`) per `~/src/djbclark-ade/docs/paseo-workspace-setup.md`. When the service listens only on `127.0.0.1:${PASEO_PORT}`, expose it to the Kobo via `ssh -N -R 127.0.0.1:<kobo-port>:127.0.0.1:${PASEO_PORT} root@<kobo-ip>` or Tailscale Serve / an authenticated LAN proxy.
- Companion reference repository: [`frdminc/kobo-linux-ai-skill`](https://github.com/frdminc/kobo-linux-ai-skill).

## 4. `kobuild` Qt 6 SDK & Active `6.0+` Reference Codebases

### Qt 6 Cross-Compilation Workflow (`kobuild` Digest-Pinned `nickel-qt6`)

Pull Nico Verbruggen's maintained OCI SDK container (supports Linux `amd64` and Apple Silicon/`arm64` hosts; produces ARM32 EABI5 binaries for Kobo `6.0+`, plus the digest-pinned `linux` image for headless offscreen UI tests). Because upstream mutable tags (`:nickel-qt6`, `:qt6`, `:linux`) can move or be retagged, **audit upstream provenance first, pin an immutable `@sha256:` digest** (or build locally from an audited commit), and mount the repository **read-only (`:ro`)** with a separate build output volume so the container cannot alter source files:

```sh
# Audit upstream provenance first, then pin an immutable @sha256:<digest>
# (or build locally from an audited commit: CONTAINER_ENGINE=podman ./build.sh nickel-qt6)
KOBUILD_IMAGE="ghcr.io/nicoverbruggen/kobuild@sha256:<audited-64-hex-digest>"
docker pull "$KOBUILD_IMAGE"

# Cross-compile a Qt 6 CMake shared library with source mounted :ro and separate build output
mkdir -p build/nickel-qt6
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD:/src:ro" \
  -v "$PWD/build/nickel-qt6:/build" \
  "$KOBUILD_IMAGE" \
  sh -c 'cmake -S /src -B /build -G Ninja && cmake --build /build'

# Verify ARM32 shared-object ABI
file build/nickel-qt6/*.so
# Expected: ELF 32-bit LSB shared object, ARM, EABI5 ...
```

- When deploying Qt 6 plugins via `.kobo/Kobo.tgz`, install the `.so` cleanly into `/usr/local/Kobo/imageformats/` with zero backup/partial `.so` files in that directory, place failsafe markers one directory up in `/usr/local/Kobo/`, and store configs/assets in `/mnt/onboard/.adds/` so `6.0+` `rootfs.img` OTAs do not wipe user data.

### Active `6.0+` Cross-Compile Targets & Reference Codebases

| Target / Stack | Command / Pattern | Notes (`6.0+`) |
|---|---|---|
| **Native Qt 6 C++ (`kobuild`)** | `ghcr.io/nicoverbruggen/kobuild@sha256:<audited-64-hex-digest>` (`CMake` + Ninja; [`nicoverbruggen/kobuild`](https://github.com/nicoverbruggen/kobuild)) | [`open-source-arena/Nickelite`](https://github.com/open-source-arena/Nickelite) (Qt 6 `NickelHook`, soft keyboard, QEMU+VNC tests, `.kobo/Kobo.tgz`; `nickel_extras` removed), [`nicoverbruggen/NickelModManager`](https://github.com/nicoverbruggen/NickelModManager) (3s Home failsafe, OTA restore), [`nicoverbruggen/kobalt`](https://github.com/nicoverbruggen/kobalt) |
| **Go (static ARMv7hf)** | `CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -ldflags="-s -w"` | Needs `/etc/ssl/certs/ca-certificates.crt` on device for HTTPS; store under `/mnt/onboard/.adds/`, stage executable on ext4 `/opt/bin/` |
| **Rust (musl ARMv7hf)** | `cross build --release --target armv7-unknown-linux-musleabihf` | Pair with `fbink-rs` (`sublipri/fbink-rs`) for `/dev/fb0` or `tokio`/`ureq`; needs `/etc/ssl/certs/ca-certificates.crt` for HTTPS |
| **`FBInk` CLI / lib & `efbpad`** | [`NiLuJe/FBInk`](https://github.com/NiLuJe/FBInk) (`make kobo` or standalone binary) & [`enthdegree/efbpad`](https://github.com/enthdegree/efbpad) | Renders text, images, Kaleido 3 color RGBA, progress bars + `fbink_input_scan` (pause/stop Nickel before full-screen takeover); extract `efbpad` static binaries on host into `/mnt/onboard/.adds/` |
| **`KOReader` (`koreader-kobov5`) `.koplugin`** | `.adds/koreader/plugins/<name>.koplugin/{_meta.lua,main.lua}` | Runs LuaJIT; extend `WidgetContainer`, register in `MainMenu`, use `NetworkMgr` + `UIManager`; includes Terminal emulator + `hotspot.koplugin`; on `6.0.279225`, exit via **`Exit -> Reboot device`** |
| **Elixir Nerves / Buildroot `pivot_root` Dual-Boot** | `MIX_TARGET=nerves_system_kobo_clara_colour mix kobo.setup` & `mix kobo.install --host <ip> --device spa_colour` ([`Spin42/kobo_firmware`](https://github.com/Spin42/kobo_firmware), [`Spin42/buildroot-kobo`](https://github.com/Spin42/buildroot-kobo)) | Dedicated Elixir/OTP appliance or custom Buildroot rootfs with 10s tap dual-boot back to stock Nickel (`init-nerves`); companion libs [`ex_kobo_eink`](https://github.com/Spin42/ex_kobo_eink), [`kobo_wifi`](https://github.com/Spin42/kobo_wifi), [`fbink_nif`](https://github.com/Spin42/fbink_nif) — **use `.kobo/ssh-enabled`, re-run `mix kobo.install --reinstall` after OTAs, and observe 4-boot `bootcount-ctl reset`** |
| **`NickelDBus` (`qndb`) status on `6.0+`** | Upstream [`shermp/NickelDBus`](https://github.com/shermp/NickelDBus) `v0.2.0` (`2021-11-06`) is Qt 5 `NickelTC` / `KoboRoot.tgz` | **Prohibited on `6.0+`** unless ported to Qt 6 (`kobuild` digest-pinned `nickel-qt6` + `.kobo/Kobo.tgz`); use `Nickelite` actions or a custom Qt 6 `NickelHook` plugin instead |

### Elixir Nerves (`Spin42/kobo_firmware`) & `pivot_root` Dual-Boot Workflow (`spa_colour` / `kobo12`)

Despite signature-verified boot (`CONFIG_FIT_SIGNATURE=y`), stock Kobo kernel `4.9.77` has `CONFIG_MODULE_SIG` disabled, enabling `init-nerves` ([`Spin42/kobo-init`](https://github.com/Spin42/kobo-init)) to keep the signed kernel and swap `/sbin/init` on `/dev/mmcblk0p10` for a recoverable 10-second touchscreen dual-boot (`tap /dev/input/event1` while blinking -> `insmod squashfs.ko f2fs.ko` -> loop-mount `nerves-kobo.img` -> `pivot_root` into Nerves; no tap -> stock Nickel).

```sh
# Prerequisites on Firmware 6.0+: enable stock OpenSSH via .kobo/ssh-enabled (ignore KoboRoot.tgz notes),
# and install host `fwup`. Provision SSH key auth (`/.ssh/authorized_keys`) on first interactive SSH login,
# then omit upstream `kobo.setup`/`kobo.install` `--password` (avoid passing secrets in argv or `sshpass`).
MIX_TARGET=nerves_system_kobo_clara_colour mix kobo.setup --host <kobo-ip> --device spa_colour
MIX_TARGET=nerves_system_kobo_clara_colour mix kobo.install --host <kobo-ip> --device spa_colour
# Reboot, tap within 10s for Nerves; iterate afterwards with:
mix firmware && mix upload
```

- **Companion packages:** [`Spin42/nerves_system_kobo_clara_colour`](https://github.com/Spin42/nerves_system_kobo_clara_colour) (experimental/bring-up Buildroot base), [`Spin42/nerves_toolchain_kobo_arm`](https://github.com/Spin42/nerves_toolchain_kobo_arm), [`Spin42/ex_kobo_eink`](https://github.com/Spin42/ex_kobo_eink) (`mdpd`/`nvram_daemon` + `init_bin` LUTs), [`Spin42/kobo_wifi`](https://github.com/Spin42/kobo_wifi) (`VintageNet` over `wmt_loader`/`wmt_launcher`), [`Spin42/fbink_nif`](https://github.com/Spin42/fbink_nif), and [`Spin42/buildroot-kobo`](https://github.com/Spin42/buildroot-kobo) for C/Rust/Python custom images.
- **`6.0+` OTA & bootcount rules:** `6.0+` `rootfs.img` OTAs overwrite `/sbin/init` while `/mnt/onboard/.nerves/` persists — run `mix kobo.install --reinstall` after OTAs. Direct non-Nickel boots also skip Nickel's boot-counter reset: execute `bootcount-ctl reset` (or boot stock Nickel) before **4 consecutive non-Nickel boots**, or startup displays a factory-reset prompt whose tap wipes `/mnt/onboard` and userdata.
