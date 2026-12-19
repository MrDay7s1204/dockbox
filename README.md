# Dockbox — umbrelOS Community App Store

**Dockbox** is a custom Community App Store for **umbrelOS** that installs **Dockbox Dextop** — a lightweight, browser-based Linux desktop powered by [selkies-project/selkies-desktop](https://github.com/selkies-project/selkies-desktop) and [LinuxServer.io Webtop](https://github.com/linuxserver/docker-webtop).

## Credits

Full credit goes to the original makers of **[selkies-project/selkies-desktop](https://github.com/selkies-project/selkies-desktop)** and the **LinuxServer.io** team. I thought it was a cool idea to be able to have the OS as a lightweight app right inside umbrelOS.

## Features

- **Custom Monochrome Logo** (`dockbox-dextop/icon.png`)
- **First-run setup screen** (`manager/index.html`) — password setup, app picker, and RAM limit selector
- **Redesigned sidebar** — replaces the stock sidebar with a tiny left-edge pill and smooth spring-animated settings dialog
- **Low-resource shutdown** — shut down the desktop while keeping all user data preserved for the next boot

## Adding to umbrelOS

1. Open **App Store** on your Umbrel dashboard.
2. Click **…** (top right) → **Community App Stores**.
3. Paste `https://github.com/MrDay7s1204/dockbox` and click **Add**.
4. Install **Dockbox Dextop** from the **Dockbox** store.
