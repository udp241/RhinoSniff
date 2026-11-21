<img src="RhinoSniff/Resources/Images/rhinosniff-128.png" width="116" alt="RhinoSniff" />

# RhinoSniff

**A free, open Windows packet sniffer & network analysis tool.**
Live capture, per-IP traffic, game filters, GeoIP, ARP and traffic control - in one clean dark UI.

[**Download**](https://github.com/udp241/RhinoSniff/releases/latest) · [Report a bug](https://github.com/udp241/RhinoSniff/issues) · [Discord](https://discord.gg/icmp)

## Install

1. Grab the latest **`RhinoSniff_Setup.exe`** from the [**Releases**](https://github.com/udp241/RhinoSniff/releases/latest) page.
2. Run it. The installer drops RhinoSniff into Program Files, adds Start Menu and desktop shortcuts, and registers an uninstaller.
3. If you don't already have the **Npcap** capture driver, the installer points you to it at the end - install it in WinPcap-compatible mode.

Everything is self-contained, so there's **no .NET runtime to install** separately. Packet capture and ARP need **administrator rights** - the app requests them automatically.

> **Requirements:** Windows 10 build 19041 (2004) or newer · x64 · [Npcap 1.79+](https://npcap.com/)

## Features

**Capture & analysis**
- Live packet capture via Npcap - adapter selection, BPF filters, PCAP export
- Per-IP traffic counters: data in / out, packets, ping, first-seen / last-seen
- GeoIP & ISP lookup with on-disk caching
- Connection timeline and a custom DataGrid (Region / DataIn / DataOut / Ping)

**Game & filter tools**
- Curated filters for common online games (CoD, Fortnite, Apex, Warzone, Valorant, Minecraft Bedrock, Sea of Thieves, and more)
- Preset system with hotkey-bound toggles and a 3-step filter-creation wizard
- Configurable sound alerts on filter matches

**Network control**
- ARP spoofing - bidirectional, with real packet forwarding
- Traffic Control via WinDivert - drop / delay / replay / reorder rules without leaving the app
- Hotspot mode to share a capture with another machine

**Experience**
- Material Design dark UI with 6 built-in theme variants and JSON theme export
- Discord Rich Presence - live adapter, packet count and capture duration
- Breathing accent border (Windows 11+), collapsible sidebar
- Persistent settings with DPAPI-protected secrets, logging with an in-app viewer

## Build from source

You'll need **Visual Studio 2022** (with *.NET desktop development*) or the **.NET 6 SDK**.

```bat
build.bat
```

This restores packages and runs a self-contained publish. Output lands in:

```
RhinoSniff\bin\Release\net6.0-windows10.0.19041.0\win-x64\publish\
```

To run it from there, keep `RhinoSniff.exe` next to its DLLs.

### Installers

Two ways to package a build:

```bat
:: Custom single-file installer (animated UI, payload embedded)
setup\build_setup.bat          ->  setup_output\RhinoSniff_Setup.exe

:: Classic Inno Setup installer (lightweight)
tools\build_installer.bat      ->  installer_output\RhinoSniff_Setup_v3.0.3.exe
```

To bundle Npcap into either installer, drop an `npcap-*.exe` into `tools\` before building. (Leave it out for public releases - the free Npcap license doesn't allow redistribution; the installer links users to the download instead.) The custom installer needs [.NET 6 SDK](https://dotnet.microsoft.com/download/dotnet/6.0); the Inno one also needs [Inno Setup 6](https://jrsoftware.org/isinfo.php).

### WinDivert (optional - for Traffic Control)

Traffic Control needs the WinDivert kernel driver, which isn't bundled. Download `WinDivert.dll` and `WinDivert64.sys` from [reqrypt.org/windivert.html](https://reqrypt.org/windivert.html) and drop them in the repo root next to `RhinoSniff.sln` - the build copies them automatically. Everything else works without them; only Traffic Control is disabled.

## Tech

C# · WPF · .NET 6 · [SharpPcap](https://github.com/dotpcap/sharppcap) · [PacketDotNet](https://github.com/dotpcap/packetnet) · [SharpDivert](https://github.com/pandora-s-git/SharpDivert) · [MaterialDesignInXAML](https://github.com/MaterialDesignInXAML/MaterialDesignInXamlToolkit) · SimpleInjector

Part of the **Rhino** tool family · `Copyright (c) 2026 wljt`

[discord.gg/icmp](https://discord.gg/icmp) · [t.me/ncahq](https://t.me/ncahq) · Discord: **@wljt**
