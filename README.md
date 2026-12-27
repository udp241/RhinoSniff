# RhinoSniff

Cross-platform packet sniffer and network monitor for Windows and Linux, built with .NET 8 and Avalonia.

## Install (Windows)

Grab `RhinoSniff_Setup.exe` from [Releases](https://github.com/udp241/RhinoSniff/releases/latest) and run it. It installs into Program Files, adds shortcuts, and registers an uninstaller. If Npcap is not installed yet, the installer links to it at the end (install it in WinPcap-compatible mode).

The build is self-contained so you do not need a separate .NET runtime. Packet capture, ICS, and raw socket tools need admin on Windows.

Requirements: Windows 10 2004 (build 19041) or newer, x64, [Npcap 1.79+](https://npcap.com/).

## Install and run (Linux)

Tested on Kali, Debian, and Ubuntu. Needs the .NET 8 SDK and `dumpcap` from `wireshark-common`.

```bash
sudo apt update
sudo apt install -y dotnet-sdk-8.0 wireshark-common network-manager iw
```

Allow capturing without running the GUI as root:

```bash
sudo dpkg-reconfigure wireshark-common   # choose Yes
sudo usermod -aG wireshark "$USER"
```

Log out and back in so the `wireshark` group applies.

Clone and publish a self-contained Linux x64 build:

```bash
git clone https://github.com/udp241/RhinoSniff.git
cd RhinoSniff
dotnet publish RhinoSniff.Avalonia/RhinoSniff.Avalonia.csproj -c Release -r linux-x64 --self-contained true
./RhinoSniff.Avalonia/bin/Release/net8.0/linux-x64/publish/RhinoSniff.Avalonia
```

Optional launcher:

```bash
sudo ln -sf "$PWD/RhinoSniff.Avalonia/bin/Release/net8.0/linux-x64/publish/RhinoSniff.Avalonia" /usr/local/bin/rhinosniff
```

Settings, GeoIP cache, and IP labels live in `~/.config/RhinoSniff/` on Linux and `%APPDATA%\RhinoSniff\` on Windows.

## What it does

Live packet capture over Npcap (Windows) or rootless `dumpcap` (Linux), plus PCAP import and export. Tracks per-IP packets, bytes in/out, ports, protocol, country flag, last seen, and labels, with GeoIP and ISP lookups (DoH fallback and disk cache).

Right-click any IP to copy details, inspect flow (hex/ASCII), run packet test, port scan, locate, TCP probe, move to filtered, hide ISP, export CSV/TXT/PCAP, or WHOIS all.

Includes 30+ filter presets (CoD, Fortnite, Apex, Valorant, PSN Party, Xbox Party, Discord Voice, etc.), custom port blacklists/whitelists, port ranges, user rules, ISP rules, and device filters.

Hotspot and sharing uses WinRT Mobile Hotspot and ICS on Windows, and `nmcli`/`iw` with NetworkManager shared connections on Linux.

Also includes GeoIP lookup, port scanner, ping, traceroute, packet tester, adapter info, IP storage with CSV import/export, dark/light themes, 9 accent colors, font picker, custom background image, and hotkeys.

## Build from source (Windows)

Needs the .NET 8 SDK or Visual Studio 2022.

```bat
build.bat
```

Output goes to `RhinoSniff.Avalonia\bin\Release\net8.0\win-x64\publish\`. Keep `RhinoSniff.Avalonia.exe` next to the published files.

Installers:

```bat
setup\build_setup.bat
tools\build_installer.bat
```

To bundle Npcap into either installer locally, drop `npcap-*.exe` in `tools\` before building. The classic installer needs Inno Setup 6.

If you use Traffic Control on Windows, grab `WinDivert.dll` and `WinDivert64.sys` from https://reqrypt.org/windivert.html.

Built with C#, .NET 8, Avalonia, SharpPcap, PacketDotNet, and SharpDivert.

Discord: https://discord.gg/icmp
Telegram: https://t.me/ncahq
