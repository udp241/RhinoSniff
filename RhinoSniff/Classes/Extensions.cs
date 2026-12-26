using System;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Media;
using RhinoSniff.Interfaces;
using RhinoSniff.Models;
using PacketDotNet;
using SharpPcap.Npcap;

namespace RhinoSniff
{
    public static class Extensions
    {
        public static string NormalizeHost(string input)
        {
            var t = (input ?? "").Trim();
            var scheme = t.IndexOf("://", StringComparison.Ordinal);
            if (scheme >= 0) t = t.Substring(scheme + 3);
            if (t.StartsWith("["))
            {
                var close = t.IndexOf(']');
                return close < 0 ? t.Substring(1) : t.Substring(1, close - 1);
            }
            var cut = t.IndexOfAny(new[] { '/', '?', '#' });
            if (cut >= 0) t = t.Substring(0, cut);
            var at = t.LastIndexOf('@');
            if (at >= 0) t = t.Substring(at + 1);
            var colon = t.IndexOf(':');
            if (colon >= 0 && t.IndexOf(':', colon + 1) < 0) t = t.Substring(0, colon);
            return t.TrimEnd('.');
        }

        public static async Task<bool> CheckAndForwardPacketAsync(Packet packet, NpcapDevice device,
            PhysicalAddress targetPhysicalAddress, PhysicalAddress realGatewayAddress)
        {
            try
            {
                if (!device.Opened)
                    device.Open();

                var ethPacket = packet.Extract<EthernetPacket>();

                if (ethPacket == null || device.MacAddress == null) return false;

                if (!ethPacket.SourceHardwareAddress.ToString().Contains(targetPhysicalAddress.ToString()))
                    return false;

                ethPacket.DestinationHardwareAddress = realGatewayAddress;

                device.SendPacket(ethPacket);

                return true;
            }
            catch (Exception e)
            {
                await e.AutoDumpExceptionAsync();
                return false;
            }
        }

        public static bool CheckRemoteAddr(this string remoteAddr)
        {
            if (IPAddress.TryParse(remoteAddr, out var address))
                return address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ||
                       address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
            return false;
        }

        public static async void CopyToClipboard(this string text)
        {
            try
            {
                Clipboard.SetText(text);
            }
            catch (Exception ex)
            {
                await ex.AutoDumpExceptionAsync();
                MessageBox.Show($"Failed to copy to clipboard\n\nWhat happened: {ex.Message}", "RhinoSniff",
                    MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        public static AddressFamily GetAddressFamily(this NpcapDevice device)
        {
            string interfaceLocalAddress;
            if (device.Addresses.Any())
            {
                interfaceLocalAddress = device.Addresses.First().Addr.ToString();
                if (interfaceLocalAddress == "0.0.0.0") return AddressFamily.Null;
            }
            else
            {
                return AddressFamily.Null;
            }

            if (string.IsNullOrWhiteSpace(interfaceLocalAddress)) return AddressFamily.Null;
            return interfaceLocalAddress.Contains(':') ? AddressFamily.IPv6 : AddressFamily.IPv4;
        }

        public static Version GetRhinoSniffVersion(this Assembly assembly)
        {
            var fvi = FileVersionInfo.GetVersionInfo(assembly.Location);
            return Version.Parse(fvi.FileVersion);
        }

        public static string GetRhinoSniffVersionString(this Assembly assembly)
        {
            var fvi = FileVersionInfo.GetVersionInfo(assembly.Location);
            return fvi.FileVersion.Replace(".0", "");
        }

        public static async Task<bool> AutoDumpExceptionAsync(this Exception exception)
        {
            return await Globals.Container.GetInstance<IErrorLogging>().WriteToLogAsync(
                $"Exception thrown on {exception.Source} at {exception.TargetSite}: {exception.Message}. Trace:\n\n{exception.StackTrace}\r\n",
                LogLevel.ERROR);
        }

        public static async Task PoisonAsync(this NpcapDevice device, IPAddress targetAddress,
            PhysicalAddress targetMac, IPAddress gatewayIpAddress, PhysicalAddress gatewayMacAddress)
        {
            try
            {
                if (!device.Opened)
                    device.Open();
                if (device.MacAddress == null || targetAddress == null || targetMac == null ||
                    gatewayIpAddress == null || gatewayMacAddress == null) return;


                var zeroMac = PhysicalAddress.Parse("00-00-00-00-00-00");
                ArpPacket arpToTarget = new(ArpOperation.Request, zeroMac, targetAddress,
                    device.MacAddress, gatewayIpAddress);
                EthernetPacket ethToTarget = new(device.MacAddress, targetMac, EthernetType.Arp)
                {
                    PayloadPacket = arpToTarget
                };

                var broadcastMac = PhysicalAddress.Parse("FF-FF-FF-FF-FF-FF");
                ArpPacket arpToGateway = new(ArpOperation.Request, zeroMac, gatewayIpAddress,
                    device.MacAddress, targetAddress);
                EthernetPacket ethToGateway = new(device.MacAddress, broadcastMac, EthernetType.Arp)
                {
                    PayloadPacket = arpToGateway
                };

                await Task.WhenAll(
                    Task.Run(() => device.SendPacket(ethToTarget)),
                    Task.Run(() => device.SendPacket(ethToGateway))
                );
            }
            catch (Exception e)
            {
                await e.AutoDumpExceptionAsync();
            }
        }

        public static async Task RestoreAsync(this NpcapDevice device, IPAddress targetAddress,
            PhysicalAddress targetMac, IPAddress gatewayIpAddress, PhysicalAddress gatewayMacAddress)
        {
            try
            {
                if (!device.Opened)
                    device.Open();
                if (device.MacAddress == null || targetAddress == null || targetMac == null ||
                    gatewayIpAddress == null || gatewayMacAddress == null) return;

                ArpPacket fixTarget = new(ArpOperation.Request, targetMac, targetAddress,
                    gatewayMacAddress, gatewayIpAddress);
                EthernetPacket ethFixTarget = new(gatewayMacAddress, targetMac, EthernetType.Arp)
                {
                    PayloadPacket = fixTarget
                };

                ArpPacket fixGateway = new(ArpOperation.Request, gatewayMacAddress, gatewayIpAddress,
                    targetMac, targetAddress);
                EthernetPacket ethFixGateway = new(targetMac, gatewayMacAddress, EthernetType.Arp)
                {
                    PayloadPacket = fixGateway
                };

                for (int i = 0; i < 3; i++)
                {
                    await Task.WhenAll(
                        Task.Run(() => device.SendPacket(ethFixTarget)),
                        Task.Run(() => device.SendPacket(ethFixGateway))
                    );
                    await Task.Delay(50);
                }
            }
            catch (Exception e)
            {
                await e.AutoDumpExceptionAsync();
            }
        }

        public static async Task<bool> ValidateIpAsync(this string ip)
        {
            try
            {
                await Dns.GetHostAddressesAsync(ip);
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static string ToHex(this Color c)
        {
            return $"#{c.R:X2}{c.G:X2}{c.B:X2}";
        }
    }
}