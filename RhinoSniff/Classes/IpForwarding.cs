using System;
using System.Diagnostics;
using System.ServiceProcess;
using Microsoft.Win32;

namespace RhinoSniff.Classes
{


    public static class IpForwarding
    {
        private const string TcpipParamsKey = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
        private const string IPEnableRouter = "IPEnableRouter";
        private const string RemoteAccessService = "RemoteAccess";


        private static int? _prevIpEnableRouter = null;
        private static ServiceStartMode? _prevRemoteAccessStart = null;
        private static bool _prevRemoteAccessRunning = false;
        private static string _interfaceName = null;
        private static bool _enabled = false;


        public static bool Enable(string interfaceName)
        {
            if (_enabled) return true;
            try
            {

                using (var key = Registry.LocalMachine.OpenSubKey(TcpipParamsKey, writable: true))
                {
                    if (key == null) return false;
                    var prev = key.GetValue(IPEnableRouter);
                    _prevIpEnableRouter = prev is int i ? i : 0;
                    key.SetValue(IPEnableRouter, 1, RegistryValueKind.DWord);
                }


                if (!string.IsNullOrWhiteSpace(interfaceName))
                {
                    _interfaceName = interfaceName;
                    RunNetsh($"interface ipv4 set interface \"{interfaceName}\" forwarding=enabled");
                    RunNetsh($"interface ipv6 set interface \"{interfaceName}\" forwarding=enabled");
                }


                try
                {
                    using var sc = new ServiceController(RemoteAccessService);
                    _prevRemoteAccessStart = GetServiceStartMode(RemoteAccessService);
                    _prevRemoteAccessRunning = sc.Status == ServiceControllerStatus.Running;

                    if (_prevRemoteAccessStart == ServiceStartMode.Disabled)
                        SetServiceStartMode(RemoteAccessService, ServiceStartMode.Manual);

                    if (sc.Status != ServiceControllerStatus.Running)
                    {
                        sc.Start();
                        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(10));
                    }
                }
                catch
                {


                }

                _enabled = true;
                return true;
            }
            catch (Exception e)
            {
                _ = e.AutoDumpExceptionAsync();
                return false;
            }
        }


        public static void Disable()
        {
            if (!_enabled) return;
            try
            {

                if (!string.IsNullOrWhiteSpace(_interfaceName))
                {
                    try
                    {
                        RunNetsh($"interface ipv4 set interface \"{_interfaceName}\" forwarding=disabled");
                        RunNetsh($"interface ipv6 set interface \"{_interfaceName}\" forwarding=disabled");
                    }
                    catch { }
                }


                if (_prevIpEnableRouter.HasValue)
                {
                    try
                    {
                        using var key = Registry.LocalMachine.OpenSubKey(TcpipParamsKey, writable: true);
                        key?.SetValue(IPEnableRouter, _prevIpEnableRouter.Value, RegistryValueKind.DWord);
                    }
                    catch { }
                }


                if (_prevRemoteAccessStart.HasValue)
                {
                    try
                    {
                        using var sc = new ServiceController(RemoteAccessService);
                        if (!_prevRemoteAccessRunning && sc.Status == ServiceControllerStatus.Running)
                        {
                            sc.Stop();
                            try { sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(10)); }
                            catch { }
                        }
                        if (GetServiceStartMode(RemoteAccessService) != _prevRemoteAccessStart.Value)
                            SetServiceStartMode(RemoteAccessService, _prevRemoteAccessStart.Value);
                    }
                    catch { }
                }
            }
            catch (Exception e)
            {
                _ = e.AutoDumpExceptionAsync();
            }
            finally
            {
                _prevIpEnableRouter = null;
                _prevRemoteAccessStart = null;
                _prevRemoteAccessRunning = false;
                _interfaceName = null;
                _enabled = false;
            }
        }

        private static void RunNetsh(string args)
        {
            var psi = new ProcessStartInfo("netsh.exe", args)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = Process.Start(psi);
            p?.WaitForExit(5000);
        }

        private static ServiceStartMode GetServiceStartMode(string serviceName)
        {
            using var sc = new ServiceController(serviceName);
            return sc.StartType;
        }

        private static void SetServiceStartMode(string serviceName, ServiceStartMode mode)
        {

            var startArg = mode switch
            {
                ServiceStartMode.Automatic => "auto",
                ServiceStartMode.Manual    => "demand",
                ServiceStartMode.Disabled  => "disabled",
                ServiceStartMode.Boot      => "boot",
                ServiceStartMode.System    => "system",
                _ => "demand"
            };
            var psi = new ProcessStartInfo("sc.exe", $"config {serviceName} start= {startArg}")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = Process.Start(psi);
            p?.WaitForExit(5000);
        }
    }
}
