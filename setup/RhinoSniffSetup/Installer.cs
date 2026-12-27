using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using Microsoft.Win32;

namespace RhinoSniffSetup
{
    public class InstallProgress
    {
        public double Percent;
        public string Message;
        public InstallProgress(double percent, string message) { Percent = percent; Message = message; }
    }

    public static class Installer
    {
        public const string AppName = "RhinoSniff";
        public const string Version = "3.0.3";
        public const string Publisher = "Rhino";
        public const string AboutUrl = "https://github.com/udp241/RhinoSniff";
        public const string PayloadName = "RhinoSniff.payload.zip";
        public const string ExeName = "RhinoSniff.Avalonia.exe";
        public const string UninstallerName = "uninstall.exe";
        private const string UninstallKeyPath =
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RhinoSniff";

        public static string DefaultInstallDir =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), AppName);

        private static string SetupExePath =>
            Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule.FileName;

        private static string SetupDir => Path.GetDirectoryName(SetupExePath);

        public static void Install(string targetDir, IProgress<InstallProgress> progress)
        {
            if (string.IsNullOrWhiteSpace(targetDir))
                throw new ArgumentException("No install location selected.");

            Report(progress, 0.04, "Preparing files...");
            Directory.CreateDirectory(targetDir);

            using (Stream payloadStream = OpenPayload())
            using (var zip = new ZipArchive(payloadStream, ZipArchiveMode.Read))
            {
                int total = zip.Entries.Count;
                int i = 0;
                foreach (var entry in zip.Entries)
                {
                    i++;
                    string destPath = Path.GetFullPath(Path.Combine(targetDir, entry.FullName));
                    if (!destPath.StartsWith(Path.GetFullPath(targetDir), StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (string.IsNullOrEmpty(entry.Name))
                    {
                        Directory.CreateDirectory(destPath);
                        continue;
                    }
                    Directory.CreateDirectory(Path.GetDirectoryName(destPath));
                    entry.ExtractToFile(destPath, overwrite: true);

                    if (i % 8 == 0 || i == total)
                        Report(progress, 0.06 + 0.72 * i / Math.Max(1, total), "Copying RhinoSniff...");
                }
            }

            Report(progress, 0.82, "Writing uninstaller...");
            string uninstaller = Path.Combine(targetDir, UninstallerName);
            try { File.Copy(SetupExePath, uninstaller, overwrite: true); } catch { }

            string appExe = Path.Combine(targetDir, ExeName);

            Report(progress, 0.88, "Creating shortcuts...");
            TryCreateShortcut(
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), AppName + ".lnk"),
                appExe, targetDir, "RhinoSniff - packet sniffer & network analysis");
            TryCreateShortcut(
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), AppName + ".lnk"),
                appExe, targetDir, "RhinoSniff");

            Report(progress, 0.94, "Registering uninstaller...");
            WriteUninstallKey(targetDir, appExe, uninstaller);

            Report(progress, 0.97, "Checking Npcap driver...");
            EnsureNpcap(progress);

            Report(progress, 1.0, "Done.");
        }

        private static Stream OpenPayload()
        {
            Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(PayloadName);
            if (s != null) return s;
            string beside = Path.Combine(SetupDir, PayloadName);
            if (File.Exists(beside)) return File.OpenRead(beside);
            throw new FileNotFoundException(
                "The app payload (" + PayloadName + ") was not found inside the installer or next to it. " +
                "Rebuild with setup\\build_setup.bat.");
        }

        private static bool IsNpcapInstalled()
        {
            try
            {
                using (var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                {
                    if (hklm.OpenSubKey(@"SOFTWARE\WOW6432Node\Npcap") != null) return true;
                    if (hklm.OpenSubKey(@"SOFTWARE\Npcap") != null) return true;
                    if (hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\npcap") != null) return true;
                }
            }
            catch { }
            return false;
        }

        private static void EnsureNpcap(IProgress<InstallProgress> progress)
        {
            if (IsNpcapInstalled()) return;

            Stream embedded = Assembly.GetExecutingAssembly().GetManifestResourceStream("npcap.exe");
            if (embedded != null)
            {
                string tmp = Path.Combine(Path.GetTempPath(), "npcap_rhinosniff_setup.exe");
                using (embedded)
                using (var f = File.Create(tmp))
                    embedded.CopyTo(f);
                RunNpcap(tmp, progress);
                return;
            }

            string beside = Directory.GetFiles(SetupDir, "npcap*.exe").FirstOrDefault();
            if (beside != null)
            {
                RunNpcap(beside, progress);
                return;
            }

            Report(progress, 0.98, "Npcap needed - opening download page...");
            TryOpen("https://npcap.com/#download");
        }

        private static void RunNpcap(string exePath, IProgress<InstallProgress> progress)
        {
            Report(progress, 0.98, "Installing Npcap driver (follow the prompts)...");
            try
            {
                var p = Process.Start(new ProcessStartInfo(exePath) { UseShellExecute = true });
                p?.WaitForExit();
            }
            catch { }
        }

        private static void TryOpen(string url)
        {
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
        }

        public static string DetectInstallDir()
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var key = baseKey.OpenSubKey(UninstallKeyPath))
                {
                    string dir = key?.GetValue("InstallLocation") as string;
                    if (!string.IsNullOrEmpty(dir)) return dir;
                }
            }
            catch { }
            return SetupDir;
        }

        public static void Uninstall(string installDir, IProgress<InstallProgress> progress)
        {
            Report(progress, 0.1, "Removing shortcuts...");
            TryDelete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), AppName + ".lnk"));
            TryDelete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), AppName + ".lnk"));

            Report(progress, 0.4, "Removing registry entry...");
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    baseKey.DeleteSubKeyTree(UninstallKeyPath, throwOnMissingSubKey: false);
            }
            catch { }

            Report(progress, 0.7, "Removing program files...");
            // the running uninstaller can't delete its own folder, so a detached cmd does it
            if (!string.IsNullOrEmpty(installDir) && Directory.Exists(installDir))
            {
                string cmd = "/c timeout /t 2 /nobreak >nul & rmdir /s /q \"" + installDir + "\"";
                try
                {
                    Process.Start(new ProcessStartInfo("cmd.exe", cmd)
                    {
                        CreateNoWindow = true,
                        UseShellExecute = false,
                        WindowStyle = ProcessWindowStyle.Hidden
                    });
                }
                catch { }
            }
            Report(progress, 1.0, "Done.");
        }

        private static void Report(IProgress<InstallProgress> p, double pct, string msg)
            => p?.Report(new InstallProgress(pct, msg));

        private static void TryCreateShortcut(string lnkPath, string targetExe, string workDir, string description)
        {
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null) return;
                dynamic shell = Activator.CreateInstance(shellType);
                dynamic sc = shell.CreateShortcut(lnkPath);
                sc.TargetPath = targetExe;
                sc.WorkingDirectory = workDir;
                sc.IconLocation = targetExe + ",0";
                sc.Description = description;
                sc.Save();
            }
            catch { }
        }

        private static void TryDelete(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }

        private static void WriteUninstallKey(string installDir, string appExe, string uninstaller)
        {
            try
            {
                using (var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var key = baseKey.CreateSubKey(UninstallKeyPath))
                {
                    if (key == null) return;
                    key.SetValue("DisplayName", AppName);
                    key.SetValue("DisplayVersion", Version);
                    key.SetValue("Publisher", Publisher);
                    key.SetValue("DisplayIcon", appExe);
                    key.SetValue("InstallLocation", installDir);
                    key.SetValue("UninstallString", "\"" + uninstaller + "\" --uninstall");
                    key.SetValue("QuietUninstallString", "\"" + uninstaller + "\" --uninstall");
                    key.SetValue("URLInfoAbout", AboutUrl);
                    key.SetValue("NoModify", 1, RegistryValueKind.DWord);
                    key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                    try
                    {
                        long bytes = DirSize(new DirectoryInfo(installDir));
                        key.SetValue("EstimatedSize", (int)(bytes / 1024), RegistryValueKind.DWord);
                    }
                    catch { }
                }
            }
            catch { }
        }

        private static long DirSize(DirectoryInfo d)
        {
            long size = 0;
            foreach (var f in d.GetFiles()) size += f.Length;
            foreach (var sub in d.GetDirectories()) size += DirSize(sub);
            return size;
        }
    }
}
