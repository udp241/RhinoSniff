using System;
using System.Windows;

namespace RhinoSniffSetup
{
    public partial class App : Application
    {

        public static bool UninstallMode { get; private set; }

        protected override void OnStartup(StartupEventArgs e)
        {
            foreach (string arg in e.Args)
            {
                string a = arg.Trim().TrimStart('-', '/').ToLowerInvariant();
                if (a == "uninstall" || a == "remove")
                    UninstallMode = true;
            }

            base.OnStartup(e);

            var win = new MainWindow();
            MainWindow = win;
            win.Show();
        }
    }
}
