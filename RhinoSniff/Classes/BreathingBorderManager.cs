using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;

namespace RhinoSniff.Classes
{


    public static class BreathingBorderManager
    {


        private const int CycleMs = 1800;
        private const int TickMs = 50;


        private const int DWMWA_BORDER_COLOR = 34;

        [DllImport("dwmapi.dll", PreserveSig = true)]
        private static extern int DwmSetWindowAttribute(
            IntPtr hwnd, int attr, ref uint pvAttribute, int cbAttribute);

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsWindow(IntPtr hwnd);


        private sealed class Registered
        {
            public WeakReference<Window> WinRef;
            public IntPtr Hwnd;
            public uint LastDwmColor;
        }

        private static readonly List<Registered> _windows = new();
        private static readonly object _lock = new();
        private static DispatcherTimer _timer;


        private static Color _accent    = Color.FromRgb(0x00, 0x89, 0x7B);
        private static Color _dim       = Color.FromRgb(0x00, 0x44, 0x3D);
        private static Color _bright    = Color.FromRgb(0x80, 0xC4, 0xBD);


        private static readonly bool _isWin11 =
            Environment.OSVersion.Platform == PlatformID.Win32NT &&
            Environment.OSVersion.Version.Major >= 10 &&
            Environment.OSVersion.Version.Build >= 22000;


        public static void NotifyAccentChanged(string hex)
        {
            if (string.IsNullOrWhiteSpace(hex)) return;
            try
            {
                var c = (Color)ColorConverter.ConvertFromString(hex);
                if (c.A == 0) c.A = 0xFF;
                RecomputeEndpoints(c);
            }
            catch
            {

            }
        }


        public static void Register(Window window)
        {
            if (window == null) return;


            IntPtr hwnd;
            try { hwnd = new WindowInteropHelper(window).EnsureHandle(); }
            catch { return; }
            if (hwnd == IntPtr.Zero) return;

            lock (_lock)
            {

                foreach (var r in _windows)
                    if (r.Hwnd == hwnd) return;

                _windows.Add(new Registered
                {
                    WinRef = new WeakReference<Window>(window),
                    Hwnd = hwnd,
                    LastDwmColor = 0,
                });

                StartTimerIfNeeded();
            }


            window.Closed += OnWindowClosed;
        }


        public static void Unregister(Window window)
        {
            if (window == null) return;
            IntPtr hwnd;
            try { hwnd = new WindowInteropHelper(window).Handle; }
            catch { return; }
            UnregisterHwnd(hwnd);
        }


        public static Color ComputeBreathColor(Window window)
        {

            if (window != null && !window.IsActive)
                return _dim;

            double s = SineValue01();
            return Lerp(_dim, _bright, s);
        }


        public static Color ComputeFocusedBreathColor() => Lerp(_dim, _bright, SineValue01());


        private static double SineValue01()
        {

            long ms = (DateTime.UtcNow.Ticks / TimeSpan.TicksPerMillisecond) % CycleMs;
            double phase01 = (double)ms / CycleMs;

            return (Math.Sin(phase01 * 2.0 * Math.PI) + 1.0) * 0.5;
        }

        private static void RecomputeEndpoints(Color accent)
        {
            _accent = accent;


            _dim = Color.FromArgb(0xFF,
                (byte)(accent.R * 0.5),
                (byte)(accent.G * 0.5),
                (byte)(accent.B * 0.5));
            _bright = Color.FromArgb(0xFF,
                (byte)(accent.R + (255 - accent.R) * 0.5),
                (byte)(accent.G + (255 - accent.G) * 0.5),
                (byte)(accent.B + (255 - accent.B) * 0.5));


            lock (_lock)
            {
                foreach (var r in _windows) r.LastDwmColor = 0;
            }
        }

        private static Color Lerp(Color a, Color b, double t)
        {
            return Color.FromArgb(
                0xFF,
                (byte)(a.R + (b.R - a.R) * t),
                (byte)(a.G + (b.G - a.G) * t),
                (byte)(a.B + (b.B - a.B) * t));
        }


        private static uint ToColorref(Color c) =>
            (uint)(c.R | (c.G << 8) | (c.B << 16));

        private static void StartTimerIfNeeded()
        {
            if (_timer != null) return;
            _timer = new DispatcherTimer(DispatcherPriority.Render)
            {
                Interval = TimeSpan.FromMilliseconds(TickMs),
            };
            _timer.Tick += OnTimerTick;
            _timer.Start();
        }

        private static void StopTimer()
        {
            if (_timer == null) return;
            _timer.Stop();
            _timer.Tick -= OnTimerTick;
            _timer = null;
        }


        private static void OnTimerTick(object sender, EventArgs e)
        {


            if (!_isWin11) return;

            Color lit = Lerp(_dim, _bright, SineValue01());
            uint litRef = ToColorref(lit);
            uint dimRef = ToColorref(_dim);
            IntPtr fg = GetForegroundWindow();

            lock (_lock)
            {
                for (int i = _windows.Count - 1; i >= 0; i--)
                {
                    var r = _windows[i];
                    if (r.Hwnd == IntPtr.Zero || !IsWindow(r.Hwnd))
                    {
                        _windows.RemoveAt(i);
                        continue;
                    }

                    uint desired = (r.Hwnd == fg) ? litRef : dimRef;
                    if (desired != r.LastDwmColor)
                    {
                        DwmSetWindowAttribute(r.Hwnd, DWMWA_BORDER_COLOR, ref desired, sizeof(uint));
                        r.LastDwmColor = desired;
                    }
                }

                if (_windows.Count == 0)
                    StopTimer();
            }
        }

        private static void OnWindowClosed(object sender, EventArgs e)
        {
            if (sender is not Window w) return;
            w.Closed -= OnWindowClosed;
            try
            {
                IntPtr hwnd = new WindowInteropHelper(w).Handle;
                UnregisterHwnd(hwnd);
            }
            catch {  }
        }

        private static void UnregisterHwnd(IntPtr hwnd)
        {
            if (hwnd == IntPtr.Zero) return;
            lock (_lock)
            {
                for (int i = _windows.Count - 1; i >= 0; i--)
                {
                    if (_windows[i].Hwnd == hwnd)
                        _windows.RemoveAt(i);
                }
                if (_windows.Count == 0)
                    StopTimer();
            }
        }
    }
}
