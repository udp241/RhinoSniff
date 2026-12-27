using System.Runtime.InteropServices;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;

namespace RhinoSniff.Avalonia.Services;

public static class BreathingBorderManager
{
    private const int CycleMs = 1800;
    private const int WinTickMs = 50;
    private const int LinuxTickMs = 120;
    private const int DwmwaBorderColor = 34;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref uint pvAttribute, int cbAttribute);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindow(IntPtr hwnd);

    private sealed class Registered
    {
        public required WeakReference<Window> WinRef { get; init; }
        public Border? FrameBorder { get; init; }
        public SolidColorBrush? FrameBrush { get; init; }
        public IntPtr Hwnd { get; set; }
        public uint LastDwmColor { get; set; }
    }

    private static readonly List<Registered> Windows = new();
    private static readonly object Sync = new();
    private static DispatcherTimer? _timer;

    private static Color _accent = Color.FromRgb(0x00, 0x89, 0x7B);
    private static Color _dim = Color.FromRgb(0x00, 0x44, 0x3D);
    private static Color _bright = Color.FromRgb(0x80, 0xC4, 0xBD);

    private static readonly bool IsWin11 = OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000);

    public static void NotifyAccentChanged(string hex)
    {
        if (string.IsNullOrWhiteSpace(hex)) return;
        try
        {
            var c = Color.Parse(hex);
            if (c.A == 0) c = Color.FromArgb(0xFF, c.R, c.G, c.B);
            RecomputeEndpoints(c);
            ApplyTick();
        }
        catch { }
    }

    public static void Register(Window window, params Border[] frameBorders)
    {
        if (window == null) return;

        SolidColorBrush? brush = null;
        if (frameBorders != null && frameBorders.Length > 0)
        {
            brush = new SolidColorBrush(ComputeBreathColor(window));
            foreach (var b in frameBorders)
            {
                if (b != null) b.Background = brush;
            }
        }

        var entry = new Registered
        {
            WinRef = new WeakReference<Window>(window),
            FrameBorder = frameBorders?.FirstOrDefault(),
            FrameBrush = brush,
            Hwnd = TryGetHwnd(window),
            LastDwmColor = 0
        };

        lock (Sync)
        {
            if (Windows.Any(r => r.WinRef.TryGetTarget(out var existing) && ReferenceEquals(existing, window)))
                return;

            Windows.Add(entry);
            StartTimerIfNeeded();
        }

        window.Opened += OnWindowOpened;
        window.Activated += OnWindowFocusChanged;
        window.Deactivated += OnWindowFocusChanged;
        window.Closed += OnWindowClosed;
    }

    public static void Unregister(Window window)
    {
        if (window == null) return;
        lock (Sync)
        {
            Windows.RemoveAll(r => !r.WinRef.TryGetTarget(out var w) || ReferenceEquals(w, window));
            if (Windows.Count == 0) StopTimer();
        }
    }

    public static Color ComputeBreathColor(Window? window)
    {
        if (window != null && !window.IsActive)
            return _dim;
        return Lerp(_dim, _bright, SineValue01());
    }

    public static Color ComputeFocusedBreathColor() => Lerp(_dim, _bright, SineValue01());

    private static double SineValue01()
    {
        var ms = (DateTime.UtcNow.Ticks / TimeSpan.TicksPerMillisecond) % CycleMs;
        var phase01 = (double)ms / CycleMs;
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

        lock (Sync)
        {
            foreach (var r in Windows) r.LastDwmColor = 0;
        }
    }

    private static Color Lerp(Color a, Color b, double t) => Color.FromArgb(
        0xFF,
        (byte)(a.R + (b.R - a.R) * t),
        (byte)(a.G + (b.G - a.G) * t),
        (byte)(a.B + (b.B - a.B) * t));

    private static uint ToColorref(Color c) => (uint)(c.R | (c.G << 8) | (c.B << 16));

    private static IntPtr TryGetHwnd(Window window)
    {
        try { return window.TryGetPlatformHandle()?.Handle ?? IntPtr.Zero; }
        catch { return IntPtr.Zero; }
    }

    private static void StartTimerIfNeeded()
    {
        if (_timer != null) return;
        _timer = new DispatcherTimer(DispatcherPriority.Background)
        {
            Interval = TimeSpan.FromMilliseconds(IsWin11 ? WinTickMs : LinuxTickMs)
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

    private static void OnTimerTick(object? sender, EventArgs e) => ApplyTick();

    private static void ApplyTick()
    {
        var lit = Lerp(_dim, _bright, SineValue01());
        var litRef = ToColorref(lit);
        var dimRef = ToColorref(_dim);
        var fg = IsWin11 ? GetForegroundWindow() : IntPtr.Zero;

        lock (Sync)
        {
            for (int i = Windows.Count - 1; i >= 0; i--)
            {
                var r = Windows[i];
                if (!r.WinRef.TryGetTarget(out var win))
                {
                    Windows.RemoveAt(i);
                    continue;
                }

                if (r.FrameBrush != null)
                {
                    var targetColor = win.IsActive ? lit : _dim;
                    if (r.FrameBrush.Color != targetColor)
                        r.FrameBrush.Color = targetColor;
                }

                if (IsWin11)
                {
                    if (r.Hwnd == IntPtr.Zero) r.Hwnd = TryGetHwnd(win);
                    if (r.Hwnd != IntPtr.Zero && IsWindow(r.Hwnd))
                    {
                        var desired = (r.Hwnd == fg) ? litRef : dimRef;
                        if (desired != r.LastDwmColor)
                        {
                            DwmSetWindowAttribute(r.Hwnd, DwmwaBorderColor, ref desired, sizeof(uint));
                            r.LastDwmColor = desired;
                        }
                    }
                }
            }

            if (Windows.Count == 0) StopTimer();
        }
    }

    private static void OnWindowOpened(object? sender, EventArgs e)
    {
        if (sender is not Window w) return;
        lock (Sync)
        {
            var r = Windows.FirstOrDefault(x => x.WinRef.TryGetTarget(out var target) && ReferenceEquals(target, w));
            if (r != null && r.Hwnd == IntPtr.Zero)
                r.Hwnd = TryGetHwnd(w);
        }
        ApplyTick();
    }

    private static void OnWindowFocusChanged(object? sender, EventArgs e) => ApplyTick();

    private static void OnWindowClosed(object? sender, EventArgs e)
    {
        if (sender is not Window w) return;
        w.Opened -= OnWindowOpened;
        w.Activated -= OnWindowFocusChanged;
        w.Deactivated -= OnWindowFocusChanged;
        w.Closed -= OnWindowClosed;
        Unregister(w);
    }
}
