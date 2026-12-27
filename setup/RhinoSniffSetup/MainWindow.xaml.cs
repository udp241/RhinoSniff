using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace RhinoSniffSetup
{
    public partial class MainWindow : Window
    {
        private readonly Random _rng = new Random();
        private readonly List<Particle> _particles = new List<Particle>();
        private DispatcherTimer _particleTimer;
        private bool _busy;
        private bool _done;
        private bool _uninstall;
        private string _exePathAfterInstall;

        private class Particle
        {
            public Ellipse Dot;
            public double X, Y, Speed, Radius;
        }

        public MainWindow()
        {
            InitializeComponent();
            _uninstall = App.UninstallMode;
            Loaded += OnLoaded;
        }

        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            StartBlobDrift();
            StartRings();
            StartParticles();

            if (_uninstall)
            {
                string dir = Installer.DetectInstallDir();
                PathBox.Text = string.IsNullOrEmpty(dir) ? "RhinoSniff (not found)" : dir;
                BrowseBtn.Visibility = Visibility.Collapsed;
                ActionBtn.Content = "Uninstall RhinoSniff";
                StatusText.Text = "Remove RhinoSniff from this PC.";
            }
            else
            {
                PathBox.Text = Installer.DefaultInstallDir;
            }
        }

        private void StartBlobDrift()
        {
            AnimateTranslate(Blob1T, 60, 50, 14);
            AnimateTranslate(Blob2T, -50, -40, 18);
        }

        private void AnimateTranslate(TranslateTransform t, double dx, double dy, double seconds)
        {
            var ax = new DoubleAnimation(0, dx, TimeSpan.FromSeconds(seconds))
            { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase() };
            var ay = new DoubleAnimation(0, dy, TimeSpan.FromSeconds(seconds))
            { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever, EasingFunction = new SineEase() };
            t.BeginAnimation(TranslateTransform.XProperty, ax);
            t.BeginAnimation(TranslateTransform.YProperty, ay);
        }

        private void StartRings()
        {
            StartRing(Ring1, Ring1S, 0.0);
            StartRing(Ring2, Ring2S, 1.07);
            StartRing(Ring3, Ring3S, 2.13);
        }

        private void StartRing(Ellipse ring, ScaleTransform s, double delaySeconds)
        {
            var dur = TimeSpan.FromSeconds(3.2);
            var begin = TimeSpan.FromSeconds(delaySeconds);

            var scale = new DoubleAnimation(0.2, 4.6, dur)
            { RepeatBehavior = RepeatBehavior.Forever, BeginTime = begin };
            var fade = new DoubleAnimation(0.55, 0.0, dur)
            { RepeatBehavior = RepeatBehavior.Forever, BeginTime = begin };

            s.BeginAnimation(ScaleTransform.ScaleXProperty, scale);
            s.BeginAnimation(ScaleTransform.ScaleYProperty, scale);
            ring.BeginAnimation(OpacityProperty, fade);
        }

        private void StartParticles()
        {
            for (int i = 0; i < 24; i++)
            {
                double r = _rng.NextDouble() * 1.6 + 0.5;
                var dot = new Ellipse
                {
                    Width = r * 2,
                    Height = r * 2,
                    Fill = new SolidColorBrush(Color.FromArgb(
                        (byte)(_rng.Next(30, 140)), 0x00, 0xD6, 0xBB))
                };
                var p = new Particle
                {
                    Dot = dot,
                    X = _rng.NextDouble() * 560,
                    Y = _rng.NextDouble() * 660,
                    Speed = _rng.NextDouble() * 0.35 + 0.08,
                    Radius = r
                };
                Canvas.SetLeft(dot, p.X);
                Canvas.SetTop(dot, p.Y);
                ParticleCanvas.Children.Add(dot);
                _particles.Add(p);
            }

            _particleTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(16) };
            _particleTimer.Tick += (s, e) =>
            {
                foreach (var p in _particles)
                {
                    p.Y -= p.Speed;
                    if (p.Y < -4) { p.Y = 664; p.X = _rng.NextDouble() * 560; Canvas.SetLeft(p.Dot, p.X); }
                    Canvas.SetTop(p.Dot, p.Y);
                }
            };
            _particleTimer.Start();
        }

        private void TitleBar_Drag(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            if (e.ButtonState == System.Windows.Input.MouseButtonState.Pressed && !_busy)
                DragMove();
        }

        private void Close_Click(object sender, RoutedEventArgs e)
        {
            if (!_busy) Close();
        }

        private void Browse_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new System.Windows.Forms.FolderBrowserDialog
            {
                Description = "Choose where to install RhinoSniff",
                UseDescriptionForTitle = true,
                SelectedPath = PathBox.Text
            };
            if (dlg.ShowDialog() == System.Windows.Forms.DialogResult.OK)
                PathBox.Text = System.IO.Path.Combine(dlg.SelectedPath, "RhinoSniff");
        }

        private async void Action_Click(object sender, RoutedEventArgs e)
        {
            if (_busy) return;

            if (_done)
            {
                if (!_uninstall && !string.IsNullOrEmpty(_exePathAfterInstall) && File.Exists(_exePathAfterInstall))
                    TryLaunch(_exePathAfterInstall);
                Close();
                return;
            }

            _busy = true;
            ActionBtn.IsEnabled = false;
            BrowseBtn.IsEnabled = false;
            CloseBtn.IsEnabled = false;

            var progress = new Progress<InstallProgress>(OnProgress);

            try
            {
                if (_uninstall)
                {
                    string dir = Installer.DetectInstallDir();
                    await System.Threading.Tasks.Task.Run(() => Installer.Uninstall(dir, progress));
                    SetProgress(1.0, "RhinoSniff has been removed.");
                    ActionBtn.Content = "Close";
                }
                else
                {
                    string target = PathBox.Text.Trim();
                    await System.Threading.Tasks.Task.Run(() => Installer.Install(target, progress));
                    _exePathAfterInstall = System.IO.Path.Combine(target, "RhinoSniff.Avalonia.exe");
                    SetProgress(1.0, "Done. RhinoSniff is installed.");
                    ActionBtn.Content = "Launch RhinoSniff";
                }
                _done = true;
            }
            catch (Exception ex)
            {
                SetProgress(0, "Failed: " + ex.Message);
                MessageBox.Show(ex.ToString(), "RhinoSniff Setup", MessageBoxButton.OK, MessageBoxImage.Error);
                ActionBtn.Content = _uninstall ? "Retry" : "Retry install";
            }
            finally
            {
                _busy = false;
                ActionBtn.IsEnabled = true;
                CloseBtn.IsEnabled = true;
            }
        }

        private void OnProgress(InstallProgress p) => SetProgress(p.Percent, p.Message);

        private void SetProgress(double frac, string message)
        {
            if (frac < 0) frac = 0; if (frac > 1) frac = 1;
            var track = ProgressFill.Parent as Border;
            double w = track != null ? track.ActualWidth - 2 : 0;
            if (w < 0) w = 0;
            ProgressFill.Width = w * frac;
            if (message != null) StatusText.Text = message;
        }

        private void TryLaunch(string exe)
        {
            try { Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true }); }
            catch { }
        }
    }
}
