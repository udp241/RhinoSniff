using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Media;
using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using RhinoSniff.Classes;
using RhinoSniff.Interfaces;
using RhinoSniff.Models;
using RhinoSniff.Views;
using MaterialDesignThemes.Wpf;
using Microsoft.Win32;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;
using SharpPcap.Npcap;
using WpfAnimatedGif;
using static RhinoSniff.Extensions;
using Label = RhinoSniff.Models.Label;
using Theme = RhinoSniff.Models.Theme;

namespace RhinoSniff.Windows;

[Obfuscation(Feature = "apply to member * when constructor: virtualization", Exclude = false)]
public partial class MainWindow : Window
{
    public static readonly RoutedUICommand AnalyseCommand =
        new("Analyse", "AnalyseCommand", typeof(MainWindow));

    public static readonly RoutedUICommand ClearAllCommand =
        new("Clear", "ClearAllCommand", typeof(MainWindow));

    public static readonly RoutedUICommand MoveToGamesCommand =
        new("Move to Games", "MoveToGamesCommand", typeof(MainWindow));

    public static readonly RoutedUICommand CopyCommand =
        new("Copy", "CopyCommand", typeof(MainWindow));

    public static readonly RoutedUICommand ExportCommand =
        new("Export", "ExportCommand", typeof(MainWindow));

    public static readonly RoutedUICommand ExportPcapCommand =
        new("Export PCAP", "ExportPcapCommand", typeof(MainWindow));

    public static readonly RoutedUICommand ExportTheme =
        new("Export", "ExportTheme", typeof(MainWindow));

    public static readonly RoutedUICommand WhoisAllCommand =
        new("WHOIS All", "WhoisAllCommand", typeof(MainWindow));

    public static readonly RoutedUICommand HandleCaptions =
        new("Handle captions", "HandleCaptions", typeof(MainWindow));

    public static readonly RoutedUICommand HideSideView =
        new("Hide side view", "HideSideView", typeof(MainWindow));

    public static readonly RoutedUICommand HideNotification =
        new("Hide notification", "HideNotification", typeof(MainWindow));

    public static readonly RoutedUICommand ImportTheme =
        new("Import", "ImportTheme", typeof(MainWindow));

    public static readonly DependencyProperty IsDialogOpenProperty =
        DependencyProperty.Register("IsDialogOpen", typeof(bool),
            typeof(Window), new UIPropertyMetadata(false));

    public static readonly DependencyProperty IsSniffingProperty =
        DependencyProperty.Register("IsSniffing", typeof(bool),
            typeof(Window), new UIPropertyMetadata(false));

    public static readonly RoutedUICommand LabelCommand =
        new("Add to labels", "LabelCommand", typeof(MainWindow));

    public static readonly RoutedUICommand LocateCommand =
        new("Locate", "LocateCommand", typeof(MainWindow));

    public static readonly RoutedUICommand OpenAdapter =
        new("Open adapter", "OpenAdapter", typeof(MainWindow));

    public static readonly RoutedUICommand OpenArp =
        new("Open Arp", "OpenArp", typeof(MainWindow));

    public static readonly RoutedUICommand OpenFilters =
        new("Open filters", "OpenFilters", typeof(MainWindow));

    public static readonly RoutedUICommand OpenLog =
        new("Open log", "OpenLog", typeof(MainWindow));

    public static readonly RoutedUICommand OpenSettings =
        new("Open settings", "OpenSettings", typeof(MainWindow));

    public static readonly RoutedUICommand OpenXbox =
        new("Open Xbox", "OpenXbox", typeof(MainWindow));

    public static readonly RoutedUICommand RefreshAdaptersCommand =
        new("Refresh", "RefreshAdaptersCommand", typeof(MainWindow));

    public static readonly RoutedUICommand RemoveAtCommand =
        new("Remove", "RemoveAtCommand", typeof(MainWindow));


    public static readonly RoutedUICommand TcpProbeCommand =
        new("Probe", "TcpProbeCommand", typeof(MainWindow));


    public static readonly RoutedUICommand PacketTestCommand =
        new("Packet Test", "PacketTestCommand", typeof(MainWindow));

    public static readonly RoutedUICommand PortScanCommand =
        new("Port Scan", "PortScanCommand", typeof(MainWindow));

    public static readonly RoutedUICommand GeoIpLookupCommand =
        new("Geo IP Lookup", "GeoIpLookupCommand", typeof(MainWindow));

    public static readonly RoutedUICommand HideIspCommand =
        new("Hide ISP", "HideIspCommand", typeof(MainWindow));

    public static readonly RoutedUICommand ToggleCapture =
        new("Toggle capture", "ToggleCapture", typeof(MainWindow));

    public static readonly RoutedUICommand TogglePanelCommand =
        new("Toggle", "TogglePanelCommand", typeof(MainWindow));

    private readonly DispatcherTimer authTask = new();

    public BitmapImage BackgroundCache;

    private readonly List<int> blacklistedPorts = new();

    private readonly NotifyBindingList<CaptureGrid> dataSource = new();
    private readonly NotifyBindingList<CaptureGrid> gamesDataSource = new();
    private readonly NotifyBindingList<CaptureGrid> partyDataSource = new();
    private int activeTab;

    private readonly TimeSpan lastStatisticsInterval = new(0, 0, 1);

    private readonly object queueLock = new();

    private PacketAnalyserWindow analyserWindow;

    private ConcurrentDictionary<IPAddress, Packet> analyserData = new();

    private ArpDevice arpDevices;

    private Thread arpThread;

    private bool arpThreadStop;

    private bool arpOpenedDevice;

    private PacketArrivalEventHandler arrivalEventHandler;

    private Thread backgroundThread;

    private bool backgroundThreadStop;

    private List<IPAddress> blacklistedAddresses = new();

    private ICaptureStatistics captureStatistics;

    private CaptureStoppedEventHandler captureStoppedEventHandler;

    private bool closeStoryBoardCompleted;

    private object currentView;

    private string currentWallpaper = "None";

    private ICaptureDevice device;

    private List<IPAddress> ipAddresses = new();

    private bool isControlPanelOpen = true;

    private bool isPoisoning;

    private DateTime lastStatisticsOutput;

    private bool isNotificationOpen;

    private bool isNotificationQueued;

    private int packetCount;

    private List<RawCapture> packetQueue = new();

    private Queue<PacketWrapper> packetStrings;

    private bool settingsView;

    private bool statisticsUiNeedsUpdate;


    private readonly List<RawCapture> pcapBuffer = new();
    private readonly object pcapLock = new();


    private long _fwdSeen;
    private long _fwdIpv4;
    private long _fwdDstIsUs;
    private long _fwdTargetToGw;
    private long _fwdSentTargetToGw;
    private long _fwdGwToTarget;
    private long _fwdSentGwToTarget;
    private long _fwdNoDstTargetMatch;
    private long _fwdSrcNoMatch;
    private long _fwdSendFail;
    private long _fwdQueueDrop;
    private long _ppUpFromTarget;
    private long _ppDownToTarget;
    private System.Threading.Timer _fwdDebugTimer;


    private readonly System.Collections.Concurrent.BlockingCollection<byte[]> _fwdQueue =
        new(new System.Collections.Concurrent.ConcurrentQueue<byte[]>(), 4096);
    private Thread _fwdWorkerThread;
    private volatile bool _fwdWorkerStop;


    private int bandwidthPacketCount;
    private DateTime bandwidthLastReset = DateTime.UtcNow;


    private readonly ConcurrentDictionary<string, TrafficCounter> trafficCounters = new();
    private readonly DispatcherTimer trafficUpdateTimer = new();

    public MainWindow()
    {
        try
        {
            InitializeComponent();
            Classes.ThemeManager.StampWindowBorder(this);
            Classes.ThemeManager.HookBorderAutoHeal(this);
            Classes.BreathingBorderManager.Register(this);


            Dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Loaded,
                new Action(() => Classes.ThemeManager.StampWindowBorder(this)));

            MainDataGrid.ItemsSource = dataSource;

            dataSource.AddingNew += DataSource_AddingNew;
            dataSource.RaiseListChangedEvents = true;
            dataSource.ListChanged += DataSource_ListChanged;

            gamesDataSource.RaiseListChangedEvents = true;
            gamesDataSource.ListChanged += DataSource_ListChanged;

            partyDataSource.RaiseListChangedEvents = true;
            partyDataSource.ListChanged += DataSource_ListChanged;
            ResetTitle();

            Title = "RhinoSniff";

            Initialize();


            CommandBindings.Add(new CommandBinding(ExportTheme, ExportThemeEvent));
            CommandBindings.Add(new CommandBinding(ImportTheme, ImportThemeEvent));
            CommandBindings.Add(new CommandBinding(OpenLog, OpenLogEvent));
            CommandBindings.Add(new CommandBinding(ToggleCapture, ToggleCaptureEvent));
            CommandBindings.Add(new CommandBinding(OpenSettings, OpenSettingsEvent));
            CommandBindings.Add(new CommandBinding(HideSideView, HideSideViewEvent));
            CommandBindings.Add(new CommandBinding(HandleCaptions, HandleCaptionsEvent));
            CommandBindings.Add(new CommandBinding(OpenFilters, OpenFiltersEvent));
            CommandBindings.Add(new CommandBinding(OpenAdapter, OpenAdapterEvent));
            CommandBindings.Add(new CommandBinding(OpenArp, OpenArpEvent));
            CommandBindings.Add(new CommandBinding(TogglePanelCommand, TogglePanelEvent));
            CommandBindings.Add(new CommandBinding(CopyCommand, CopyMenuItemEvent));
            CommandBindings.Add(new CommandBinding(LocateCommand, LocateMenuItemEvent));
            CommandBindings.Add(new CommandBinding(TcpProbeCommand, TcpProbeMenuItemEvent));
            CommandBindings.Add(new CommandBinding(ExportCommand, ExportMenuItemEvent));
            CommandBindings.Add(new CommandBinding(ClearAllCommand, ClearAllMenuItemEvent));
            CommandBindings.Add(new CommandBinding(RemoveAtCommand, RemoveAtMenuItemEvent));
            CommandBindings.Add(new CommandBinding(MoveToGamesCommand, MoveToGamesEvent));
            CommandBindings.Add(new CommandBinding(AnalyseCommand, AnalyseMenuItemEvent));


            if (!Globals.Settings.ShowOtherInfoTab)
                AllTrafficTab.Visibility = Visibility.Collapsed;
            CommandBindings.Add(new CommandBinding(LabelCommand, AddToLabelsMenuItemEvent));
            CommandBindings.Add(new CommandBinding(RefreshAdaptersCommand, RefreshAdaptersEvent));
            CommandBindings.Add(new CommandBinding(HideNotification, HideNotificationEvent));
            CommandBindings.Add(new CommandBinding(ExportPcapCommand, ExportPcapMenuItemEvent));
            CommandBindings.Add(new CommandBinding(WhoisAllCommand, WhoisAllMenuItemEvent));


            CommandBindings.Add(new CommandBinding(PacketTestCommand, PacketTestMenuItemEvent));
            CommandBindings.Add(new CommandBinding(PortScanCommand, PortScanMenuItemEvent));
            CommandBindings.Add(new CommandBinding(GeoIpLookupCommand, GeoIpLookupMenuItemEvent));
            CommandBindings.Add(new CommandBinding(HideIspCommand, HideIspMenuItemEvent));


            _hotkeys = new RhinoSniff.Classes.GlobalHotkeyManager();
            _hotkeys.HotkeyFired += action => Dispatcher.BeginInvoke(new Action(() => FireHotkeyAction(action)));
            Loaded += MainWindow_Loaded_Phase5;
            Closed += MainWindow_Closed_Phase5;


            _ = RhinoSniff.Classes.IpStorageManager.LoadAsync();
        }
        catch (Exception e)
        {
            _ = e.AutoDumpExceptionAsync();
            Globals.Container.GetInstance<IThemeUtils>().MsgBox(new MsgBox
            {
                Icon = MsgBox.MsgBoxIcon.Error, Button = MsgBox.MsgBoxBtn.Ok,
                Message = $"{Properties.Resources.GENERIC_EXCEPTION}\n\nWhat happened: {e.Message}"
            });
            Environment.Exit(1);
        }
    }

    public bool IsDialogOpen
    {
        get => (bool) GetValue(IsDialogOpenProperty);
        set => SetValue(IsDialogOpenProperty, value);
    }

    public bool IsSniffing
    {
        get => (bool) GetValue(IsSniffingProperty);
        set => SetValue(IsSniffingProperty, value);
    }

    private void HideNotificationEvent(object sender, ExecutedRoutedEventArgs e)
    {
        var sb = FindResource("CloseNotif") as BeginStoryboard;
        sb?.Storyboard.Begin();
        isNotificationQueued = false;
        isNotificationOpen = false;
    }

    private void AddToLabelsMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem is not CaptureGrid dgObj) return;

        TextHost.Text = dgObj.IpAddress.ToString();
        TextLabel.Text = dgObj.Label;
        IsDialogOpen = true;
    }


    private void PacketTestMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem is not CaptureGrid dgObj || dgObj.IpAddress == null) return;
        var ip = dgObj.IpAddress.ToString();
        ShowPacketTester();
        if (PacketTesterHost.Content is RhinoSniff.Views.PacketTester pt) pt.PrefillIp(ip);
    }

    private void PortScanMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem is not CaptureGrid dgObj || dgObj.IpAddress == null) return;
        var ip = dgObj.IpAddress.ToString();
        ShowNmapScanner();
        if (NmapHost.Content is RhinoSniff.Views.NmapScanner ns) ns.PrefillIp(ip);
    }

    private void GeoIpLookupMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem is not CaptureGrid dgObj || dgObj.IpAddress == null) return;
        var ip = dgObj.IpAddress.ToString();
        ShowGeoIpLookup();
        if (GeoIpHost.Content is RhinoSniff.Views.GeoIpLookup gi) gi.PrefillIpAndLookup(ip);
    }


    private void MainDataGrid_ContextMenuOpening(object sender, ContextMenuEventArgs e)
    {


        if (AnalyseMenuItem != null)
            AnalyseMenuItem.IsEnabled = Globals.Settings.PacketAnalyser;
        if (AddToLabelsMenuItem != null)
            AddToLabelsMenuItem.IsEnabled = Globals.Settings.EnableLabels;

        if (MainDataGrid.SelectedItem is not CaptureGrid dgObj)
        {
            if (HideIspHeaderText != null) HideIspHeaderText.Text = "Hide ISP";
            if (HideIspMenuItem != null) HideIspMenuItem.IsEnabled = false;
            return;
        }
        var isp = dgObj.Isp;
        var usable = !string.IsNullOrWhiteSpace(isp) && isp != "Failed" && isp != "N/A" && isp != "---";
        if (HideIspHeaderText != null)
            HideIspHeaderText.Text = usable ? $"Hide ISP: {isp}" : "Hide ISP: N/A";
        if (HideIspMenuItem != null)
            HideIspMenuItem.IsEnabled = usable;
    }

    private async void HideIspMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem is not CaptureGrid dgObj) return;
        var isp = dgObj.Isp;
        if (string.IsNullOrWhiteSpace(isp) || isp == "Failed" || isp == "N/A" || isp == "---") return;


        var list = Globals.Settings.IspFilters ??= new List<string>();
        if (!list.Any(h => string.Equals(h, isp, StringComparison.OrdinalIgnoreCase)))
            list.Add(isp);


        for (int i = dataSource.Count - 1; i >= 0; i--)
        {
            var row = dataSource[i];
            if (!string.IsNullOrEmpty(row.Isp) && row.Isp.Contains(isp, StringComparison.OrdinalIgnoreCase))
                dataSource.RemoveAt(i);
        }
        for (int i = gamesDataSource.Count - 1; i >= 0; i--)
        {
            var row = gamesDataSource[i];
            if (!string.IsNullOrEmpty(row.Isp) && row.Isp.Contains(isp, StringComparison.OrdinalIgnoreCase))
                gamesDataSource.RemoveAt(i);
        }

        try { await Globals.Container.GetInstance<RhinoSniff.Interfaces.IServerSettings>().UpdateSettingsAsync(); }
        catch { }
    }

    private async void AddToSource(CaptureGrid dgObject, bool matchedGameFilter = false)
    {
        try
        {
            if (ipAddresses == null) return;


            dgObject.FirstSeen = DateTime.Now.ToString("HH:mm:ss");
            dgObject.LastSeenTime = DateTime.Now;
            dgObject.LastSeenText = "now";


            dgObject.PacketType = ClassifyPacketType(dgObject.Port, dgObject.Protocol);


            dgObject.Platform = ClassifyPlatform(dgObject.Port, null);


            if (!ipAddresses.Contains(dgObject.IpAddress))
            {
                ipAddresses.Add(dgObject.IpAddress);
                dataSource.Add(dgObject);


                var cap = Globals.Settings.MaxPacketsInMemory;
                if (cap > 0 && dataSource.Count > cap)
                {
                    try
                    {
                        var toPrune = dataSource.Count - cap;

                        var oldest = dataSource
                            .Select((row, idx) => new { row, idx })
                            .OrderBy(x => x.row.LastSeenTime)
                            .Take(toPrune)
                            .Select(x => new { x.row, x.idx })
                            .ToList();

                        foreach (var victim in oldest.OrderByDescending(x => x.idx))
                        {
                            try
                            {
                                var ip = victim.row.IpAddress;
                                dataSource.RemoveAt(victim.idx);
                                if (ip != null) ipAddresses.Remove(ip);

                                for (int i = gamesDataSource.Count - 1; i >= 0; i--)
                                {
                                    if (gamesDataSource[i].IpAddress?.Equals(ip) == true)
                                    {
                                        gamesDataSource.RemoveAt(i);
                                        break;
                                    }
                                }
                            }
                            catch {  }
                        }
                    }
                    catch {  }
                }
            }
            else
            {

                for (int i = 0; i < dataSource.Count; i++)
                {
                    if (dataSource[i].IpAddress?.Equals(dgObject.IpAddress) == true)
                    {
                        var existing = dataSource[i];
                        if (existing.Protocol != dgObject.Protocol && existing.Protocol != "BOTH")
                        {
                            existing.Protocol = "BOTH";
                        }
                        break;
                    }
                }
            }


            if (matchedGameFilter)
            {
                if (!gamesDataSource.Any(x => x.IpAddress?.Equals(dgObject.IpAddress) == true))
                    gamesDataSource.Add(dgObject);
            }


            if (Globals.Settings.SoundAlerts)
            {
                try { SystemSounds.Asterisk.Play(); } catch {  }
            }
        }
        catch (Exception e)
        {
            await e.AutoDumpExceptionAsync();
        }
    }

    private async void AnalyseMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem == null || MainDataGrid.SelectedItem is not CaptureGrid selectedItem) return;

        try
        {
            await Dispatcher.InvokeAsync(() =>
            {
                var openDev = GetCurrentCaptureDevice() as NpcapDevice;


                var weOpened = false;
                try
                {
                    if (openDev != null && !openDev.Opened)
                    {
                        openDev.Open();
                        weOpened = true;
                    }
                    if (!analyserData.TryGetValue(selectedItem.IpAddress, out var analyserPacket)) return;

                    analyserWindow = new PacketAnalyserWindow(analyserPacket,
                        BackgroundCache, GetCurrentCaptureDevice().MacAddress)
                    {
                        Owner = this,
                        Topmost = Globals.Settings.TopMost
                    };
                    DimScreen();
                    analyserWindow.Closed += GenericToolWindow_Closed;
                    analyserWindow.ShowDialog();
                }
                finally
                {
                    if (weOpened && openDev != null && openDev.Opened)
                        openDev.Close();
                }
            });
        }
        catch (Exception er)
        {
            await er.AutoDumpExceptionAsync();
            Globals.Container.GetInstance<IThemeUtils>().MsgBox(new MsgBox
            {
                Icon = MsgBox.MsgBoxIcon.Error, Button = MsgBox.MsgBoxBtn.Ok,
                Message = $"{Properties.Resources.EXCEPTION_BASIC}\n\nWhat happened: {er.Message}"
            });
        }
    }

    private async void ArpThread()
    {
        try
        {
            IPAddress sourceLocalAddress = null;
            PhysicalAddress sourcePhysicalAddress = null;
            List<RhinoSniff.Models.ArpTarget> targets = null;

            await Dispatcher.InvokeAsync(() =>
            {
                sourceLocalAddress = arpDevices.SourceLocalAddress;
                sourcePhysicalAddress = arpDevices.SourcePhysicalAddress;

                targets = arpDevices.Targets != null
                    ? new List<RhinoSniff.Models.ArpTarget>(arpDevices.Targets)
                    : new List<RhinoSniff.Models.ArpTarget>();
            });

            while (!arpThreadStop && device != null)
            {


                await Task.Delay(200);
                NpcapDevice currDevice = null;
                await Dispatcher.InvokeAsync(() => { currDevice = (NpcapDevice)GetCurrentCaptureDevice(); });
                if (currDevice == null) continue;


                foreach (var t in targets)
                {
                    if (arpThreadStop) break;
                    if (t?.Ip == null || t.Mac == null) continue;
                    try
                    {
                        await currDevice.PoisonAsync(t.Ip, t.Mac, sourceLocalAddress, sourcePhysicalAddress);
                    }
                    catch (Exception innerEx)
                    {

                        await innerEx.AutoDumpExceptionAsync();
                    }
                }
            }
        }
        catch (Exception e)
        {
            await e.AutoDumpExceptionAsync();
            await Dispatcher.InvokeAsync(() =>
            {
                ShowNotification(NotificationType.Alert,
                    "ARP thread has thrown an exception, check the error log for more details");
            });
        }
    }

    private async void BackgroundThread()
    {
        while (!backgroundThreadStop)
        {
            var shouldSleep = true;

            lock (queueLock)
            {
                if (packetQueue.Count != 0) shouldSleep = false;
            }

            if (shouldSleep)
            {
                await Task.Delay(250);
            }
            else
            {
                List<RawCapture> ourQueue;
                lock (queueLock)
                {
                    ourQueue = packetQueue;
                    packetQueue = new List<RawCapture>();
                }

                foreach (var packetWrapper in ourQueue.Select(packet => new PacketWrapper(packetCount, packet)))
                {
                    await Dispatcher.InvokeAsync(() => { packetStrings.Enqueue(packetWrapper); });
                    packetCount++;

                    PacketParser(packetWrapper);
                }

                if (!statisticsUiNeedsUpdate) continue;

                UpdateCaptureStatistics();
                statisticsUiNeedsUpdate = false;
            }
        }
    }

    private void ChangeSideView(Page page, string title)
    {
        currentView = page;
        SideViewFrame.Navigate(page);
        SideViewTitle.Text = title;
    }

    private void ClearAllMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.Items.Count <= 0) return;

        ipAddresses = new List<IPAddress>();
        dataSource.Clear();
        gamesDataSource.Clear();
        partyDataSource.Clear();


        Interlocked.Exchange(ref totalPacketsSeen, 0);
        Interlocked.Exchange(ref totalBytesSeen, 0);
        Interlocked.Exchange(ref tcpCount, 0);
        Interlocked.Exchange(ref udpCount, 0);
        trafficCounters.Clear();
        UpdateStatsBar();
        UpdateTabBadges();
        UpdateStatusBar();

        ShowNotification(NotificationType.Info, Properties.Resources.UI_CLEAR_SUCCESS);
    }

    private void MoveToGamesEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem is not CaptureGrid selected) return;


        var exists = false;
        foreach (CaptureGrid item in gamesDataSource)
        {
            if (item.IpAddress == selected.IpAddress)
            {
                exists = true;
                break;
            }
        }

        if (!exists)
        {
            gamesDataSource.Add(selected);
            ShowNotification(NotificationType.Info, $"Moved {selected.IpAddress} to Filtered Traffic");
        }
    }

    private void CopyMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem == null || e.OriginalSource is not DataGridCell dgCell) return;

        if (dgCell.Content is ContentPresenter presenter && presenter.Content is CaptureGrid captureGrid)
            captureGrid.IpAddress.ToString().CopyToClipboard();
    }

    private void DataGridView_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        e.Handled = true;
    }

    private void MainDataGrid_MouseDown(object sender, MouseButtonEventArgs e)
    {

        var hit = System.Windows.Media.VisualTreeHelper.HitTest(MainDataGrid, e.GetPosition(MainDataGrid));
        if (hit?.VisualHit != null)
        {
            var row = FindParent<DataGridRow>(hit.VisualHit as System.Windows.DependencyObject);
            if (row == null) MainDataGrid.SelectedItem = null;
        }
    }

    private static T FindParent<T>(System.Windows.DependencyObject child) where T : System.Windows.DependencyObject
    {
        while (child != null)
        {
            if (child is T parent) return parent;
            child = System.Windows.Media.VisualTreeHelper.GetParent(child);
        }
        return null;
    }


    private long totalPacketsSeen;
    private long totalBytesSeen;
    private long tcpCount;
    private long udpCount;

    private void AllTrafficTab_Click(object sender, RoutedEventArgs e)
    {
        SwitchTab(0);
    }

    private void FilteredTrafficTab_Click(object sender, RoutedEventArgs e)
    {
        SwitchTab(1);
    }

    private void FilterSource_Click(object sender, RoutedEventArgs e)
    {


        if (sender is not ToggleButton clicked) return;


        var newFilter = clicked.Name switch
        {
            "FilterSourcePsn" => RhinoSniff.Models.Platform.Psn,
            "FilterSourceXbox" => RhinoSniff.Models.Platform.Xbox,
            _ => RhinoSniff.Models.Platform.Unknown
        };

        _platformFilter = newFilter;


        FilterSourcePacket.IsChecked = newFilter == RhinoSniff.Models.Platform.Unknown;
        FilterSourcePsn.IsChecked    = newFilter == RhinoSniff.Models.Platform.Psn;
        FilterSourceXbox.IsChecked   = newFilter == RhinoSniff.Models.Platform.Xbox;

        ApplySearchFilter();
        UpdateStatusBar();
    }


    private void SwitchTab(int index)
    {
        if (MainDataGrid == null) return;
        activeTab = index;


        AllTrafficTab.IsChecked = index == 0;
        FilteredTrafficTab.IsChecked = index == 1;
        StyleTabPill(AllTrafficTab, index == 0);
        StyleTabPill(FilteredTrafficTab, index == 1);


        if (FilteredSubToggles != null)
            FilteredSubToggles.Visibility = index == 1 ? Visibility.Visible : Visibility.Collapsed;

        if (string.IsNullOrEmpty(_lastSearchQuery))
        {
            MainDataGrid.ItemsSource = index == 1 ? (System.Collections.IList)gamesDataSource : dataSource;
        }
        else
        {
            ApplySearchFilter();
        }
        UpdateEmptyStateOverlay();
        UpdateStatusBar();
        UpdateTabBadges();
    }

    private void StyleTabPill(ToggleButton btn, bool active)
    {
        if (btn == null) return;
        btn.Background = active
            ? (System.Windows.Media.Brush)Application.Current.FindResource("AccentTealDark")
            : System.Windows.Media.Brushes.Transparent;
        btn.Foreground = active
            ? (System.Windows.Media.Brush)Application.Current.FindResource("TextOnAccent")
            : (System.Windows.Media.Brush)Application.Current.FindResource("TextMuted");
        btn.BorderBrush = active
            ? (System.Windows.Media.Brush)Application.Current.FindResource("AccentTealDark")
            : (System.Windows.Media.Brush)Application.Current.FindResource("CardBorder");
    }


    private void UpdateEmptyStateOverlay()
    {
        if (FilteredEmptyOverlay == null) return;
        FilteredEmptyOverlay.Visibility =
            (activeTab == 1 && gamesDataSource.Count == 0)
                ? Visibility.Visible
                : Visibility.Collapsed;
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        ApplySearchFilter();
        UpdateStatusBar();
    }

    private string _lastSearchQuery = "";


    private RhinoSniff.Models.Platform _platformFilter = RhinoSniff.Models.Platform.Unknown;

    private void ApplySearchFilter()
    {
        var query = SearchBox?.Text?.Trim() ?? "";
        _lastSearchQuery = query;

        var sourceList = activeTab switch
        {
            0 => (System.Collections.IList)dataSource,
            1 => (System.Collections.IList)gamesDataSource,
            _ => (System.Collections.IList)dataSource
        };

        var hasSearch = !string.IsNullOrEmpty(query);
        var hasPlatform = _platformFilter != RhinoSniff.Models.Platform.Unknown;

        if (!hasSearch && !hasPlatform)
        {
            MainDataGrid.ItemsSource = sourceList;
        }
        else
        {
            var filtered = new List<CaptureGrid>();
            foreach (CaptureGrid row in sourceList)
            {
                if (hasPlatform && row.Platform != _platformFilter) continue;
                if (hasSearch && !MatchesSearch(row, query)) continue;
                filtered.Add(row);
            }
            MainDataGrid.ItemsSource = filtered;
        }
    }

    private static bool MatchesSearch(CaptureGrid row, string q)
    {
        return (row.IpAddress?.ToString().Contains(q, StringComparison.OrdinalIgnoreCase) == true) ||
               (row.Country?.Contains(q, StringComparison.OrdinalIgnoreCase) == true) ||
               (row.State?.Contains(q, StringComparison.OrdinalIgnoreCase) == true) ||
               (row.City?.Contains(q, StringComparison.OrdinalIgnoreCase) == true) ||
               (row.Isp?.Contains(q, StringComparison.OrdinalIgnoreCase) == true) ||
               (row.Label?.Contains(q, StringComparison.OrdinalIgnoreCase) == true) ||
               (row.Protocol?.Contains(q, StringComparison.OrdinalIgnoreCase) == true) ||
               (row.PacketType?.Contains(q, StringComparison.OrdinalIgnoreCase) == true) ||
               row.Port.ToString().Contains(q);
    }

    private void UpdateStatusBar()
    {
        if (StatusBarText == null) return;
        try
        {
            var total = activeTab switch
            {
                0 => dataSource.Count,
                1 => gamesDataSource.Count,
                _ => 0
            };
            var visible = MainDataGrid?.Items?.Count ?? total;
            var tabName = activeTab switch { 0 => "All Traffic", 1 => "Filtered Traffic", _ => "" };

            if (visible == total || string.IsNullOrEmpty(_lastSearchQuery))
                StatusBarText.Text = $"Showing {total:N0} connections";
            else
                StatusBarText.Text = $"Showing {visible:N0} of {total:N0} connections";

            StatusTabName.Text = tabName;
            StatusCapturedPackets.Text = $"Captured Packets: {Interlocked.Read(ref totalPacketsSeen):N0}";
        }
        catch { StatusBarText.Text = "Ready"; }
    }

    private void UpdateTabBadges()
    {
        try
        {


            if (AllTrafficTabText != null) AllTrafficTabText.Text = "All Traffic";
            if (FilteredTrafficTabText != null) FilteredTrafficTabText.Text = "Filtered Traffic";

            if (AllTrafficTabCount != null)
                AllTrafficTabCount.Text = dataSource.Count.ToString();
            if (AllTrafficTabBadge != null)
                AllTrafficTabBadge.Visibility = dataSource.Count > 0
                    ? System.Windows.Visibility.Visible
                    : System.Windows.Visibility.Collapsed;

            if (FilteredTrafficTabCount != null)
                FilteredTrafficTabCount.Text = gamesDataSource.Count.ToString();
            if (FilteredTrafficTabBadge != null)
                FilteredTrafficTabBadge.Visibility = gamesDataSource.Count > 0
                    ? System.Windows.Visibility.Visible
                    : System.Windows.Visibility.Collapsed;

            UpdateEmptyStateOverlay();
        }
        catch { }
    }

    private void UpdateStatsBar()
    {
        try
        {
            StatsIpCount.Text = $"{dataSource.Count} IPs";
            StatsPacketCount.Text = $"{Interlocked.Read(ref totalPacketsSeen):N0} packets";

            var bytes = Interlocked.Read(ref totalBytesSeen);
            StatsTotalData.Text = bytes < 1024 ? $"{bytes} B"
                : bytes < 1048576 ? $"{bytes / 1024.0:F1} KB"
                : $"{bytes / 1048576.0:F2} MB";


            int tcpRows = 0, udpRows = 0, bothRows = 0;
            for (int i = 0; i < dataSource.Count; i++)
            {
                var p = dataSource[i].Protocol;
                if (p == "TCP") tcpRows++;
                else if (p == "UDP") udpRows++;
                else if (p == "BOTH") bothRows++;
            }

            StatsTcpCount.Text = $"TCP {tcpRows}";
            StatsUdpCount.Text = $"UDP {udpRows}";
            StatsBothCount.Text = $"BOTH {bothRows}";


            StatusCapturedPackets.Text = $"Captured Packets: {Interlocked.Read(ref totalPacketsSeen):N0}";
        }
        catch { }
    }

    private void DataSource_AddingNew(object sender, AddingNewEventArgs e)
    {


    }

    private async void DataSource_ListChanged(object sender, ListChangedEventArgs e)
    {


        if (e.ListChangedType == ListChangedType.ItemAdded ||
            e.ListChangedType == ListChangedType.Reset ||
            e.ListChangedType == ListChangedType.ItemDeleted)
        {
            try
            {
                await Dispatcher.InvokeAsync(() =>
                {
                    if (!string.IsNullOrEmpty(_lastSearchQuery))
                        ApplySearchFilter();
                    UpdateStatusBar();
                    UpdateTabBadges();
                    UpdateStatsBar();
                });
            }
            catch { }
        }
        else if (e.ListChangedType == ListChangedType.ItemChanged)
        {
            try { await Dispatcher.InvokeAsync(UpdateStatusBar); } catch { }
        }

        if (e.ListChangedType != ListChangedType.ItemAdded) return;

        try
        {
            var isGeolocationEnabled = Globals.Settings.Geolocate;
            var flag = Globals.Settings.ShowFlags;
            if (!isGeolocationEnabled) return;


            if (sender is not NotifyBindingList<CaptureGrid> sourceList) return;
            if (e.NewIndex >= sourceList.Count) return;

            var gridObject = sourceList[e.NewIndex];
            if (gridObject == null || !string.IsNullOrWhiteSpace(gridObject.Country)) return;

            _ = Task.Run(async () =>
            {
                var resp = await Web.IpLocationAsync(gridObject.IpAddress);
                if (resp is null)
                {
                    gridObject.Country = "N/A";
                    gridObject.City = "N/A";
                    gridObject.Isp = "N/A";
                    gridObject.State = "N/A";
                    gridObject.DDoSProtected = PackIconKind.None;
                    gridObject.GeoFailed = true;
                    return;
                }

                if (flag)
                    gridObject.Flag =
                        $"pack://application:,,,/RhinoSniff;Component/Resources/Images/Flags/{resp.Country.Replace(' ', '-')}.png";
                gridObject.Country = resp.Country;
                gridObject.City = resp.City;
                gridObject.Isp = resp.Isp;
                gridObject.State = resp.Region;
                gridObject.DDoSProtected = PackIconKind.None;
                if (resp.IsProxy || resp.IsHosting || resp.IsHotspot)
                    gridObject.DDoSProtected = PackIconKind.LockOutline;


                if (gridObject.Platform == RhinoSniff.Models.Platform.Unknown)
                    gridObject.Platform = ClassifyPlatform(gridObject.Port, gridObject.Isp);


                var ispRules = Globals.Settings.IspFilters;
                if (ispRules != null && ispRules.Count > 0 && !string.IsNullOrEmpty(gridObject.Isp))
                {
                    var isp = gridObject.Isp;
                    var matches = ispRules.Any(rule =>
                        !string.IsNullOrWhiteSpace(rule) &&
                        isp.Contains(rule, StringComparison.OrdinalIgnoreCase));

                    if (matches)
                    {
                        if (Globals.Settings.IspFilterBehavior == IspFilterBehavior.Hide)
                        {
                            await Dispatcher.InvokeAsync(() =>
                            {
                                var idx = sourceList.IndexOf(gridObject);
                                if (idx >= 0) sourceList.RemoveAt(idx);


                                if (sourceList == dataSource)
                                {
                                    var gIdx = gamesDataSource.IndexOf(gridObject);
                                    if (gIdx >= 0) gamesDataSource.RemoveAt(gIdx);
                                }
                                else if (sourceList == gamesDataSource)
                                {
                                    var dIdx = dataSource.IndexOf(gridObject);
                                    if (dIdx >= 0) dataSource.RemoveAt(dIdx);
                                }
                            });
                            return;
                        }

                        gridObject.IspDimmed = true;
                    }
                    else
                    {
                        gridObject.IspDimmed = false;
                    }
                }


                if (string.IsNullOrEmpty(gridObject.Label))
                {
                    var ispLower = (gridObject.Isp ?? "").ToLowerInvariant();
                    if (ispLower.Contains("amazon") || ispLower.Contains("aws") ||
                        ispLower.Contains("microsoft azure") || ispLower.Contains("google cloud"))
                    {
                        var activeFilters = Globals.Settings.ActiveGameFilters;
                        var singleFilter = Globals.Settings.Filter;
                        var hasPsnFilter = singleFilter == FilterPreset.PSNParty ||
                                           (activeFilters != null && activeFilters.Contains(FilterPreset.PSNParty));
                        var hasXboxFilter = singleFilter == FilterPreset.XboxPartyBETA ||
                                            (activeFilters != null && activeFilters.Contains(FilterPreset.XboxPartyBETA));


                        var hasGameFilters = (singleFilter != FilterPreset.None &&
                                              singleFilter != FilterPreset.PSNParty &&
                                              singleFilter != FilterPreset.XboxPartyBETA) ||
                                             (activeFilters != null && activeFilters.Any(f =>
                                                 f != FilterPreset.PSNParty && f != FilterPreset.XboxPartyBETA));

                        if (hasPsnFilter && !hasGameFilters)
                            gridObject.Label = "PSN TUNNELED CONNECTION";
                        else if (hasXboxFilter && !hasGameFilters)
                            gridObject.Label = "XBOX RELAY SERVER";
                        else if (resp.IsHosting && !hasGameFilters)
                            gridObject.Label = "CLOUD/RELAY SERVER";
                    }
                }


            });
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
            ShowNotification(NotificationType.Error,
                "Something went wrong whilst handling a data source change. It has been written to the log file");
        }
    }

    private async void Device_OnCaptureStopped(object sender, CaptureStoppedEventStatus status)
    {
        if (status == CaptureStoppedEventStatus.CompletedWithoutError) return;

        await Globals.Container.GetInstance<IErrorLogging>().WriteToLogAsync(
            "Capture stop failed with an unhandled exception. SharpPcap did not provide error details.",
            LogLevel.ERROR);
        ShowNotification(NotificationType.Error,
            "Failed to stop capturing. Please close RhinoSniff via Task Manager and restart.");
    }


    private long _rawArrivalCount;
    private long _rawTcpv4Arrival;
    private long _rawUdpv4Arrival;
    private long _rawTcpv6Arrival;
    private long _rawUdpv6Arrival;
    private long _rawOtherv6Arrival;
    private long _rawOtherArrival;
    private long _rawParseFailArrival;

    private static bool MacEquals(byte[] a, byte[] b)
    {
        if (a == null || b == null || a.Length != 6 || b.Length != 6) return false;
        return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] &&
               a[3] == b[3] && a[4] == b[4] && a[5] == b[5];
    }

    private void Device_OnPacketArrival(object sender, CaptureEventArgs e)
    {
        Interlocked.Increment(ref _rawArrivalCount);


        try
        {
            var rawPkt = PacketDotNet.Packet.ParsePacket(e.Packet.LinkLayerType, e.Packet.Data);
            var rawIp = rawPkt?.Extract<IPPacket>();
            if (rawIp == null)
                Interlocked.Increment(ref _rawParseFailArrival);
            else if (rawIp.Version == PacketDotNet.IPVersion.IPv6)
            {
                if (rawIp.Protocol == ProtocolType.Tcp) Interlocked.Increment(ref _rawTcpv6Arrival);
                else if (rawIp.Protocol == ProtocolType.Udp) Interlocked.Increment(ref _rawUdpv6Arrival);
                else Interlocked.Increment(ref _rawOtherv6Arrival);
            }
            else if (rawIp.Protocol == ProtocolType.Tcp)
                Interlocked.Increment(ref _rawTcpv4Arrival);
            else if (rawIp.Protocol == ProtocolType.Udp)
                Interlocked.Increment(ref _rawUdpv4Arrival);
            else
                Interlocked.Increment(ref _rawOtherArrival);
        }
        catch { Interlocked.Increment(ref _rawParseFailArrival); }


        if (isPoisoning && !arpDevices.IsNullRouted)
        {
            try
            {
                System.Threading.Interlocked.Increment(ref _fwdSeen);
                var pkt = e.Packet.GetPacket();
                var dev = (NpcapDevice) GetCurrentCaptureDevice();
                var ethPkt = pkt?.Extract<EthernetPacket>();
                if (ethPkt != null && dev != null && dev.MacAddress != null)
                {

                    if (ethPkt.Type == EthernetType.IPv4)
                    {
                        System.Threading.Interlocked.Increment(ref _fwdIpv4);
                        var srcMacBytes = ethPkt.SourceHardwareAddress?.GetAddressBytes();
                        var dstMacBytes = ethPkt.DestinationHardwareAddress?.GetAddressBytes();
                        var ourMacBytes = dev.MacAddress.GetAddressBytes();


                        if (dstMacBytes != null && srcMacBytes != null &&
                            MacEquals(dstMacBytes, ourMacBytes) && !MacEquals(srcMacBytes, ourMacBytes))
                        {
                            System.Threading.Interlocked.Increment(ref _fwdDstIsUs);
                            var targets = arpDevices.Targets;
                            var gatewayMac = arpDevices.SourcePhysicalAddress;
                            var gatewayIp = arpDevices.SourceLocalAddress;
                            var ourIp = arpDevices.SourceLocalAddress;

                            if (targets != null && targets.Count > 0 && gatewayMac != null)
                            {


                                var ip = pkt.Extract<IPPacket>();
                                if (ip != null)
                                {
                                    var srcIp = ip.SourceAddress;
                                    var dstIp = ip.DestinationAddress;


                                    var srcTarget = targets.FirstOrDefault(t =>
                                        t?.Ip != null && t.Ip.Equals(srcIp));
                                    if (srcTarget != null)
                                    {
                                        System.Threading.Interlocked.Increment(ref _fwdTargetToGw);
                                        ethPkt.SourceHardwareAddress = dev.MacAddress;
                                        ethPkt.DestinationHardwareAddress = gatewayMac;
                                        if (_fwdQueue.TryAdd(ethPkt.Bytes))
                                            System.Threading.Interlocked.Increment(ref _fwdSentTargetToGw);
                                        else
                                            System.Threading.Interlocked.Increment(ref _fwdQueueDrop);
                                    }
                                    else
                                    {


                                        var dstTarget = targets.FirstOrDefault(t =>
                                            t?.Ip != null && t.Ip.Equals(dstIp));
                                        if (dstTarget?.Mac != null)
                                        {
                                            System.Threading.Interlocked.Increment(ref _fwdGwToTarget);
                                            ethPkt.SourceHardwareAddress = dev.MacAddress;
                                            ethPkt.DestinationHardwareAddress = dstTarget.Mac;
                                            if (_fwdQueue.TryAdd(ethPkt.Bytes))
                                                System.Threading.Interlocked.Increment(ref _fwdSentGwToTarget);
                                            else
                                                System.Threading.Interlocked.Increment(ref _fwdQueueDrop);
                                        }
                                        else
                                        {


                                            System.Threading.Interlocked.Increment(ref _fwdSrcNoMatch);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch {  }
        }
        var now = DateTime.Now;
        var interval = now - lastStatisticsOutput;
        if (interval > lastStatisticsInterval)
        {
            captureStatistics = e.Device.Statistics;
            statisticsUiNeedsUpdate = true;
            lastStatisticsOutput = now;
        }

        lock (queueLock)
        {
            packetQueue.Add(e.Packet);
        }


        lock (pcapLock)
        {
            pcapBuffer.Add(e.Packet);
        }


        Interlocked.Increment(ref bandwidthPacketCount);
    }

    private async void DialogHost_DialogClosing(object sender, DialogClosingEventArgs eventArgs)
    {
        if (string.IsNullOrWhiteSpace(TextHost.Text) || string.IsNullOrWhiteSpace(TextLabel.Text) ||
            !await TextHost.Text.ValidateIpAsync()) return;
        Globals.Settings.Labels ??= new List<Label>();
        Globals.Settings.Labels.Add(new Label {IpAddress = TextHost.Text, Name = TextLabel.Text});
        var selectedObject = (CaptureGrid) MainDataGrid.SelectedItem;
        selectedObject.Label = TextLabel.Text;
        TextHost.Text = string.Empty;
        TextLabel.Text = string.Empty;
        dataSource[MainDataGrid.SelectedIndex] = selectedObject;
        Dispatcher.Invoke(() => { dataSource.ResetBindings(); });
    }

    private async void ExportMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem is not CaptureGrid dgObj) return;

        try
        {
            SaveFileDialog dialog = new()
            {
                Title = "Export capture results...",
                Filter = "Text document (*.txt) | *.txt",
                CheckPathExists = true,
                InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)
            };
            if (dialog.ShowDialog() == true)
            {
                await Globals.Container.GetInstance<IExportDrawer>()
                    .DrawTableForExport(dataSource, dialog.FileName);
                ShowNotification(NotificationType.Info, $"Successfully exported {dataSource.Count} items");
            }
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
            ShowNotification(NotificationType.Error, "Failed to export capture results.");
        }
    }

    private async void ExportThemeEvent(object sender, ExecutedRoutedEventArgs e)
    {
        try
        {
            await Task.Run(async () =>
            {
                SaveFileDialog sfd = new()
                {
                    Filter = "RhinoSniff theme file (*.cst) | *.cst;",
                    Title = "Export theme...",
                    CheckPathExists = true,
                    ValidateNames = true,
                    InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)
                };
                if (sfd.ShowDialog() == true)
                {
                    await Globals.Container.GetInstance<IThemeUtils>().ExportTheme(sfd.FileName);
                    Dispatcher.Invoke(() =>
                    {
                        Globals.Container.GetInstance<IThemeUtils>().MsgBox(new MsgBox
                        {
                            Button = MsgBox.MsgBoxBtn.Ok, Icon = MsgBox.MsgBoxIcon.Success,
                            Message = "Your theme has been exported"
                        });
                    });
                }
            });
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
        }
    }

    private ICaptureDevice GetCurrentCaptureDevice()
    {
        ICaptureDevice captureDevice = null;
        Dispatcher.Invoke(() =>
        {
            var adapter = Adapter.Instance.FirstOrDefault(x => x.DisplayName == NetworkAdapterComboBox.Text);
            if (string.IsNullOrEmpty(adapter.Name)) return;
            captureDevice = CaptureDeviceList.Instance.FirstOrDefault(x => x.Name == adapter.Name);
        });
        return captureDevice;
    }


    private void OpenDeviceTunnelAware(ICaptureDevice dev)
    {
        if (dev == null) return;


        try
        {
            dev.Open(DeviceMode.Promiscuous, 1);
        }
        catch
        {

            dev.Open();
        }
    }

    private static bool IsTunnelAdapter(string label)
    {
        if (string.IsNullOrWhiteSpace(label)) return false;
        var l = label.ToLowerInvariant();
        return l.Contains("wireguard") || l.Contains("wintun") || l.Contains("mullvad")
            || l.Contains("tap-windows") || l.Contains("tap windows") || l.Contains("openvpn")
            || l.Contains("nordlynx") || l.Contains("protonvpn") || l.Contains("expressvpn")
            || l.Contains("tunnel") || l.Contains("tailscale");
    }

    private void Grid_BeginningEdit(object sender, DataGridBeginningEditEventArgs e)
    {
        e.Cancel = true;
    }

    private async void HandleCaptionsEvent(object sender, ExecutedRoutedEventArgs e)
    {
        try
        {
            if (e.OriginalSource is not Button button) return;

            switch (button.Name)
            {
                case "CloseButton":
                    CloseButton.IsEnabled = false;
                    Close();
                    break;

                case "MinButton":
                    WindowState = WindowState.Minimized;
                    break;

                case "MaxButton":
                    if (WindowState == WindowState.Maximized)
                    {
                        WindowState = WindowState.Normal;
                        MaxIcon.Kind = PackIconKind.WindowMaximize;
                    }
                    else
                    {
                        WindowState = WindowState.Maximized;
                        MaxIcon.Kind = PackIconKind.WindowRestore;
                    }

                    break;
            }
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
        }
    }

    private async void HideSideViewEvent(object sender, ExecutedRoutedEventArgs e)
    {
        try
        {
            CloseSideView.IsEnabled = false;


            if (currentView is RhinoSniff.Views.Arp arpPage)
            {
                arpPage.CancelScan();
            }


            await Globals.Container.GetInstance<IServerSettings>().UpdateSettingsAsync();


            MaxBottom.IsEnabled = true;
            var hideDim = FindResource("HideDim") as BeginStoryboard;
            hideDim?.Storyboard.Begin();
            await Task.Delay(400);
            CloseSideView.IsEnabled = true;
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
        }
    }

    private void IconBox_MouseDown(object sender, MouseButtonEventArgs e)
    {
        Globals.Container.GetInstance<IThemeUtils>().MsgBox(new MsgBox
        {
            Icon = MsgBox.MsgBoxIcon.Information, Button = MsgBox.MsgBoxBtn.Ok,
            Message = Properties.Resources.UI_ABOUT_BOX
        });
    }

    private async void ImportThemeEvent(object sender, ExecutedRoutedEventArgs e)
    {
        try
        {
            await Task.Run(async () =>
            {
                OpenFileDialog openFileDialog = new()
                {
                    Filter = "Theme files (*.cst) | *.cst;",
                    Title = "Select theme file...",
                    CheckFileExists = true,
                    CheckPathExists = true,
                    ReadOnlyChecked = true,
                    ValidateNames = true,
                    InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                    Multiselect = false
                };
                if (openFileDialog.ShowDialog() == true)
                {
                    await Globals.Container.GetInstance<IThemeUtils>().ImportTheme(openFileDialog.FileName);
                    Border.BorderBrush =
                        new SolidColorBrush(
                            SafeParseColor(Globals.Settings.HexColor));
                    if (Globals.Settings.Background != "None")
                        LoadBackground(Globals.Settings.Background);

                    Dispatcher.Invoke(() =>
                    {
                        Globals.Container.GetInstance<IThemeUtils>().MsgBox(new MsgBox
                        {
                            Button = MsgBox.MsgBoxBtn.Ok, Message = "Imported theme successfully",
                            Icon = MsgBox.MsgBoxIcon.Success
                        });
                    });
                }
            });
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
        }
    }

    private async void InitAdapters()
    {
        try
        {
            await Dispatcher.InvokeAsync(() =>
            {
                NetworkAdapterComboBox.ItemsSource = Adapter.Instance.Select(x => x.DisplayName);
                if (string.IsNullOrWhiteSpace(Globals.Settings.InterfaceName)) return;
                var saved = Adapter.Instance.FirstOrDefault(x => x.Name == Globals.Settings.InterfaceName);
                if (!string.IsNullOrEmpty(saved.DisplayName))
                    NetworkAdapterComboBox.SelectedItem = saved.DisplayName;
            });
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
            ShowNotification(NotificationType.Error, Properties.Resources.ADAPTER_EXCEPTION);
        }
    }

    private void Initialize()
    {
        Topmost = false;
        BackgroundCache = new BitmapImage();
        StateChanged += MainWindow_StateChanged;
        MaxHeight = SystemParameters.MaximizedPrimaryScreenHeight;
        MaxWidth = SystemParameters.MaximizedPrimaryScreenWidth;
        MainDataGrid.IsSynchronizedWithCurrentItem = true;
        MaxBottom.IsEnabled = false;

        if (Globals.Settings.DiscordStatus)
        {
            var rpc = Globals.Container.GetInstance<IDiscordPresenceService>();
            rpc.Initialize();

        }

        if (!Globals.Settings.HardwareAccel)
            RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly;
        if (!Globals.Settings.PacketAnalyser)
            AnalyseMenuItem.IsEnabled = false;
        if (!Globals.Settings.EnableLabels)
            AddToLabelsMenuItem.IsEnabled = false;
        if (Globals.Settings.TopMost) Topmost = true;


        if (Globals.Settings.SidebarCollapsed) ApplySidebarCollapsed(true);
        if (Globals.Settings.ColorType != ColorType.Default)
            try
            {
                Globals.Container.GetInstance<IThemeUtils>().SwitchTheme(new Theme
                {
                    DarkMode = Globals.Settings.DarkMode, PrimaryColor = Globals.Settings.ColorType,
                    SecondaryColor = Globals.Settings.ColorType,
                    CustomColorBrush =
                        SafeParseColor(Globals.Settings.HexColor)
                });
            }
            catch (Exception ex)
            {
                ex.AutoDumpExceptionAsync()
                    .GetAwaiter()
                    .GetResult();
                ShowNotification(NotificationType.Error, Properties.Resources.THEME_APPLY_EXCEPTION);
            }

        if (Globals.Settings.Background != "None")
        {
            Globals.Settings.Background = Globals.Settings.Background.Replace('/', '\\');
            if (!LoadBackground(Globals.Settings.Background))
                ShowNotification(NotificationType.Error, Properties.Resources.BACKGROUND_LOAD_EXCEPTION);
        }

        InitAdapters();
        MaxBottom.IsEnabled = true;
        if (!Globals.Settings.AutoShowPanel) TogglePanel();


        trafficUpdateTimer.Interval = TimeSpan.FromMilliseconds(250);
        trafficUpdateTimer.Tick += TrafficUpdateTimer_Tick;

        Activated += Window_Activated;
        Deactivated += Window_Deactivated;
    }

    private void DimScreen()
    {
        Dimmer.Visibility = Visibility.Visible;
        var dimScreen = FindResource("Dim") as BeginStoryboard;
        dimScreen?.Storyboard.Begin();
    }


    private RhinoSniff.Windows.TrafficRuleWizard _activeTcWizard;
    private Action<RhinoSniff.Models.TrafficRule> _tcWizardCallback;


    public void ShowTrafficRuleWizard(RhinoSniff.Models.TrafficRule editRule,
        Action<RhinoSniff.Models.TrafficRule> onComplete)
    {

        CloseTcWizard(null);

        _tcWizardCallback = onComplete;
        _activeTcWizard = new RhinoSniff.Windows.TrafficRuleWizard(editRule);
        _activeTcWizard.Completed += TcWizard_Completed;
        TcModalHost.Content = _activeTcWizard;
        TcModalRoot.Visibility = Visibility.Visible;
    }

    private void TcWizard_Completed(object sender, EventArgs e)
    {
        var rule = _activeTcWizard?.CreatedRule;
        CloseTcWizard(rule);
    }

    private void TcModalBackdrop_MouseDown(object sender, MouseButtonEventArgs e)
    {

        CloseTcWizard(null);
    }

    private void CloseTcWizard(RhinoSniff.Models.TrafficRule result)
    {
        if (_activeTcWizard != null)
        {
            _activeTcWizard.Completed -= TcWizard_Completed;
            _activeTcWizard = null;
        }
        TcModalHost.Content = null;
        TcModalRoot.Visibility = Visibility.Collapsed;

        var cb = _tcWizardCallback;
        _tcWizardCallback = null;
        try { cb?.Invoke(result); } catch { }
    }


    private RhinoSniff.Windows.CreateFilterWizard _activeFilterWizard;
    private Action<RhinoSniff.Models.UserFilter> _filterWizardCallback;


    public void ShowCreateFilterWizard(RhinoSniff.Models.UserFilter editExisting,
        Action<RhinoSniff.Models.UserFilter> onComplete)
    {
        CloseFilterWizard(null);

        _filterWizardCallback = onComplete;
        _activeFilterWizard = new RhinoSniff.Windows.CreateFilterWizard(editExisting);
        _activeFilterWizard.Completed += FilterWizard_Completed;
        _activeFilterWizard.Cancelled += FilterWizard_Cancelled;
        FilterModalHost.Content = _activeFilterWizard;
        FilterModalRoot.Visibility = Visibility.Visible;
    }

    private void FilterWizard_Completed(object sender, EventArgs e)
    {
        var filter = _activeFilterWizard?.CreatedFilter;
        CloseFilterWizard(filter);
    }

    private void FilterWizard_Cancelled(object sender, EventArgs e) => CloseFilterWizard(null);

    private void FilterModalBackdrop_MouseDown(object sender, MouseButtonEventArgs e)
    {

        if (_activeFilterWizard != null) CloseFilterWizard(null);
        else if (_activeFilterDialog != null) CloseFilterActionDialog(null);
    }

    private void CloseFilterWizard(RhinoSniff.Models.UserFilter result)
    {
        if (_activeFilterWizard != null)
        {
            _activeFilterWizard.Completed -= FilterWizard_Completed;
            _activeFilterWizard.Cancelled -= FilterWizard_Cancelled;
            _activeFilterWizard = null;
        }

        if (_activeFilterDialog == null)
        {
            FilterModalHost.Content = null;
            FilterModalRoot.Visibility = Visibility.Collapsed;
        }

        var cb = _filterWizardCallback;
        _filterWizardCallback = null;
        try { cb?.Invoke(result); } catch { }
    }


    private RhinoSniff.Windows.FilterActionDialog _activeFilterDialog;
    private Action<object> _filterDialogCallback;


    public void ShowFilterActionDialog(string title, bool isActive,
        RhinoSniff.Models.FilterAction currentAction, Action<object> onComplete)
    {
        CloseFilterActionDialog(null);

        _filterDialogCallback = onComplete;
        _activeFilterDialog = new RhinoSniff.Windows.FilterActionDialog(title, isActive, currentAction);
        _activeFilterDialog.Completed += FilterDialog_Completed;
        _activeFilterDialog.Cancelled += FilterDialog_Cancelled;
        FilterModalHost.Content = _activeFilterDialog;
        FilterModalRoot.Visibility = Visibility.Visible;
    }

    private void FilterDialog_Completed(object sender, EventArgs e)
    {
        var result = _activeFilterDialog?.Result;
        CloseFilterActionDialog(result);
    }

    private void FilterDialog_Cancelled(object sender, EventArgs e) => CloseFilterActionDialog(null);

    private void CloseFilterActionDialog(object result)
    {
        if (_activeFilterDialog != null)
        {
            _activeFilterDialog.Completed -= FilterDialog_Completed;
            _activeFilterDialog.Cancelled -= FilterDialog_Cancelled;
            _activeFilterDialog = null;
        }

        if (_activeFilterWizard == null)
        {
            FilterModalHost.Content = null;
            FilterModalRoot.Visibility = Visibility.Collapsed;
        }

        var cb = _filterDialogCallback;
        _filterDialogCallback = null;
        try { cb?.Invoke(result); } catch { }
    }


    public void SetTrafficControlRunningIndicator(bool running)
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(new Action(() => SetTrafficControlRunningIndicator(running)));
            return;
        }
        if (NavTcRunningDot != null)
            NavTcRunningDot.Visibility = running ? Visibility.Visible : Visibility.Collapsed;
    }


    private bool LoadBackground(string path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path) || path == "None") return false;


            var fullPath = Path.GetFullPath(path);
            if (!File.Exists(fullPath)) return false;
            var uri = new Uri(fullPath);
            if (!uri.IsFile || uri.IsUnc) return false;

            BackgroundCache = null;
            GC.Collect();
            BackgroundCache = new BitmapImage();
            BackgroundCache.BeginInit();
            BackgroundCache.UriSource = uri;
            BackgroundCache.EndInit();
            BackgroundImage.Source = BackgroundCache;
            currentWallpaper = fullPath;

            SetPanelTransparency(true);

            if (fullPath.EndsWith(".gif", StringComparison.OrdinalIgnoreCase))
                ImageBehavior.SetAnimatedSource(BackgroundImage, BackgroundCache);

            return true;
        }
        catch (Exception ex)
        {
            _ = ex.AutoDumpExceptionAsync();
            return false;
        }
    }

    private void ClearBackground()
    {
        BackgroundCache = new BitmapImage();
        BackgroundImage.Source = null;
        currentWallpaper = "None";
        SetPanelTransparency(false);
    }

    private void SetPanelTransparency(bool transparent)
    {


        if (transparent)
        {
            var t = System.Windows.Media.Colors.Transparent;
            SidebarBorder.SetResourceReference(Border.BackgroundProperty, "SidebarBgAlpha");
            SidebarAdapterBorder.SetResourceReference(Border.BackgroundProperty, "SidebarAdapterBgAlpha");
            TopBox.SetResourceReference(Panel.BackgroundProperty, "TopBoxBgAlpha");
            StatsBarBorder.SetResourceReference(Border.BackgroundProperty, "StatsBarBgAlpha");
            SearchBarBorder.SetResourceReference(Border.BackgroundProperty, "SearchBarBgAlpha");
            SearchBox.SetResourceReference(Control.BackgroundProperty, "SearchBoxBgAlpha");
            MainDataGrid.Background = new SolidColorBrush(t);
            MainDataGrid.SetResourceReference(DataGrid.RowBackgroundProperty, "GridRowAltAlpha");
            BottomStatusBorder.SetResourceReference(Border.BackgroundProperty, "BottomStatusBgAlpha");
        }
        else
        {
            SidebarBorder.SetResourceReference(Border.BackgroundProperty, "SidebarBg");
            SidebarAdapterBorder.SetResourceReference(Border.BackgroundProperty, "SidebarAdapterBg");
            TopBox.SetResourceReference(Panel.BackgroundProperty, "TopBoxBg");
            StatsBarBorder.SetResourceReference(Border.BackgroundProperty, "StatsBarBg");
            SearchBarBorder.SetResourceReference(Border.BackgroundProperty, "SearchBarBg");
            SearchBox.SetResourceReference(Control.BackgroundProperty, "SearchBoxBg");
            MainDataGrid.SetResourceReference(Control.BackgroundProperty, "GridBg");
            MainDataGrid.RowBackground = null;
            BottomStatusBorder.SetResourceReference(Border.BackgroundProperty, "BottomStatusBg");
        }
    }

    private void LocateMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem is not CaptureGrid dgObj) return;

        ChangeSideView(new Locate(dgObj.IpAddress), "Locate host");
        TogglePanel(true);
        MaxBottom.IsEnabled = false;
        Dimmer.Visibility = Visibility.Visible;
        var dimScreen = FindResource("Dim") as BeginStoryboard;
        dimScreen?.Storyboard.Begin();
        var showSettings = FindResource("OpenSettings") as BeginStoryboard;
        showSettings?.Storyboard.Begin();
        settingsView = true;
    }

    private void MainWindow_StateChanged(object sender, EventArgs e)
    {
        MaxIcon.Kind = WindowState == WindowState.Maximized ? PackIconKind.WindowRestore : PackIconKind.WindowMaximize;

    }

    private async void NetworkAdapterComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (e.AddedItems.Count == 0) return;
        var selected = e.AddedItems.Cast<string>().FirstOrDefault();
        if (string.IsNullOrEmpty(selected)) return;
        var adapter = Adapter.Instance.FirstOrDefault(x => x.DisplayName == selected);
        if (string.IsNullOrEmpty(adapter.Name)) return;
        Globals.Settings.InterfaceName = adapter.Name;
        await Globals.Container.GetInstance<IServerSettings>().UpdateSettingsAsync();


        SidebarAdapterText.Text = selected;
    }


    private async void OpenSidePanel(Page content, string title)
    {
        try
        {

            if (Dimmer.Visibility == Visibility.Visible && settingsView)
            {
                ChangeSideView(content, title);
                return;
            }


            settingsView = false;
            TogglePanel(true);
            ChangeSideView(content, title);
            MaxBottom.IsEnabled = false;
            Dimmer.Visibility = Visibility.Visible;
            var dimScreen = FindResource("Dim") as BeginStoryboard;
            dimScreen?.Storyboard.Begin();
            var showSettings = FindResource("OpenSettings") as BeginStoryboard;
            showSettings?.Storyboard.Begin();
            settingsView = true;
            await Task.Delay(400);
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
        }
    }

    private void OpenAdapterEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (NetworkAdapterComboBox.SelectedItem == null)
        {
            ShowNotification(NotificationType.Info, "Please select a network adapter first.");
            return;
        }
        var item = Adapter.Instance.FirstOrDefault(x => x.DisplayName == NetworkAdapterComboBox.Text);
        if (string.IsNullOrEmpty(item.Name)) return;
        OpenSidePanel(new AdapterInfo(item), "Adapter Info");
    }

    private void OpenArpEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (NetworkAdapterComboBox.SelectedItem == null)
        {
            ShowNotification(NotificationType.Info, "Please select a network adapter first.");
            return;
        }
        var capDevice = (NpcapDevice) GetCurrentCaptureDevice();
        if (capDevice.GetAddressFamily() == AddressFamily.IPv6)
        {
            ShowNotification(NotificationType.Alert, "You must disable IPv6 to use ARP poisoning");
            return;
        }
        if (capDevice.GetAddressFamily() == AddressFamily.Null)
        {
            ShowNotification(NotificationType.Alert, "This adapter does not have a valid IP address.");
            return;
        }
        OpenSidePanel(new RhinoSniff.Views.Arp(this, capDevice), "ARP Setup");
    }


    public bool IsPoisoningPublic => isPoisoning;

    public void SetAllTrafficTabVisibility(bool show)
    {
        AllTrafficTab.Visibility = show ? Visibility.Visible : Visibility.Collapsed;

        if (!show && activeTab == 0) SwitchTab(1);
    }

    public ArpDevice GetArpDevices() => arpDevices;

    public void SetArpDevices(ArpDevice devices)
    {
        arpDevices = devices;

        Dispatcher.Invoke(() =>
        {
            ArpToggleButton.Visibility = Visibility.Visible;
        });
    }

    private void ArpToggleButton_Click(object sender, RoutedEventArgs e)
    {
        if (isPoisoning)
        {
            StopArpPoisoning();
            ArpToggleText.Text = "START ARP";
            ArpToggleIcon.Kind = PackIconKind.Play;
            ArpToggleButton.SetResourceReference(System.Windows.Controls.Control.BackgroundProperty, "ToolbarBtnIdleBg");
        }
        else
        {
            if (!StartArpPoisoning())
            {
                ShowNotification(NotificationType.Error, "ARP: Configure ARP settings first (Setup ARP button).");
                return;
            }
            ArpToggleText.Text = "STOP ARP";
            ArpToggleIcon.Kind = PackIconKind.Stop;
            ArpToggleButton.SetResourceReference(System.Windows.Controls.Control.BackgroundProperty, "ToolbarBtnDangerBg");
        }
    }


    public void SyncArpToolbarState()
    {
        Dispatcher.Invoke(() =>
        {
            if (isPoisoning)
            {
                ArpToggleButton.Visibility = Visibility.Visible;
                ArpToggleText.Text = "STOP ARP";
                ArpToggleIcon.Kind = PackIconKind.Stop;
                ArpToggleButton.SetResourceReference(System.Windows.Controls.Control.BackgroundProperty, "ToolbarBtnDangerBg");
            }
            else if (arpDevices.SourceLocalAddress != null)
            {
                ArpToggleButton.Visibility = Visibility.Visible;
                ArpToggleText.Text = "START ARP";
                ArpToggleIcon.Kind = PackIconKind.Play;
                ArpToggleButton.SetResourceReference(System.Windows.Controls.Control.BackgroundProperty, "ToolbarBtnIdleBg");
            }
        });
    }

    public bool StartArpPoisoning()
    {


        if (arpDevices.SourceLocalAddress == null || arpDevices.SourcePhysicalAddress == null)
            return false;

        var hasMulti = arpDevices.Targets != null && arpDevices.Targets.Count > 0;
        var hasLegacy = arpDevices.TargetLocalAddress != null && arpDevices.TargetPhysicalAddress != null;
        if (!hasMulti && !hasLegacy) return false;

        if (!hasMulti && hasLegacy)
        {
            arpDevices = new ArpDevice
            {
                IsNullRouted = arpDevices.IsNullRouted,
                SourceLocalAddress = arpDevices.SourceLocalAddress,
                SourcePhysicalAddress = arpDevices.SourcePhysicalAddress,
                TargetLocalAddress = arpDevices.TargetLocalAddress,
                TargetPhysicalAddress = arpDevices.TargetPhysicalAddress,
                Targets = new List<RhinoSniff.Models.ArpTarget>
                {
                    new() { Ip = arpDevices.TargetLocalAddress, Mac = arpDevices.TargetPhysicalAddress }
                }
            };
        }

        isPoisoning = true;


        if (!IsSniffing)
        {
            try
            {
                device = GetCurrentCaptureDevice();
                OpenDeviceTunnelAware(device);


                device.OnPacketArrival += Device_OnPacketArrival;
                device.StartCapture();
                arpOpenedDevice = true;
            }
            catch (Exception ex)
            {
                _ = ex.AutoDumpExceptionAsync();
                isPoisoning = false;
                return false;
            }
        }

        if (arpThread == null || !arpThread.IsAlive)
        {
            arpThreadStop = false;
            arpThread = new Thread(ArpThread)
            {
                Name = "RhinoSniff-ARP-Thread",
                IsBackground = true,
                Priority = ThreadPriority.BelowNormal
            };
            arpThread.Start();
        }


        if (_fwdWorkerThread == null || !_fwdWorkerThread.IsAlive)
        {
            _fwdWorkerStop = false;
            _fwdWorkerThread = new Thread(() =>
            {
                try
                {
                    while (!_fwdWorkerStop)
                    {
                        byte[] frame = null;
                        try
                        {
                            if (!_fwdQueue.TryTake(out frame, 100)) continue;
                        }
                        catch { continue; }
                        if (frame == null) continue;
                        try
                        {
                            var d = GetCurrentCaptureDevice() as NpcapDevice;
                            if (d != null && d.Opened) d.SendPacket(frame);
                        }
                        catch { System.Threading.Interlocked.Increment(ref _fwdSendFail); }
                    }
                }
                catch { }
            })
            {
                Name = "RhinoSniff-Forward-Worker",
                IsBackground = true,
                Priority = ThreadPriority.AboveNormal
            };
            _fwdWorkerThread.Start();
        }


        System.Threading.Interlocked.Exchange(ref _fwdSeen, 0);
        System.Threading.Interlocked.Exchange(ref _fwdIpv4, 0);
        System.Threading.Interlocked.Exchange(ref _fwdDstIsUs, 0);
        System.Threading.Interlocked.Exchange(ref _fwdTargetToGw, 0);
        System.Threading.Interlocked.Exchange(ref _fwdSentTargetToGw, 0);
        System.Threading.Interlocked.Exchange(ref _fwdGwToTarget, 0);
        System.Threading.Interlocked.Exchange(ref _fwdSentGwToTarget, 0);
        System.Threading.Interlocked.Exchange(ref _fwdNoDstTargetMatch, 0);
        System.Threading.Interlocked.Exchange(ref _fwdSrcNoMatch, 0);
        System.Threading.Interlocked.Exchange(ref _fwdSendFail, 0);
        System.Threading.Interlocked.Exchange(ref _ppUpFromTarget, 0);
        System.Threading.Interlocked.Exchange(ref _ppDownToTarget, 0);
        _fwdDebugTimer?.Dispose();
        _fwdDebugTimer = new System.Threading.Timer(_ =>
        {
            try
            {
                var dir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "RhinoSniff");
                System.IO.Directory.CreateDirectory(dir);
                var path = System.IO.Path.Combine(dir, "arp-debug.log");
                var line = $"[{DateTime.Now:HH:mm:ss}] seen={_fwdSeen} ipv4={_fwdIpv4} dstIsUs={_fwdDstIsUs} " +
                           $"t2g={_fwdTargetToGw}(sent={_fwdSentTargetToGw}) g2t={_fwdGwToTarget}(sent={_fwdSentGwToTarget}) " +
                           $"noDstTargetMatch={_fwdNoDstTargetMatch} srcNoMatch={_fwdSrcNoMatch} sendFail={_fwdSendFail} qDrop={_fwdQueueDrop} qDepth={_fwdQueue.Count} " +
                           $"PP_UpFromTgt={_ppUpFromTarget} PP_DownToTgt={_ppDownToTarget}\n";
                System.IO.File.AppendAllText(path, line);
            }
            catch { }
        }, null, 2000, 2000);

        return true;
    }

    public void StopArpPoisoning()
    {
        isPoisoning = false;
        arpThreadStop = true;
        _fwdWorkerStop = true;

        while (_fwdQueue.TryTake(out _, 0)) { }
        _fwdDebugTimer?.Dispose();
        _fwdDebugTimer = null;
        if (arpThread != null && arpThread.IsAlive)
        {

            var threadToJoin = arpThread;
            _ = Task.Run(() =>
            {
                try { threadToJoin.Join(2000); } catch { }
            });
        }


        var snapshotTargets = arpDevices.Targets?.ToList();
        var snapshotSourceIp = arpDevices.SourceLocalAddress;
        var snapshotSourceMac = arpDevices.SourcePhysicalAddress;
        var snapshotDevice = device as NpcapDevice;
        _ = Task.Run(async () =>
        {
            try
            {
                if (snapshotDevice != null && snapshotTargets != null &&
                    snapshotSourceIp != null && snapshotSourceMac != null)
                {
                    foreach (var t in snapshotTargets)
                    {
                        if (t?.Ip == null || t.Mac == null) continue;
                        try
                        {
                            await snapshotDevice.RestoreAsync(t.Ip, t.Mac,
                                snapshotSourceIp, snapshotSourceMac);
                        }
                        catch { }
                    }
                }
            }
            catch { }
        });


        if (arpOpenedDevice && !IsSniffing)
        {
            try { device?.StopCapture(); } catch { }
            try { device.OnPacketArrival -= Device_OnPacketArrival; } catch { }
            try { device?.Close(); } catch { }
            arpOpenedDevice = false;
        }
    }

    private void OpenFiltersEvent(object sender, ExecutedRoutedEventArgs e)
    {
        ShowPacketFilters();
    }


    private enum ContentView
    {
        NetworkMonitor, PacketFilters, IspFilters, DeviceFilters,
        Arp, GeoIpLookup, NmapScanner, Ping, PacketTester,

        IpStorage, Hotspot,

        Settings,

        TrafficControl
    }
    private ContentView _currentContentView = ContentView.NetworkMonitor;

    private void ShowNetworkMonitor() => SwitchContent(ContentView.NetworkMonitor);
    private void ShowPacketFilters() => SwitchContent(ContentView.PacketFilters);
    private void ShowIspFilters() => SwitchContent(ContentView.IspFilters);
    private void ShowDeviceFilters() => SwitchContent(ContentView.DeviceFilters);
    private void ShowArp() => SwitchContent(ContentView.Arp);
    private void ShowGeoIpLookup() => SwitchContent(ContentView.GeoIpLookup);
    private void ShowNmapScanner() => SwitchContent(ContentView.NmapScanner);
    private void ShowPing() => SwitchContent(ContentView.Ping);
    private void ShowPacketTester() => SwitchContent(ContentView.PacketTester);
    private void ShowIpStorage() => SwitchContent(ContentView.IpStorage);
    private void ShowHotspot() => SwitchContent(ContentView.Hotspot);
    private void ShowSettings() => SwitchContent(ContentView.Settings);
    private void ShowTrafficControl() => SwitchContent(ContentView.TrafficControl);

    private void SwitchContent(ContentView target)
    {
        _currentContentView = target;

        NetworkMonitorView.Visibility = target == ContentView.NetworkMonitor
            ? Visibility.Visible : Visibility.Collapsed;

        if (target == ContentView.PacketFilters)
        {
            if (PacketFiltersHost.Content is not RhinoSniff.Views.PacketFilters)
                PacketFiltersHost.Content = new RhinoSniff.Views.PacketFilters(this);
            PacketFiltersHost.Visibility = Visibility.Visible;
        }
        else PacketFiltersHost.Visibility = Visibility.Collapsed;

        if (target == ContentView.IspFilters)
        {
            if (IspFiltersHost.Content is not RhinoSniff.Views.IspFilters)
                IspFiltersHost.Content = new RhinoSniff.Views.IspFilters(this);
            IspFiltersHost.Visibility = Visibility.Visible;
        }
        else IspFiltersHost.Visibility = Visibility.Collapsed;

        if (target == ContentView.DeviceFilters)
        {
            if (DeviceFiltersHost.Content is not RhinoSniff.Views.DeviceFilters)
                DeviceFiltersHost.Content = new RhinoSniff.Views.DeviceFilters(this);
            DeviceFiltersHost.Visibility = Visibility.Visible;
        }
        else DeviceFiltersHost.Visibility = Visibility.Collapsed;


        if (target == ContentView.Arp)
        {
            if (ArpHost.Content is not RhinoSniff.Views.ArpContent)
            {

                if (NetworkAdapterComboBox.SelectedItem == null)
                {
                    ShowNotification(NotificationType.Info, "Please select a network adapter first.");
                    ArpHost.Visibility = Visibility.Collapsed;
                    ShowNetworkMonitor();
                    return;
                }
                var capDevice = GetCurrentCaptureDevice() as NpcapDevice;
                if (capDevice == null)
                {
                    ShowNotification(NotificationType.Alert, "Invalid capture device for ARP.");
                    ShowNetworkMonitor();
                    return;
                }
                if (capDevice.GetAddressFamily() == AddressFamily.IPv6)
                {
                    ShowNotification(NotificationType.Alert, "You must disable IPv6 to use ARP poisoning.");
                    ShowNetworkMonitor();
                    return;
                }
                if (capDevice.GetAddressFamily() == AddressFamily.Null)
                {
                    ShowNotification(NotificationType.Alert, "This adapter does not have a valid IP address.");
                    ShowNetworkMonitor();
                    return;
                }
                ArpHost.Content = new RhinoSniff.Views.ArpContent(this, capDevice);
            }
            ArpHost.Visibility = Visibility.Visible;
        }
        else ArpHost.Visibility = Visibility.Collapsed;

        if (target == ContentView.GeoIpLookup)
        {
            if (GeoIpHost.Content is not RhinoSniff.Views.GeoIpLookup)
                GeoIpHost.Content = new RhinoSniff.Views.GeoIpLookup();
            GeoIpHost.Visibility = Visibility.Visible;
        }
        else GeoIpHost.Visibility = Visibility.Collapsed;

        if (target == ContentView.NmapScanner)
        {
            if (NmapHost.Content is not RhinoSniff.Views.NmapScanner)
                NmapHost.Content = new RhinoSniff.Views.NmapScanner();
            NmapHost.Visibility = Visibility.Visible;
        }
        else NmapHost.Visibility = Visibility.Collapsed;

        if (target == ContentView.Ping)
        {
            if (PingHost.Content is not RhinoSniff.Views.PingTool)
                PingHost.Content = new RhinoSniff.Views.PingTool();
            PingHost.Visibility = Visibility.Visible;
        }
        else PingHost.Visibility = Visibility.Collapsed;

        if (target == ContentView.PacketTester)
        {
            if (PacketTesterHost.Content is not RhinoSniff.Views.PacketTester)
                PacketTesterHost.Content = new RhinoSniff.Views.PacketTester();
            PacketTesterHost.Visibility = Visibility.Visible;
        }
        else PacketTesterHost.Visibility = Visibility.Collapsed;


        if (target == ContentView.IpStorage)
        {
            if (IpStorageHost.Content is not RhinoSniff.Views.IPStorage)
                IpStorageHost.Content = new RhinoSniff.Views.IPStorage(this);
            IpStorageHost.Visibility = Visibility.Visible;
        }
        else IpStorageHost.Visibility = Visibility.Collapsed;

        if (target == ContentView.Hotspot)
        {
            if (HotspotHost.Content is not RhinoSniff.Views.Hotspot)
                HotspotHost.Content = new RhinoSniff.Views.Hotspot(this);
            HotspotHost.Visibility = Visibility.Visible;
        }
        else HotspotHost.Visibility = Visibility.Collapsed;

        if (target == ContentView.Settings)
        {
            if (SettingsHost.Content is not RhinoSniff.Views.SettingsHost)
                SettingsHost.Content = new RhinoSniff.Views.SettingsHost(this);
            SettingsHost.Visibility = Visibility.Visible;
        }
        else SettingsHost.Visibility = Visibility.Collapsed;


        if (target == ContentView.TrafficControl)
        {
            if (TrafficControlHost.Content is not RhinoSniff.Views.TrafficControl)
                TrafficControlHost.Content = new RhinoSniff.Views.TrafficControl(this);
            TrafficControlHost.Visibility = Visibility.Visible;
        }
        else TrafficControlHost.Visibility = Visibility.Collapsed;

        UpdateSidebarActiveState(target);
    }

    private void UpdateSidebarActiveState(ContentView target)
    {


        void SetFg(Control c, bool isActive)
        {
            if (c == null) return;
            c.SetResourceReference(Control.ForegroundProperty,
                isActive ? "SidebarItemActive" : "SidebarItemInactive");
        }

        SetFg(NavNetworkButton, target == ContentView.NetworkMonitor);
        SetFg(FilterButton, target is ContentView.PacketFilters
            or ContentView.IspFilters or ContentView.DeviceFilters);
        SetFg(NavPacketFiltersButton, target == ContentView.PacketFilters);
        SetFg(NavIspFiltersButton, target == ContentView.IspFilters);
        SetFg(NavDeviceFiltersButton, target == ContentView.DeviceFilters);


        SetFg(ArpButton, target == ContentView.Arp);
        SetFg(ToolsButton, target is ContentView.GeoIpLookup
            or ContentView.NmapScanner or ContentView.Ping or ContentView.PacketTester);
        SetFg(NavGeoIpButton, target == ContentView.GeoIpLookup);
        SetFg(NavNmapButton, target == ContentView.NmapScanner);
        SetFg(NavPingButton, target == ContentView.Ping);
        SetFg(NavPacketTesterButton, target == ContentView.PacketTester);


        SetFg(NavIpStorageButton, target == ContentView.IpStorage);
        SetFg(NavHotspotButton, target == ContentView.Hotspot);

        SetFg(SettingsButton, target == ContentView.Settings);

        SetFg(NavTrafficControlButton, target == ContentView.TrafficControl);
    }

    private void NavNetwork_Click(object sender, RoutedEventArgs e) => ShowNetworkMonitor();
    private void NavPacketFilters_Click(object sender, RoutedEventArgs e) => ShowPacketFilters();
    private void NavIspFilters_Click(object sender, RoutedEventArgs e) => ShowIspFilters();
    private void NavDeviceFilters_Click(object sender, RoutedEventArgs e) => ShowDeviceFilters();


    private void NavIpStorage_Click(object sender, RoutedEventArgs e) => ShowIpStorage();
    private void NavHotspot_Click(object sender, RoutedEventArgs e) => ShowHotspot();


    private void NavArp_Click(object sender, RoutedEventArgs e) => ShowArp();
    private void NavTrafficControl_Click(object sender, RoutedEventArgs e) => ShowTrafficControl();
    private void NavGeoIp_Click(object sender, RoutedEventArgs e) => ShowGeoIpLookup();
    private void NavNmap_Click(object sender, RoutedEventArgs e) => ShowNmapScanner();
    private void NavPing_Click(object sender, RoutedEventArgs e) => ShowPing();
    private void NavPacketTester_Click(object sender, RoutedEventArgs e) => ShowPacketTester();

    private void GenericToolWindow_Closed(object sender, EventArgs e)
    {
        var unDimScreen = FindResource("HideDim") as BeginStoryboard;
        unDimScreen?.Storyboard.Begin();
    }

    private async void OpenLogEvent(object sender, ExecutedRoutedEventArgs e)
    {
        try
        {
            await Task.Run(() =>
            {
                var process = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        UseShellExecute = true,
                        FileName = Path.Combine(
                            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "RhinoSniff",
                            "logfile.log")
                    },
                    EnableRaisingEvents = true
                };
                process.Start();
            });
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
        }
    }

    private void OpenSettingsEvent(object sender, ExecutedRoutedEventArgs e)
    {


        ShowSettings();
    }


    private static RhinoSniff.Models.Platform ClassifyPlatform(ushort port, string isp)
    {

        if (port == 3074) return RhinoSniff.Models.Platform.Xbox;
        if (port is 3478 or 3479 or 3480 or 3658 or 3659) return RhinoSniff.Models.Platform.Psn;


        if (!string.IsNullOrEmpty(isp))
        {
            if (isp.Contains("Sony", System.StringComparison.OrdinalIgnoreCase) ||
                isp.Contains("PlayStation", System.StringComparison.OrdinalIgnoreCase) ||
                isp.Contains("SCEA", System.StringComparison.OrdinalIgnoreCase) ||
                isp.Contains("SCEE", System.StringComparison.OrdinalIgnoreCase))
                return RhinoSniff.Models.Platform.Psn;
            if (isp.Contains("Microsoft", System.StringComparison.OrdinalIgnoreCase) ||
                isp.Contains("Xbox", System.StringComparison.OrdinalIgnoreCase))
                return RhinoSniff.Models.Platform.Xbox;
        }
        return RhinoSniff.Models.Platform.Unknown;
    }


    private static string ClassifyPacketType(ushort port, string protocol)
    {
        return port switch
        {
            443 => "HTTPS Cloud",
            80 => "HTTP",
            53 => "DNS",
            8080 or 8443 => "HTTP Proxy",
            3478 or 3479 or 3480 => "STUN/TURN",
            >= 9000 and <= 9100 => "Fortnite",
            3074 => "Xbox/CoD P2P",
            6672 => "GTA/RDR2",
            >= 61455 and <= 61458 => "GTA/RDR2",
            >= 27000 and <= 27036 => "Steam/CS2",
            >= 7000 and <= 8000 => "Valorant/PUBG",
            >= 26000 and <= 26600 => "Overwatch",
            >= 28015 and <= 28016 => "Rust",
            >= 19132 and <= 19133 => "Minecraft",
            >= 19000 and <= 19999 => "Discord Voice",
            993 => "IMAP",
            _ => protocol?.ToUpperInvariant() == "UDP" ? "UDP Traffic" : "TCP Traffic"
        };
    }


    private static bool PassesMultiFilter(ushort destPort, List<FilterPreset> filters)
    {
        foreach (var filter in filters)
        {
            switch (filter)
            {
                case FilterPreset.None: return true;
                case FilterPreset.UDP: return true;
                case FilterPreset.Fortnite when destPort >= 9000 && destPort <= 9100: return true;
                case FilterPreset.CallOfDuty when destPort == 3074 || (destPort >= 3478 && destPort <= 3480) || (destPort >= 4379 && destPort <= 4380) || (destPort >= 27000 && destPort <= 27031) || destPort == 28960: return true;
                case FilterPreset.Valorant when (destPort >= 5000 && destPort <= 5500) || (destPort >= 7000 && destPort <= 8000) || (destPort >= 8180 && destPort <= 8181): return true;
                case FilterPreset.PUBG when destPort >= 7080 && destPort <= 8000: return true;
                case FilterPreset.CSGO when destPort >= 27000 && destPort <= 27036: return true;
                case FilterPreset.RainbowSixSiege when destPort == 3074 || destPort == 3658 || destPort == 6015 || destPort == 6115 || destPort == 6150 || (destPort >= 10000 && destPort <= 10099): return true;
                case FilterPreset.Overwatch when (destPort >= 26000 && destPort <= 26600) || destPort == 6250: return true;
                case FilterPreset.Battlefield when destPort == 3659 || (destPort >= 14000 && destPort <= 14016) || destPort == 18000 || (destPort >= 21000 && destPort <= 21999) || (destPort >= 22990 && destPort <= 24000) || (destPort >= 25200 && destPort <= 25300): return true;
                case FilterPreset.Halo when destPort == 3074 || destPort == 3075: return true;
                case FilterPreset.Destiny when destPort == 3074 || destPort == 3097 || destPort == 3480: return true;
                case FilterPreset.GTAOnline when destPort == 6672 || (destPort >= 61455 && destPort <= 61458): return true;
                case FilterPreset.RDR2Online when destPort == 6672 || (destPort >= 61455 && destPort <= 61458): return true;
                case FilterPreset.Rust when (destPort >= 28015 && destPort <= 28016) || destPort == 28083: return true;
                case FilterPreset.ARK when (destPort >= 7777 && destPort <= 7778) || (destPort >= 27015 && destPort <= 27016): return true;
                case FilterPreset.DayZ when (destPort >= 2302 && destPort <= 2305) || destPort == 27016: return true;
                case FilterPreset.Minecraft when destPort >= 19132 && destPort <= 19133: return true;
                case FilterPreset.FIFA when destPort == 3659 || (destPort >= 9000 && destPort <= 9999) || (destPort >= 14000 && destPort <= 14016): return true;
                case FilterPreset.NBA2K when destPort == 3074 || (destPort >= 5000 && destPort <= 5500) || (destPort >= 3478 && destPort <= 3480): return true;
                case FilterPreset.DeadByDaylight when (destPort >= 27000 && destPort <= 27200) || (destPort >= 8010 && destPort <= 8400): return true;
                case FilterPreset.SeaOfThieves when destPort == 3074 || (destPort >= 3478 && destPort <= 3480): return true;
                case FilterPreset.Tekken when destPort == 3074: return true;
                case FilterPreset.MortalKombat when destPort == 3074: return true;
                case FilterPreset.Discord when (destPort >= 3478 && destPort <= 3480) || (destPort >= 19000 && destPort <= 19999): return true;
                case FilterPreset.GTAVConsole when destPort == 3074 || destPort == 6672 || (destPort >= 61455 && destPort <= 61458): return true;

                case FilterPreset.PSNParty:
                case FilterPreset.XboxPartyBETA:
                case FilterPreset.RocketLeague:
                case FilterPreset.ApexLegends:
                case FilterPreset.RecRoom:
                    break;
                case FilterPreset.Custom:
                {

                    var customs = Globals.Settings.CustomFilters;
                    if (customs == null) break;
                    foreach (var cf in customs.ToArray())
                    {
                        if (destPort >= cf.MinPort && destPort <= cf.MaxPort) return true;
                    }
                    break;
                }
            }
        }
        return false;
    }


    private static bool PacketMatchesFilter(FilterPreset preset, ushort destPort, UdpPacket udpPacket)
    {
        switch (preset)
        {
            case FilterPreset.UDP: return true;
            case FilterPreset.Fortnite: return destPort >= 9000 && destPort <= 9100;
            case FilterPreset.CallOfDuty: return destPort == 3074 || (destPort >= 3478 && destPort <= 3480) || (destPort >= 4379 && destPort <= 4380) || (destPort >= 27000 && destPort <= 27031) || destPort == 28960;
            case FilterPreset.Valorant: return (destPort >= 5000 && destPort <= 5500) || (destPort >= 7000 && destPort <= 8000) || (destPort >= 8180 && destPort <= 8181);
            case FilterPreset.RainbowSixSiege: return destPort == 3074 || destPort == 3658 || destPort == 6015 || destPort == 6115 || destPort == 6150 || (destPort >= 10000 && destPort <= 10099);
            case FilterPreset.PUBG: return destPort >= 7080 && destPort <= 8000;
            case FilterPreset.CSGO: return destPort >= 27000 && destPort <= 27036;
            case FilterPreset.Overwatch: return (destPort >= 26000 && destPort <= 26600) || destPort == 6250;
            case FilterPreset.Battlefield:
                return destPort == 3659 || (destPort >= 14000 && destPort <= 14016) ||
                       destPort == 18000 || (destPort >= 21000 && destPort <= 21999) ||
                       (destPort >= 22990 && destPort <= 24000) || (destPort >= 25200 && destPort <= 25300);
            case FilterPreset.Halo: return destPort == 3074 || destPort == 3075;
            case FilterPreset.Destiny: return destPort == 3074 || destPort == 3097 || destPort == 3480;
            case FilterPreset.GTAOnline: return destPort == 6672 || (destPort >= 61455 && destPort <= 61458);
            case FilterPreset.RDR2Online: return destPort == 6672 || (destPort >= 61455 && destPort <= 61458);
            case FilterPreset.Rust: return (destPort >= 28015 && destPort <= 28016) || destPort == 28083;
            case FilterPreset.GTAVConsole: return destPort == 3074 || destPort == 6672 || (destPort >= 61455 && destPort <= 61458);
            case FilterPreset.ARK: return (destPort >= 7777 && destPort <= 7778) || (destPort >= 27015 && destPort <= 27016);
            case FilterPreset.DayZ: return (destPort >= 2302 && destPort <= 2305) || destPort == 27016;
            case FilterPreset.Minecraft: return destPort >= 19132 && destPort <= 19133;
            case FilterPreset.FIFA:
                return destPort == 3659 || (destPort >= 9000 && destPort <= 9999) || (destPort >= 14000 && destPort <= 14016);
            case FilterPreset.NBA2K:
                return destPort == 3074 || (destPort >= 5000 && destPort <= 5500) || (destPort >= 3478 && destPort <= 3480);
            case FilterPreset.DeadByDaylight:
                return (destPort >= 27000 && destPort <= 27200) || (destPort >= 8010 && destPort <= 8400);
            case FilterPreset.SeaOfThieves: return destPort == 3074 || (destPort >= 3478 && destPort <= 3480);
            case FilterPreset.Tekken: return destPort == 3074;
            case FilterPreset.MortalKombat: return destPort == 3074;
            case FilterPreset.Discord:
                return (destPort >= 3478 && destPort <= 3480) || (destPort >= 19000 && destPort <= 19999);
            case FilterPreset.RecRoom: return destPort == 5056;
            case FilterPreset.PSNParty:
            {
                if (udpPacket == null) return false;
                var len = udpPacket.PayloadDataSegment.Length;
                var p = destPort.ToString();
                return len == 64 && p.Length == 5 && (p.StartsWith("5") || p.StartsWith("6"));
            }
            case FilterPreset.XboxPartyBETA:
                return udpPacket?.PayloadData != null && udpPacket.PayloadData.Length == 56;
            case FilterPreset.RocketLeague:
                return udpPacket?.PayloadData != null && udpPacket.PayloadData.Length == 80;
            case FilterPreset.ApexLegends:
            {
                var p = destPort.ToString();
                return p.Length == 5 && (p.StartsWith("37") || p.StartsWith("39"));
            }
            case FilterPreset.Custom:
            {
                var customs = Globals.Settings.CustomFilters;
                if (customs == null) return false;
                foreach (var cf in customs.ToArray())
                    if (destPort >= cf.MinPort && destPort <= cf.MaxPort) return true;
                return false;
            }
            default: return false;
        }
    }


    private static bool ShouldDiscardPacket(ProtocolType protocol, ushort destPort, UdpPacket udpPacket)
    {
        var active = Globals.Settings.ActiveGameFilters;
        if (active == null || active.Count == 0) return false;
        var actions = Globals.Settings.FilterActions;
        if (actions == null || actions.Count == 0) return false;

        foreach (var preset in active)
        {
            if (!actions.TryGetValue(preset, out var act) || act != FilterAction.Discard) continue;

            if (preset == FilterPreset.TCP && protocol == ProtocolType.Tcp) return true;
            if (protocol != ProtocolType.Udp) continue;
            if (PacketMatchesFilter(preset, destPort, udpPacket)) return true;
        }
        return false;
    }


    private static (bool matched, FilterAction action) UserFilterMatch(
        ProtocolType protocol,
        ushort srcPort,
        ushort destPort,
        int packetLen,
        byte[] payload,
        IPAddress srcAddr,
        IPAddress dstAddr)
    {
        var list = Globals.Settings.UserFilters;
        if (list == null || list.Count == 0) return (false, FilterAction.Highlight);

        var highlight = false;
        foreach (var f in list)
        {
            if (!f.IsActive) continue;


            var isTcp = protocol == ProtocolType.Tcp;
            var isUdp = protocol == ProtocolType.Udp;
            switch (f.Protocol)
            {
                case FilterProtocol.Tcp when !isTcp: continue;
                case FilterProtocol.Udp when !isUdp: continue;
            }


            if (f.PortStart > 0 || f.PortEnd < 65535)
            {
                var dp = destPort;
                if (dp < f.PortStart || dp > f.PortEnd) continue;
            }


            if (f.LenMin > 0 || f.LenMax < 65535)
            {
                if (packetLen < f.LenMin || packetLen > f.LenMax) continue;
            }


            if (f.Source == UserFilterSource.Local && f.IpCidrs != null && f.IpCidrs.Count > 0)
            {
                var ipHit = false;
                foreach (var cidr in f.IpCidrs)
                {
                    if (IpInCidr(srcAddr, cidr) || IpInCidr(dstAddr, cidr)) { ipHit = true; break; }
                }
                if (!ipHit) continue;
            }


            if (f.BytesPatternsHex != null && f.BytesPatternsHex.Count > 0)
            {
                if (payload == null || payload.Length == 0) continue;
                var patternHit = false;
                foreach (var hex in f.BytesPatternsHex)
                {
                    if (PayloadContainsHex(payload, hex)) { patternHit = true; break; }
                }
                if (!patternHit) continue;
            }


            if (f.Action == FilterAction.Discard)
                return (true, FilterAction.Discard);
            highlight = true;
        }

        return highlight ? (true, FilterAction.Highlight) : (false, FilterAction.Highlight);
    }


    private static bool PayloadContainsHex(byte[] payload, string hex)
    {
        if (string.IsNullOrEmpty(hex) || hex.Length % 2 != 0) return false;
        var needleLen = hex.Length / 2;
        if (needleLen == 0 || needleLen > payload.Length) return false;


        var needle = new byte[needleLen];
        for (int i = 0; i < needleLen; i++)
        {
            if (!byte.TryParse(hex.AsSpan(i * 2, 2), System.Globalization.NumberStyles.HexNumber, null, out var b))
                return false;
            needle[i] = b;
        }


        for (int i = 0; i <= payload.Length - needleLen; i++)
        {
            var hit = true;
            for (int j = 0; j < needleLen; j++)
            {
                if (payload[i + j] != needle[j]) { hit = false; break; }
            }
            if (hit) return true;
        }
        return false;
    }


    private static bool IpInCidr(IPAddress addr, string cidr)
    {
        if (addr == null || string.IsNullOrWhiteSpace(cidr)) return false;
        try
        {
            var slashIdx = cidr.IndexOf('/');
            if (slashIdx < 0)
            {

                return IPAddress.TryParse(cidr.Trim(), out var target) && target.Equals(addr);
            }

            var ipPart = cidr.Substring(0, slashIdx).Trim();
            if (!int.TryParse(cidr.Substring(slashIdx + 1).Trim(), out var prefix)) return false;
            if (!IPAddress.TryParse(ipPart, out var networkAddr)) return false;
            if (networkAddr.AddressFamily != addr.AddressFamily) return false;

            var networkBytes = networkAddr.GetAddressBytes();
            var addrBytes = addr.GetAddressBytes();
            if (networkBytes.Length != addrBytes.Length) return false;
            if (prefix < 0 || prefix > networkBytes.Length * 8) return false;

            var fullBytes = prefix / 8;
            var remainBits = prefix % 8;

            for (int i = 0; i < fullBytes; i++)
                if (networkBytes[i] != addrBytes[i]) return false;

            if (remainBits > 0 && fullBytes < networkBytes.Length)
            {
                var mask = (byte)(0xFF << (8 - remainBits));
                if ((networkBytes[fullBytes] & mask) != (addrBytes[fullBytes] & mask)) return false;
            }
            return true;
        }
        catch { return false; }
    }


    private readonly ConcurrentDictionary<string, long> _dropCounters = new();
    private long _totalParsed;
    private long _totalAdded;
    private DateTime _lastDebugWrite = DateTime.MinValue;

    private void LogDrop(string reason)
    {
        _dropCounters.AddOrUpdate(reason, 1, (_, v) => v + 1);
    }

    private async void WriteDebugLog()
    {
        var now = DateTime.Now;
        if ((now - _lastDebugWrite).TotalSeconds < 5) return;
        _lastDebugWrite = now;
        try
        {
            var logPath = System.IO.Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                "RhinoSniff", "packet_debug.log");
            var dir = System.IO.Path.GetDirectoryName(logPath);
            if (!System.IO.Directory.Exists(dir)) System.IO.Directory.CreateDirectory(dir);
            var lines = new System.Text.StringBuilder();
            lines.AppendLine($"=== {now:yyyy-MM-dd HH:mm:ss} ===");
            lines.AppendLine($"RAW NPCAP: total={Interlocked.Read(ref _rawArrivalCount)} tcpv4={Interlocked.Read(ref _rawTcpv4Arrival)} udpv4={Interlocked.Read(ref _rawUdpv4Arrival)} tcpv6={Interlocked.Read(ref _rawTcpv6Arrival)} udpv6={Interlocked.Read(ref _rawUdpv6Arrival)} otherv6={Interlocked.Read(ref _rawOtherv6Arrival)} other={Interlocked.Read(ref _rawOtherArrival)} parseFail={Interlocked.Read(ref _rawParseFailArrival)}");
            lines.AppendLine($"Total parsed: {Interlocked.Read(ref _totalParsed)}");
            lines.AppendLine($"Total added to grid: {Interlocked.Read(ref _totalAdded)}");
            lines.AppendLine($"Grid rows: dataSource={dataSource.Count} gamesDataSource={gamesDataSource.Count}");
            lines.AppendLine($"Settings: ShowTcp={Globals.Settings.ShowTcpPackets} ShowUdp={Globals.Settings.ShowUdpPackets} PortsInverse={Globals.Settings.PortsInverse} Ports=[{string.Join(",", Globals.Settings.Ports)}] DeviceIps=[{string.Join(",", Globals.Settings.DeviceFilterIps ?? new System.Collections.Generic.List<string>())}] IspRules=[{string.Join(",", Globals.Settings.IspFilters ?? new System.Collections.Generic.List<string>())}] IspBehavior={Globals.Settings.IspFilterBehavior} ActiveFilters=[{string.Join(",", Globals.Settings.ActiveGameFilters ?? new System.Collections.Generic.List<FilterPreset>())}]");
            lines.AppendLine("Drop reasons:");
            foreach (var kvp in _dropCounters.OrderByDescending(x => x.Value))
                lines.AppendLine($"  {kvp.Key}: {kvp.Value}");
            lines.AppendLine();
            await System.IO.File.WriteAllTextAsync(logPath, lines.ToString());
        }
        catch { }
    }

    private async void PacketParser(PacketWrapper pw)
    {
        var destPort = 0;
        try
        {
            Interlocked.Increment(ref _totalParsed);

            if (pw.Protocol == ProtocolType.Reserved254) { LogDrop("Reserved254"); WriteDebugLog(); return; }

            if (pw.Protocol != ProtocolType.Tcp && pw.Protocol != ProtocolType.Udp) { LogDrop($"NotTcpUdp:{pw.Protocol}"); WriteDebugLog(); return; }

            if (!await Globals.Container.GetInstance<IPacketFilter>().FilterPacketAsync(pw)) { LogDrop("FilterPacketAsync=false"); WriteDebugLog(); return; }

            var packet = pw.Packet;

            if (packet == null) { LogDrop("PacketNull"); WriteDebugLog(); return; }


            var isSpoofed = false;
            if (isPoisoning)
            {
                var ethPkt = packet.Extract<EthernetPacket>();
                if (ethPkt != null)
                {
                    var srcMac = ethPkt.SourceHardwareAddress.ToString();
                    var srcMacIsGateway = arpDevices.SourcePhysicalAddress != null &&
                                          srcMac.Contains(arpDevices.SourcePhysicalAddress.ToString());
                    var srcMacIsTarget = arpDevices.Targets != null &&
                                         arpDevices.Targets.Any(t => t?.Mac != null &&
                                                                     srcMac.Contains(t.Mac.ToString()));
                    isSpoofed = srcMacIsTarget || srcMacIsGateway;
                }
            }

            var tcpPacket = packet.Extract<TcpPacket>();
            var udpPacket = packet.Extract<UdpPacket>();


            if (pw.Protocol == ProtocolType.Tcp && tcpPacket == null) { LogDrop("TcpExtractNull"); WriteDebugLog(); return; }
            if (pw.Protocol == ProtocolType.Udp && udpPacket == null) { LogDrop("UdpExtractNull"); WriteDebugLog(); return; }

            var destinationAddress = IPAddress.Any;
            var flagUri = string.Empty;

            IPPacket ipPacket = null;

            var protocol = pw.Protocol;


            var ipPacketEarly = packet.Extract<IPPacket>();


            if (ipPacketEarly != null)
            {
                var pktLen = ipPacketEarly.TotalLength;


                Interlocked.Increment(ref totalPacketsSeen);
                Interlocked.Add(ref totalBytesSeen, pktLen);
                if (protocol == ProtocolType.Tcp) Interlocked.Increment(ref tcpCount);
                else if (protocol == ProtocolType.Udp) Interlocked.Increment(ref udpCount);
                var dst = ipPacketEarly.DestinationAddress;
                var src = ipPacketEarly.SourceAddress;


                if (isPoisoning && arpDevices.Targets != null)
                {
                    foreach (var t in arpDevices.Targets)
                    {
                        if (t?.Ip == null) continue;
                        if (src != null && src.Equals(t.Ip)) Interlocked.Increment(ref _ppUpFromTarget);
                        if (dst != null && dst.Equals(t.Ip)) Interlocked.Increment(ref _ppDownToTarget);
                    }
                }


                if (dst != null && ValidateIP(dst))
                {
                    var key = dst.ToString();
                    var counter = trafficCounters.GetOrAdd(key, _ => new TrafficCounter());
                    counter.AddUpload(pktLen);
                }


                if (src != null && ValidateIP(src))
                {
                    var key = src.ToString();
                    var counter = trafficCounters.GetOrAdd(key, _ => new TrafficCounter());
                    counter.AddDownload(pktLen);
                }
            }

            var activeFilters = Globals.Settings.ActiveGameFilters;
            var useMultiFilter = activeFilters != null && activeFilters.Count > 0;
            var matchedGameFilter = false;

            switch (protocol)
            {
                case ProtocolType.Tcp when useMultiFilter:

                    matchedGameFilter = activeFilters.Contains(FilterPreset.TCP);
                    break;
                case ProtocolType.Tcp when Globals.Settings.Filter is FilterPreset.UDP or FilterPreset.PSNParty
                    or FilterPreset.ApexLegends or FilterPreset.Discord or FilterPreset.GTAVConsole
                    or FilterPreset.RocketLeague or FilterPreset.RecRoom or FilterPreset.uTorrent
                    or FilterPreset.XboxPartyBETA or FilterPreset.Fortnite or FilterPreset.CallOfDuty
                    or FilterPreset.Valorant or FilterPreset.PUBG or FilterPreset.CSGO
                    or FilterPreset.Overwatch or FilterPreset.Battlefield or FilterPreset.Halo
                    or FilterPreset.Destiny or FilterPreset.GTAOnline or FilterPreset.RDR2Online
                    or FilterPreset.Rust or FilterPreset.ARK or FilterPreset.DayZ
                    or FilterPreset.FIFA or FilterPreset.NBA2K or FilterPreset.DeadByDaylight
                    or FilterPreset.SeaOfThieves or FilterPreset.Tekken or FilterPreset.MortalKombat
                    or FilterPreset.RainbowSixSiege or FilterPreset.Minecraft or FilterPreset.Custom:

                    matchedGameFilter = false;
                    break;
                case ProtocolType.Tcp:
                {

                    if (Globals.Settings.Filter == FilterPreset.TCP)
                        matchedGameFilter = true;

                    break;
                }
                case ProtocolType.Udp:
                {

                    if (useMultiFilter)
                    {

                        var portPassed = PassesMultiFilter(udpPacket.DestinationPort, activeFilters);

                        if (!portPassed)
                        {

                            var passedPayload = false;
                            foreach (var af in activeFilters)
                            {
                                switch (af)
                                {
                                    case FilterPreset.PSNParty:
                                        var psnLen = udpPacket.PayloadDataSegment.Length;
                                        var psnPort = udpPacket.DestinationPort;
                                        var psnPortLen = psnPort.ToString().Length;
                                        if (psnLen == 64 && psnPortLen == 5)
                                        {
                                            char[] psnAllowed = { '5', '6' };
                                            if (psnAllowed.Any(x => psnPort.ToString().StartsWith(x)))
                                                passedPayload = true;
                                        }
                                        break;
                                    case FilterPreset.XboxPartyBETA:
                                        if (udpPacket.PayloadData != null && udpPacket.PayloadData.Length == 56)
                                            passedPayload = true;
                                        break;
                                    case FilterPreset.RocketLeague:
                                        if (udpPacket.PayloadData != null && udpPacket.PayloadData.Length == 80)
                                            passedPayload = true;
                                        break;
                                    case FilterPreset.ApexLegends:
                                        var apexPort = udpPacket.DestinationPort;
                                        var apexPortLen = apexPort.ToString().Length;
                                        if (apexPortLen == 5)
                                        {
                                            string[] apexPrefixes = { "37", "39" };
                                            if (apexPrefixes.Any(p => apexPort.ToString().StartsWith(p)))
                                                passedPayload = true;
                                        }
                                        break;
                                }
                                if (passedPayload) break;
                            }


                            matchedGameFilter = passedPayload;
                        }
                        else
                        {
                            matchedGameFilter = true;
                        }

                        break;
                    }

                    switch (Globals.Settings.Filter)
                    {
                        case FilterPreset.XboxPartyBETA when udpPacket.PayloadData != null && udpPacket.PayloadData.Length != 56:
                        case FilterPreset.TCP:
                        case FilterPreset.uTorrent when udpPacket.ValidUdpChecksum && ipPacketEarly != null && ipPacketEarly.TimeToLive != 128:
                        case FilterPreset.GenericTorrentClient
                            when udpPacket.DestinationPort != 6881 && udpPacket.ValidUdpChecksum:
                            matchedGameFilter = false;
                            break;
                        case FilterPreset.PSNParty:
                        {
                            var udpPacketLen = udpPacket.PayloadDataSegment.Length;
                            var destPortTmp = udpPacket.DestinationPort;
                            var portLen = udpPacket.DestinationPort.ToString().Length;
                            char[] allowedVals = {'5', '6'};
                            if (udpPacketLen == 64 && portLen == 5)
                            {
                                var valid = allowedVals.Any(x => destPortTmp.ToString().StartsWith(x));
                                matchedGameFilter = valid;
                            }
                            else
                            {
                                matchedGameFilter = false;
                            }

                            break;
                        }
                        case FilterPreset.RocketLeague when udpPacket.PayloadData != null && udpPacket.PayloadData.Length != 80:
                            matchedGameFilter = false;
                            break;
                        case FilterPreset.ApexLegends:
                        {
                            var destPortTmp = udpPacket.DestinationPort;
                            var portLen = udpPacket.DestinationPort.ToString().Length;
                            if (portLen == 5)
                            {
                                string[] allowedPortPrefixes = {"37", "39"};
                                var valid = allowedPortPrefixes.Any(item => destPortTmp.ToString().StartsWith(item));
                                matchedGameFilter = valid;
                            }
                            else
                            {
                                matchedGameFilter = false;
                            }

                            break;
                        }
                        case FilterPreset.RecRoom when udpPacket.DestinationPort != 5056:
                        case FilterPreset.Discord
                            when !(udpPacket.DestinationPort >= 3478 && udpPacket.DestinationPort <= 3480) &&
                                 !(udpPacket.DestinationPort >= 19000 && udpPacket.DestinationPort <= 19999):
                        case FilterPreset.RainbowSixSiege when udpPacket.DestinationPort != 3074 &&
                                                               udpPacket.DestinationPort != 3658 &&
                                                               udpPacket.DestinationPort != 6015 &&
                                                               udpPacket.DestinationPort != 6115 &&
                                                               udpPacket.DestinationPort != 6150 &&
                                                               !(udpPacket.DestinationPort >= 10000 && udpPacket.DestinationPort <= 10099):
                        case FilterPreset.Fortnite when udpPacket.DestinationPort < 9000 || udpPacket.DestinationPort > 9100:
                        case FilterPreset.CallOfDuty when udpPacket.DestinationPort != 3074 &&
                                                          !(udpPacket.DestinationPort >= 3478 && udpPacket.DestinationPort <= 3480) &&
                                                          !(udpPacket.DestinationPort >= 4379 && udpPacket.DestinationPort <= 4380) &&
                                                          !(udpPacket.DestinationPort >= 27000 && udpPacket.DestinationPort <= 27031) &&
                                                          udpPacket.DestinationPort != 28960:
                        case FilterPreset.Valorant when !(udpPacket.DestinationPort >= 5000 && udpPacket.DestinationPort <= 5500) &&
                                                        !(udpPacket.DestinationPort >= 7000 && udpPacket.DestinationPort <= 8000) &&
                                                        !(udpPacket.DestinationPort >= 8180 && udpPacket.DestinationPort <= 8181):
                        case FilterPreset.PUBG when udpPacket.DestinationPort < 7080 || udpPacket.DestinationPort > 8000:
                        case FilterPreset.CSGO when !(udpPacket.DestinationPort >= 27000 && udpPacket.DestinationPort <= 27036):
                        case FilterPreset.Overwatch when !(udpPacket.DestinationPort >= 26000 && udpPacket.DestinationPort <= 26600) &&
                                                          udpPacket.DestinationPort != 6250:
                        case FilterPreset.Battlefield when udpPacket.DestinationPort != 3659 &&
                                                           !(udpPacket.DestinationPort >= 14000 && udpPacket.DestinationPort <= 14016) &&
                                                           udpPacket.DestinationPort != 18000 &&
                                                           !(udpPacket.DestinationPort >= 21000 && udpPacket.DestinationPort <= 21999) &&
                                                           !(udpPacket.DestinationPort >= 22990 && udpPacket.DestinationPort <= 24000) &&
                                                           !(udpPacket.DestinationPort >= 25200 && udpPacket.DestinationPort <= 25300):
                        case FilterPreset.Halo when udpPacket.DestinationPort != 3074 &&
                                                    udpPacket.DestinationPort != 3075:
                        case FilterPreset.Destiny when udpPacket.DestinationPort != 3074 && udpPacket.DestinationPort != 3097 &&
                                                       udpPacket.DestinationPort != 3480:
                        case FilterPreset.GTAOnline when udpPacket.DestinationPort != 6672 &&
                                                         !(udpPacket.DestinationPort >= 61455 && udpPacket.DestinationPort <= 61458):
                        case FilterPreset.RDR2Online when udpPacket.DestinationPort != 6672 &&
                                                          !(udpPacket.DestinationPort >= 61455 && udpPacket.DestinationPort <= 61458):
                        case FilterPreset.GTAVConsole when udpPacket.DestinationPort != 3074 &&
                                                           udpPacket.DestinationPort != 6672 &&
                                                           !(udpPacket.DestinationPort >= 61455 && udpPacket.DestinationPort <= 61458):
                        case FilterPreset.Rust when !(udpPacket.DestinationPort >= 28015 && udpPacket.DestinationPort <= 28016) &&
                                                     udpPacket.DestinationPort != 28083:
                        case FilterPreset.ARK when !(udpPacket.DestinationPort >= 7777 && udpPacket.DestinationPort <= 7778) &&
                                                    !(udpPacket.DestinationPort >= 27015 && udpPacket.DestinationPort <= 27016):
                        case FilterPreset.DayZ when !(udpPacket.DestinationPort >= 2302 && udpPacket.DestinationPort <= 2305) &&
                                                     udpPacket.DestinationPort != 27016:
                        case FilterPreset.Minecraft when udpPacket.DestinationPort < 19132 || udpPacket.DestinationPort > 19133:
                        case FilterPreset.FIFA when udpPacket.DestinationPort != 3659 &&
                                                     !(udpPacket.DestinationPort >= 9000 && udpPacket.DestinationPort <= 9999) &&
                                                     !(udpPacket.DestinationPort >= 14000 && udpPacket.DestinationPort <= 14016):
                        case FilterPreset.NBA2K when udpPacket.DestinationPort != 3074 &&
                                                      !(udpPacket.DestinationPort >= 3478 && udpPacket.DestinationPort <= 3480) &&
                                                      !(udpPacket.DestinationPort >= 5000 && udpPacket.DestinationPort <= 5500):
                        case FilterPreset.DeadByDaylight when !(udpPacket.DestinationPort >= 27000 && udpPacket.DestinationPort <= 27200) &&
                                                               !(udpPacket.DestinationPort >= 8010 && udpPacket.DestinationPort <= 8400):
                        case FilterPreset.SeaOfThieves when udpPacket.DestinationPort != 3074 &&
                                                            !(udpPacket.DestinationPort >= 3478 && udpPacket.DestinationPort <= 3480):
                        case FilterPreset.Tekken when udpPacket.DestinationPort != 3074:
                        case FilterPreset.MortalKombat when udpPacket.DestinationPort != 3074:
                            matchedGameFilter = false;
                            break;
                        case FilterPreset.Custom:
                        {
                            var customs = Globals.Settings.CustomFilters;
                            if (customs.Count > 0)
                            {
                                var matched = false;
                                var dp = udpPacket.DestinationPort;
                                foreach (var cf in customs.ToArray())
                                {
                                    if (dp >= cf.MinPort && dp <= cf.MaxPort)
                                    {
                                        matched = true;
                                        break;
                                    }
                                }
                                matchedGameFilter = matched;
                            }
                            break;
                        }
                        case FilterPreset.None:

                            matchedGameFilter = false;
                            break;
                        default:

                            matchedGameFilter = true;
                            break;
                    }

                    break;
                }
            }


            {
                ushort dpForDiscard = protocol == ProtocolType.Udp
                    ? (udpPacket?.DestinationPort ?? 0)
                    : (tcpPacket?.DestinationPort ?? 0);
                if (ShouldDiscardPacket(protocol, dpForDiscard, udpPacket))
                {
                    LogDrop($"FilterDiscard:{protocol}:{dpForDiscard}");
                    WriteDebugLog();
                    return;
                }


                try
                {
                    ushort srcPortForUf = protocol == ProtocolType.Udp
                        ? (udpPacket?.SourcePort ?? 0)
                        : (tcpPacket?.SourcePort ?? 0);
                    byte[] payloadForUf = protocol == ProtocolType.Udp
                        ? udpPacket?.PayloadData
                        : tcpPacket?.PayloadData;
                    int pktLenForUf = payloadForUf?.Length ?? 0;
                    IPPacket ipPktForUf = protocol == ProtocolType.Udp
                        ? (udpPacket?.ParentPacket as IPPacket)
                        : (tcpPacket?.ParentPacket as IPPacket);
                    IPAddress srcForUf = ipPktForUf?.SourceAddress;
                    IPAddress dstForUf = ipPktForUf?.DestinationAddress;

                    var (ufMatched, ufAction) = UserFilterMatch(
                        protocol, srcPortForUf, dpForDiscard, pktLenForUf,
                        payloadForUf, srcForUf, dstForUf);

                    if (ufMatched)
                    {
                        if (ufAction == FilterAction.Discard)
                        {
                            LogDrop($"UserFilterDiscard:{protocol}:{dpForDiscard}");
                            WriteDebugLog();
                            return;
                        }

                        matchedGameFilter = true;
                    }
                }
                catch {  }
            }

            var status = true;
            switch (protocol)
            {
                case ProtocolType.Tcp:
                    ipPacket = (IPPacket) tcpPacket.ParentPacket;
                    if (!ValidateIP(ipPacket.DestinationAddress))
                    {
                        LogDrop($"TcpValidateIP:{ipPacket.DestinationAddress}");
                        status = false;
                        WriteDebugLog();
                        return;
                    }

                    destPort = tcpPacket.DestinationPort;
                    destinationAddress = ipPacket.DestinationAddress;
                    if (blacklistedPorts.Contains(destPort)) { LogDrop($"TcpBlacklistedPort:{destPort}"); WriteDebugLog(); return; }
                    if (Globals.Settings.PacketAnalyser)
                        analyserData.TryAdd(ipPacket.DestinationAddress, packet);
                    break;

                case ProtocolType.Udp:
                    ipPacket = (IPPacket) udpPacket.ParentPacket;
                    if (!ValidateIP(ipPacket.DestinationAddress))
                    {
                        LogDrop($"UdpValidateIP:{ipPacket.DestinationAddress}");
                        status = false;
                        WriteDebugLog();
                        return;
                    }

                    destPort = udpPacket.DestinationPort;
                    destinationAddress = ipPacket.DestinationAddress;
                    if (blacklistedPorts.Contains(destPort)) { LogDrop($"UdpBlacklistedPort:{destPort}"); WriteDebugLog(); return; }
                    if (Globals.Settings.PacketAnalyser)
                        analyserData.TryAdd(ipPacket.DestinationAddress, packet);
                    break;

                default:
                    LogDrop($"DefaultProtocol:{protocol}");
                    WriteDebugLog();
                    return;
            }


            if (Globals.Settings.Ports.Count > 0 && destPort > 0)
            {
                var portInList = Globals.Settings.Ports.Contains((ushort)destPort);
                if (Globals.Settings.PortsInverse)
                {
                    if (!portInList) { LogDrop($"PortWhitelist:{destPort}"); WriteDebugLog(); return; }
                }
                else
                {
                    if (portInList) { LogDrop($"PortBlacklist:{destPort}"); WriteDebugLog(); return; }
                }
            }


            var deviceIps = Globals.Settings.DeviceFilterIps;
            if (deviceIps != null && deviceIps.Count > 0 && ipPacket != null)
            {
                var srcStr = ipPacket.SourceAddress?.ToString() ?? "";
                var dstStr = ipPacket.DestinationAddress?.ToString() ?? "";
                var allowed = false;
                foreach (var ip in deviceIps)
                {
                    if (string.IsNullOrWhiteSpace(ip)) continue;
                    if (srcStr == ip || dstStr == ip) { allowed = true; break; }
                }
                if (!allowed) { LogDrop($"DeviceFilter:src={srcStr},dst={dstStr}"); WriteDebugLog(); return; }
            }

            if (status)
            {
                Interlocked.Increment(ref _totalAdded);
                var found = false;
                var label = string.Empty;
                foreach (var item in Globals.Settings.Labels.Where(item =>
                             item.IpAddress == destinationAddress.ToString()))
                {
                    found = true;
                    label = item.Name;
                }

                if (found)
                    await Dispatcher.InvokeAsync(() =>
                    {
                        AddToSource(new CaptureGrid
                        {
                            Label = label, Flag = flagUri, IpAddress = destinationAddress, Port = (ushort) destPort,
                            Country = string.Empty, State = string.Empty, City = string.Empty,
                            Isp = string.Empty, DDoSProtected = PackIconKind.Loading,
                            Protocol = protocol.ToString().ToUpper(),
                            Spoofed = isSpoofed ? PackIconKind.SkullCrossbonesOutline : PackIconKind.None
                        }, matchedGameFilter);
                    });
                else
                    await Dispatcher.InvokeAsync(() =>
                    {
                        AddToSource(new CaptureGrid
                        {
                            Flag = flagUri, IpAddress = destinationAddress, Port = (ushort) destPort,
                            Country = string.Empty,
                            State = string.Empty, City = string.Empty, Isp = string.Empty,
                            DDoSProtected = PackIconKind.Loading, Protocol = protocol.ToString().ToUpper(),
                            Spoofed = isSpoofed ? PackIconKind.SkullCrossbonesOutline : PackIconKind.None
                        }, matchedGameFilter);
                    });
            }
            WriteDebugLog();
        }
        catch (Exception error)
        {
            LogDrop($"EXCEPTION:{error.GetType().Name}:{error.Message}");
            WriteDebugLog();
            await error.AutoDumpExceptionAsync();
        }
    }

    private async void RefreshAdaptersEvent(object sender, ExecutedRoutedEventArgs e)
    {
        try
        {
            if (e.OriginalSource is System.Windows.Controls.Button btn)
                btn.IsEnabled = false;
            await Adapter.InitAdapters();
            InitAdapters();
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
            ShowNotification(NotificationType.Error, "Failed to refresh adapters.");
        }
        finally
        {
            if (e.OriginalSource is System.Windows.Controls.Button btn2)
                btn2.IsEnabled = true;
        }
    }

    private void RemoveAtMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem == null || MainDataGrid.SelectedItem is not CaptureGrid dgObj) return;


        if (activeTab == 1)
        {
            var idx = -1;
            for (int i = 0; i < gamesDataSource.Count; i++)
            {
                if (gamesDataSource[i].IpAddress?.Equals(dgObj.IpAddress) == true)
                { idx = i; break; }
            }
            if (idx >= 0) gamesDataSource.RemoveAt(idx);
        }
        else
        {
            var idx = -1;
            for (int i = 0; i < dataSource.Count; i++)
            {
                if (dataSource[i].IpAddress?.Equals(dgObj.IpAddress) == true)
                { idx = i; break; }
            }
            if (idx >= 0) dataSource.RemoveAt(idx);
        }

        analyserData.TryRemove(dgObj.IpAddress, out _);
        UpdateTabBadges();
        UpdateStatusBar();
        ShowNotification(NotificationType.Info, "Removed the selected item.");
    }


    private async void ResetTitle()
    {
        try
        {
            await Dispatcher.InvokeAsync(() =>
            {
                WindowTitleText.Text =
                    $"RhinoSniff v{Assembly.GetExecutingAssembly().GetRhinoSniffVersion()} - Idle";
            });
        }
        catch (Exception)
        {
        }
    }


    private async void SetTitle(string title)
    {
        await Dispatcher.InvokeAsync(() =>
        {
            WindowTitleText.Text =
                $"RhinoSniff v{Assembly.GetExecutingAssembly().GetRhinoSniffVersion()} - {title}";
        });
    }

    private async void ShowNotification(NotificationType type, string message)
    {
        await Dispatcher.InvokeAsync(async () =>
        {
            var openNotificationAnimation = FindResource("OpenNotif") as BeginStoryboard;
            var closeNotificationAnimation = FindResource("CloseNotif") as BeginStoryboard;
            if (isNotificationOpen)
            {
                closeNotificationAnimation?.Storyboard.Begin();
                isNotificationQueued = true;
            }

            isNotificationOpen = true;
            NotificationGrid.Visibility = Visibility.Visible;
            switch (type)
            {
                case NotificationType.Info:
                    NotificationIcon.Kind = PackIconKind.InfoCircleOutline;
                    NotificationTitle.Content = "Notice";
                    NotificationDescription.Text = message;
                    break;

                case NotificationType.Alert:
                    NotificationIcon.Kind = PackIconKind.WarningOutline;
                    NotificationTitle.Content = "Alert";
                    NotificationDescription.Text = message;
                    break;

                case NotificationType.Error:
                    NotificationIcon.Kind = PackIconKind.ErrorOutline;
                    NotificationTitle.Content = "Error";
                    NotificationDescription.Text = message;
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(type), type, null);
            }

            openNotificationAnimation?.Storyboard.Begin();
            if (!isNotificationQueued)
            {
                await Task.Delay(3000);
                isNotificationOpen = false;
                closeNotificationAnimation?.Storyboard.Begin();
            }

            isNotificationQueued = false;
        });
    }

    private async void Shutdown()
    {
        try
        {
            if (device != null)
            {
                await Dispatcher.InvokeAsync(() =>
                {
                    IsSniffing = false;
                    try { if (StatsLiveDot != null) StatsLiveDot.Visibility = System.Windows.Visibility.Collapsed; } catch { }
                    trafficUpdateTimer.Stop();
                    SettingsButton.IsEnabled = true;
                    ArpButton.IsEnabled = true;
                    SniffText.Text = "SNIFF";
                    SniffIcon.Kind = PackIconKind.Play;
                    SniffButton.SetResourceReference(System.Windows.Controls.Control.BackgroundProperty, "AccentTealDark");
                    NetworkAdapterComboBox.IsEnabled = true;
                    ipAddresses = null;
                    UpdateCaptureHeaderState(false);
                });
                if (isPoisoning)
                {
                    arpThreadStop = true;
                    if (arpThread != null && arpThread.IsAlive)
                        arpThread.Join(2000);
                    isPoisoning = false;
                }


                await Dispatcher.InvokeAsync(() =>
                {
                    if (ArpToggleButton.Visibility == Visibility.Visible)
                    {
                        ArpToggleText.Text = "START ARP";
                        ArpToggleIcon.Kind = PackIconKind.Play;
                        ArpToggleButton.SetResourceReference(System.Windows.Controls.Control.BackgroundProperty, "ToolbarBtnIdleBg");
                    }
                });

                ResetTitle();
                if (Globals.Settings.DiscordStatus)
                {
                    try
                    {
                        var rpc = Globals.Container.GetInstance<IDiscordPresenceService>();
                        rpc.UpdateDetails("Ready to capture");
                        rpc.UpdateState(string.Empty);
                    }
                    catch (Exception)
                    {

                    }
                }
                device.StopCapture();
                device.Close();
                device.OnPacketArrival -= arrivalEventHandler;
                device.OnCaptureStopped -= captureStoppedEventHandler;
                device = null;
                backgroundThreadStop = true;
                backgroundThread.Join();
                await Dispatcher.InvokeAsync(() => { SniffButton.IsEnabled = true; });
            }
            else
            {
                ShowNotification(NotificationType.Error, "Adapter is null");
            }
        }
        catch (Exception e)
        {
            await e.AutoDumpExceptionAsync();
            Globals.Container.GetInstance<IThemeUtils>().MsgBox(new MsgBox
            {
                Icon = MsgBox.MsgBoxIcon.Error, Button = MsgBox.MsgBoxBtn.Ok,
                Message = $"{Properties.Resources.GENERIC_EXCEPTION}\n\nWhat happened: {e.Message}"
            });
            Application.Current.Shutdown();
        }
    }

    [Obfuscation(Feature = "virtualization", Exclude = false)]
    private async void StartCapture()
    {
        try
        {
            device = GetCurrentCaptureDevice();
            if (device == null)
            {
                ShowNotification(NotificationType.Error, "Could not find the selected network adapter.");
                SniffButton.IsEnabled = true;
                return;
            }
            IsSniffing = true;
            try { if (StatsLiveDot != null) StatsLiveDot.Visibility = System.Windows.Visibility.Visible; } catch { }
            packetCount = 0;
            Dispatcher.Invoke(() => { dataSource.Clear(); gamesDataSource.Clear(); partyDataSource.Clear(); });

            packetStrings = new Queue<PacketWrapper>();
            lastStatisticsOutput = DateTime.Now;
            backgroundThreadStop = false;
            arpThreadStop = false;
            backgroundThread = new Thread(BackgroundThread)
            {
                Name = "RhinoSniff-Capture-Thread",
                Priority = ThreadPriority.AboveNormal,
                IsBackground = true
            };
            backgroundThread.Start();
            blacklistedAddresses = new List<IPAddress>();
            analyserData = new ConcurrentDictionary<IPAddress, Packet>();


            lock (pcapLock) { pcapBuffer.Clear(); }
            Interlocked.Exchange(ref bandwidthPacketCount, 0);
            bandwidthLastReset = DateTime.UtcNow;
            trafficCounters.Clear();
            trafficUpdateTimer.Start();
            arrivalEventHandler = Device_OnPacketArrival;
            device.OnPacketArrival += arrivalEventHandler;
            captureStoppedEventHandler = Device_OnCaptureStopped;
            device.OnCaptureStopped += captureStoppedEventHandler;

            if (!arpOpenedDevice)
                OpenDeviceTunnelAware(device);
            else
                arpOpenedDevice = false;


            try
            {
                if (device is SharpPcap.LibPcap.LibPcapLiveDevice live)
                {
                    var kb = Globals.Settings.CaptureBufferSizeKb;
                    if (kb < 64) kb = 64;
                    if (kb > 16384) kb = 16384;
                    live.KernelBufferSize = (uint)(kb * 1024);
                }
            }
            catch (Exception bufEx) { _ = bufEx.AutoDumpExceptionAsync(); }

            captureStatistics = device.Statistics;
            UpdateCaptureStatistics();
            if (isPoisoning)
            {
                var hasMulti = arpDevices.Targets != null && arpDevices.Targets.Count > 0;
                var hasLegacy = arpDevices.TargetLocalAddress != null && arpDevices.TargetPhysicalAddress != null;
                if (arpDevices.SourceLocalAddress == null || arpDevices.SourcePhysicalAddress == null ||
                    (!hasMulti && !hasLegacy))
                {
                    ShowNotification(NotificationType.Error,
                        "ARP: You need to select a source device and at least one target!");
                    return;
                }


                if (arpThread == null || !arpThread.IsAlive)
                {
                    arpThreadStop = false;
                    arpThread = new Thread(ArpThread)
                    {
                        Name = "RhinoSniff-ARP-Thread",
                        IsBackground = true,
                        Priority = ThreadPriority.BelowNormal
                    };
                    arpThread.Start();
                }
            }

            device.StartCapture();
            NetworkAdapterComboBox.IsEnabled = false;

            if (Globals.Settings.DiscordStatus)
            {
                var rpc = Globals.Container.GetInstance<IDiscordPresenceService>();
                rpc.Initialize();
                rpc.UpdateDetails("Capturing");
                var connCount = dataSource.Count;
                rpc.UpdateState(connCount == 0 ? "" : connCount == 1 ? "1 connection found" : $"{connCount:N0} connections found");
            }
            SniffText.Text = "STOP";
            SniffIcon.Kind = PackIconKind.Stop;
            SniffButton.SetResourceReference(System.Windows.Controls.Control.BackgroundProperty, "StatusDanger");
            SniffButton.IsEnabled = true;
            UpdateCaptureHeaderState(true);
        }
        catch (Exception e)
        {
            await e.AutoDumpExceptionAsync();
            Globals.Container.GetInstance<IThemeUtils>().MsgBox(new MsgBox
            {
                Icon = MsgBox.MsgBoxIcon.Error, Button = MsgBox.MsgBoxBtn.Ok,
                Message = $"{Properties.Resources.CAPTURE_EXCEPTION}\n\nWhat happened: {e.Message}"
            });
            Environment.Exit(1);
        }
    }

    private void Dimmer_MouseDown(object sender, MouseButtonEventArgs e)
    {

        if (settingsView)
        {
            var cmd = HideSideView;
            if (cmd.CanExecute(null, this))
                cmd.Execute(null, this);
        }
    }

    private void ToolsButton_Click(object sender, RoutedEventArgs e)
    {
        ToggleSubItems(ToolsSubItems, ToolsChevron);
    }

    private void FilterButton_Click(object sender, RoutedEventArgs e)
    {
        ToggleSubItems(FilterSubItems, FilterChevron);
    }

    private void NavStub_Click(object sender, RoutedEventArgs e)
    {


        var label = (sender as FrameworkElement)?.Tag?.ToString() ?? "Coming soon";
        ShowNotification(NotificationType.Info, $"{label} — not yet implemented.");
    }

    private void SidebarCollapseButton_Click(object sender, RoutedEventArgs e)
    {
        var newState = !Globals.Settings.SidebarCollapsed;
        Globals.Settings.SidebarCollapsed = newState;
        ApplySidebarCollapsed(newState);
        _ = Globals.Container.GetInstance<IServerSettings>().UpdateSettingsAsync();
    }

    private void ToggleSubItems(StackPanel panel, MaterialDesignThemes.Wpf.PackIcon chevron)
    {
        if (panel == null) return;

        if (Globals.Settings.SidebarCollapsed) return;

        var expanded = panel.Visibility == Visibility.Visible;
        panel.Visibility = expanded ? Visibility.Collapsed : Visibility.Visible;
        if (chevron != null)
            chevron.Kind = expanded
                ? MaterialDesignThemes.Wpf.PackIconKind.ChevronDown
                : MaterialDesignThemes.Wpf.PackIconKind.ChevronUp;
    }


    private void ApplySidebarCollapsed(bool collapsed)
    {
        try
        {
            SidebarColumn.Width = new GridLength(collapsed ? 56 : 180);


            if (SidebarBrandPanel != null)
                SidebarBrandPanel.Visibility = collapsed ? Visibility.Collapsed : Visibility.Visible;


            if (SidebarCollapseIcon != null)
                SidebarCollapseIcon.Kind = collapsed
                    ? MaterialDesignThemes.Wpf.PackIconKind.ChevronRight
                    : MaterialDesignThemes.Wpf.PackIconKind.ChevronLeft;


            var labelVis = collapsed ? Visibility.Collapsed : Visibility.Visible;
            if (NavNetworkLabel != null) NavNetworkLabel.Visibility = labelVis;
            if (NavFilterLabel != null) NavFilterLabel.Visibility = labelVis;
            if (NavArpLabel != null) NavArpLabel.Visibility = labelVis;
            if (NavTcLabel != null) NavTcLabel.Visibility = labelVis;
            if (NavHotspotLabel != null) NavHotspotLabel.Visibility = labelVis;
            if (NavToolsLabel != null) NavToolsLabel.Visibility = labelVis;
            if (NavIpStorageLabel != null) NavIpStorageLabel.Visibility = labelVis;
            if (NavFaqLabel != null) NavFaqLabel.Visibility = labelVis;
            if (NavSettingsLabel != null) NavSettingsLabel.Visibility = labelVis;
            if (SniffText != null) SniffText.Visibility = labelVis;
            if (ArpToggleText != null) ArpToggleText.Visibility = labelVis;


            if (FilterChevron != null) FilterChevron.Visibility = labelVis;
            if (ToolsChevron != null) ToolsChevron.Visibility = labelVis;


            if (collapsed)
            {
                if (FilterSubItems != null) FilterSubItems.Visibility = Visibility.Collapsed;
                if (ToolsSubItems != null) ToolsSubItems.Visibility = Visibility.Collapsed;
                if (FilterChevron != null) FilterChevron.Kind = MaterialDesignThemes.Wpf.PackIconKind.ChevronDown;
                if (ToolsChevron != null) ToolsChevron.Kind = MaterialDesignThemes.Wpf.PackIconKind.ChevronDown;
            }


            if (NetworkAdapterComboBox != null)
                NetworkAdapterComboBox.Visibility = labelVis;
            if (SidebarAdapterText != null)
                SidebarAdapterText.Visibility = labelVis;
        }
        catch
        {

        }
    }

    private void Storyboard_Completed(object sender, EventArgs e)
    {
        Dimmer.Visibility = Visibility.Hidden;

        if (!settingsView) return;

        var hideSettings = FindResource("CloseSettings") as BeginStoryboard;
        hideSettings?.Storyboard.Begin();
        TogglePanel();
        settingsView = false;
    }

    private void Storyboard_Completed_1(object sender, EventArgs e)
    {
        Canvas.Visibility = Visibility.Hidden;
        MaxBottom.IsEnabled = true;
    }

    private void Storyboard_Completed_2(object sender, EventArgs e)
    {
        closeStoryBoardCompleted = true;
        try
        {
            Globals.Container.GetInstance<IDiscordPresenceService>().DeInitialize();
        }
        catch (Exception)
        {
            return;
        }

        Application.Current.Shutdown();
    }

    private void Storyboard_Completed_3(object sender, EventArgs e)
    {
        MaxBottom.IsEnabled = true;
    }

    private void Storyboard_Completed_4(object sender, EventArgs e)
    {
        NotificationGrid.Visibility = Visibility.Hidden;
    }

    private void TcpProbeMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        if (MainDataGrid.SelectedItem is not CaptureGrid dgObj) return;

        TogglePanel(true);
        ChangeSideView(new Probe(dgObj.IpAddress, dgObj.Port), "TCP Probe");
        MaxBottom.IsEnabled = false;
        Dimmer.Visibility = Visibility.Visible;
        var dimScreen = FindResource("Dim") as BeginStoryboard;
        dimScreen?.Storyboard.Begin();
        var showSettings = FindResource("OpenSettings") as BeginStoryboard;
        showSettings?.Storyboard.Begin();
        settingsView = true;
    }

    [Obfuscation(Feature = "virtualization", Exclude = false)]
    private async void ToggleCaptureEvent(object sender, ExecutedRoutedEventArgs e)
    {
        try
        {
            SniffButton.IsEnabled = false;
            if (IsSniffing)
            {
                await Task.Run(Shutdown).ConfigureAwait(true);
                return;
            }

            if (NetworkAdapterComboBox.SelectedItem != null)
            {
                dataSource.Clear();
                gamesDataSource.Clear();
                ipAddresses = new List<IPAddress>();


                Interlocked.Exchange(ref totalPacketsSeen, 0);
                Interlocked.Exchange(ref totalBytesSeen, 0);
                Interlocked.Exchange(ref tcpCount, 0);
                Interlocked.Exchange(ref udpCount, 0);
                UpdateStatsBar();
                UpdateTabBadges();

                TogglePanel();
                StartCapture();
            }
            else
            {
                ShowNotification(NotificationType.Info, "Please select a network adapter first.");
                SniffButton.IsEnabled = true;
            }
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
            SniffButton.IsEnabled = true;
        }
    }

    private async void TogglePanel(bool sideView = false)
    {
        if (sideView)
        {
            await Dispatcher.InvokeAsync(() =>
            {
                if (!isControlPanelOpen) return;
                isControlPanelOpen = false;
            });
            return;
        }

        await Dispatcher.InvokeAsync(() =>
        {
            if (isControlPanelOpen)
            {
                isControlPanelOpen = false;
            }
            else
            {
                isControlPanelOpen = true;
            }
        });
    }

    private async void TogglePanelEvent(object sender, ExecutedRoutedEventArgs e)
    {
        try
        {
            TogglePanel();
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
        }
    }

    private async void UpdateCaptureStatistics()
    {
        try
        {
            var sniffing = false;
            await Dispatcher.InvokeAsync(() => { sniffing = IsSniffing; });
            if (!sniffing)
            {
                if (!authTask.IsEnabled)
                {
                    await Globals.Container.GetInstance<IErrorLogging>()
                        .WriteToLogAsync("Authentication thread is dead!", LogLevel.FATAL);
                    await Globals.Container.GetInstance<IErrorLogging>()
                        .WriteToLogAsync("Restarting authentication thread...", LogLevel.WARNING);
                    authTask.Start();
                }

                SetTitle("Idle");
                if (!Globals.Settings.DiscordStatus) return;

                Globals.Container.GetInstance<IDiscordPresenceService>().UpdateDetails("Ready to capture");

                return;
            }

            if (Globals.Settings.DiscordStatus)
            {
                var connCount = dataSource.Count;
                var stateText = connCount == 1
                    ? "1 connection found"
                    : $"{connCount:N0} connections found";
                Globals.Container.GetInstance<IDiscordPresenceService>().UpdateState(stateText);
            }

            SetTitle(
                $"Capturing - Received {captureStatistics.ReceivedPackets} Dropped: {captureStatistics.DroppedPackets} | {GetPacketsPerSecond()} pps");


            await Dispatcher.InvokeAsync(UpdateStatsBar);
        }
        catch (Exception e)
        {
            await e.AutoDumpExceptionAsync();
        }
    }

    private int GetPacketsPerSecond()
    {
        var now = DateTime.UtcNow;
        var elapsed = (now - bandwidthLastReset).TotalSeconds;
        if (elapsed < 1.0) return 0;
        var pps = (int)(bandwidthPacketCount / elapsed);
        Interlocked.Exchange(ref bandwidthPacketCount, 0);
        bandwidthLastReset = now;
        return pps;
    }


    private void TrafficUpdateTimer_Tick(object sender, EventArgs e)
    {
        try
        {
            UpdateTrafficForList(dataSource);
            UpdateTrafficForList(gamesDataSource);
            UpdateTrafficForList(partyDataSource);


            if (Globals.Settings.AutoRemoveInactive)
            {
                var now = DateTime.Now;
                var threshold = TimeSpan.FromSeconds(60);
                for (int i = dataSource.Count - 1; i >= 0; i--)
                {
                    if (now - dataSource[i].LastSeenTime > threshold)
                    {
                        var ip = dataSource[i].IpAddress;
                        dataSource.RemoveAt(i);
                        ipAddresses?.Remove(ip);

                        for (int j = gamesDataSource.Count - 1; j >= 0; j--)
                        {
                            if (gamesDataSource[j].IpAddress?.Equals(ip) == true)
                            { gamesDataSource.RemoveAt(j); break; }
                        }
                    }
                }
            }
        }
        catch (Exception)
        {

        }
    }

    private void UpdateTrafficForList(NotifyBindingList<CaptureGrid> list)
    {
        var now = DateTime.Now;


        long maxPkts = 1;
        for (var i = 0; i < list.Count; i++)
        {
            var key = list[i].IpAddress?.ToString();
            if (string.IsNullOrEmpty(key)) continue;
            if (trafficCounters.TryGetValue(key, out var c) && c.TotalPackets > maxPkts)
                maxPkts = c.TotalPackets;
        }

        for (var i = 0; i < list.Count; i++)
        {
            var row = list[i];
            var key = row.IpAddress?.ToString();
            if (string.IsNullOrEmpty(key)) continue;

            if (trafficCounters.TryGetValue(key, out var counter))
            {
                var newUp = TrafficCounter.FormatBytes(counter.UploadBytes);
                var newDown = TrafficCounter.FormatBytes(counter.DownloadBytes);
                var newPkts = counter.TotalPackets.ToString("N0");

                if (row.Upload != newUp || row.Download != newDown || row.Packets != newPkts)
                {
                    row.Upload = newUp;
                    row.Download = newDown;
                    row.Packets = newPkts;
                    row.LastSeenTime = now;
                }


                var ratio = maxPkts <= 0 ? 0 : (double)counter.TotalPackets / maxPkts;
                var target = Math.Max(2.0, Math.Round(ratio * 40.0, 1));
                if (Math.Abs(row.PacketsBarWidth - target) > 0.5)
                    row.PacketsBarWidth = target;
            }


            var elapsed = now - row.LastSeenTime;
            var newText = elapsed.TotalSeconds < 3 ? "now"
                : elapsed.TotalSeconds < 60 ? $"{(int)elapsed.TotalSeconds}s"
                : elapsed.TotalMinutes < 60 ? $"{(int)elapsed.TotalMinutes}m"
                : $"{(int)elapsed.TotalHours}h";
            if (row.LastSeenText != newText)
                row.LastSeenText = newText;


        }
    }


    private void UpdateCaptureHeaderState(bool capturing)
    {
        try
        {
            if (CaptureStatusPill != null)
                CaptureStatusPill.SetResourceReference(Border.BackgroundProperty,
                    capturing ? "PillCapturingBg" : "PillStoppedBg");
            if (CaptureStatusDot != null)
                CaptureStatusDot.SetResourceReference(System.Windows.Shapes.Shape.FillProperty,
                    capturing ? "PillCapturingText" : "PillStoppedText");
            if (CaptureStatusText != null)
            {
                CaptureStatusText.Text = capturing ? "CAPTURING" : "STOPPED";
                CaptureStatusText.SetResourceReference(TextBlock.ForegroundProperty,
                    capturing ? "PillCapturingText" : "PillStoppedText");
            }
            if (HeaderSniffText != null)
                HeaderSniffText.Text = capturing ? "Stop Sniff" : "Start Sniff";
            if (HeaderSniffIcon != null)
                HeaderSniffIcon.Kind = capturing
                    ? MaterialDesignThemes.Wpf.PackIconKind.Stop
                    : MaterialDesignThemes.Wpf.PackIconKind.Play;
        }
        catch { }
    }

    private async void ExportPcapMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        try
        {
            List<RawCapture> snapshot;
            lock (pcapLock)
            {
                snapshot = new List<RawCapture>(pcapBuffer);
            }

            if (snapshot.Count == 0)
            {
                ShowNotification(NotificationType.Info, "No packets captured yet.");
                return;
            }

            SaveFileDialog dialog = new()
            {
                Title = "Export capture as PCAP...",
                Filter = "PCAP file (*.pcap) | *.pcap",
                CheckPathExists = true,
                InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)
            };
            if (dialog.ShowDialog() == true)
            {
                await Task.Run(() =>
                {
                    var writer = new CaptureFileWriterDevice(dialog.FileName);
                    try
                    {
                        writer.Open();
                        foreach (var raw in snapshot)
                        {
                            writer.Write(raw);
                        }
                    }
                    finally
                    {
                        writer.Close();
                    }
                });
                ShowNotification(NotificationType.Info, $"Exported {snapshot.Count} packets to PCAP");
            }
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
            ShowNotification(NotificationType.Error, "Failed to export PCAP file.");
        }
    }

    private async void WhoisAllMenuItemEvent(object sender, ExecutedRoutedEventArgs e)
    {
        try
        {
            if (dataSource.Count == 0)
            {
                ShowNotification(NotificationType.Info, "No connections to export.");
                return;
            }

            SaveFileDialog dialog = new()
            {
                Title = "Export WHOIS data...",
                Filter = "Text document (*.txt) | *.txt",
                CheckPathExists = true,
                InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments)
            };
            if (dialog.ShowDialog() == true)
            {
                var lines = new List<string>();
                lines.Add($"RhinoSniff WHOIS Export - {DateTime.UtcNow} UTC");
                lines.Add($"Total connections: {dataSource.Count}");
                lines.Add(new string('=', 80));
                lines.Add("");

                foreach (var item in dataSource)
                {
                    lines.Add($"IP: {item.IpAddress}");
                    lines.Add($"  Port: {item.Port} ({item.Protocol})");
                    lines.Add($"  Country: {item.Country}");
                    lines.Add($"  State: {item.State}");
                    lines.Add($"  City: {item.City}");
                    lines.Add($"  ISP: {item.Isp}");
                    lines.Add($"  Label: {item.Label}");
                    lines.Add($"  Last Seen: {item.LastSeenText}");
                    lines.Add($"  Packet Type: {item.PacketType}");
                    lines.Add($"  Upload: {item.Upload}");
                    lines.Add($"  Download: {item.Download}");
                    lines.Add($"  Packets: {item.Packets}");
                    lines.Add($"  DDoS Protected: {(item.DDoSProtected == PackIconKind.LockOutline ? "Yes" : "No")}");
                    lines.Add("");
                }

                await File.WriteAllLinesAsync(dialog.FileName, lines);
                ShowNotification(NotificationType.Info, $"Exported WHOIS data for {dataSource.Count} connections");
            }
        }
        catch (Exception ex)
        {
            await ex.AutoDumpExceptionAsync();
            ShowNotification(NotificationType.Error, "Failed to export WHOIS data.");
        }
    }

    private static System.Windows.Media.Color SafeParseColor(string hex)
    {
        try
        {
            if (!string.IsNullOrEmpty(hex) && hex.StartsWith("#"))
                return (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString(hex);
        }
        catch { }
        return (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString("#00897B");
    }

    private static SolidColorBrush SafeParseColorName(string name)
    {
        try
        {
            if (!string.IsNullOrEmpty(name))
                return new SolidColorBrush(
                    (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString(name));
        }
        catch { }
        return new SolidColorBrush(System.Windows.Media.Color.FromRgb(0, 137, 123));
    }

    private bool ValidateIP(IPAddress ipAddr)
    {
        try
        {
            if (ipAddr == null) return false;

            if (ipAddr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {

                if (IPAddress.IsLoopback(ipAddr)) return false;
                if (ipAddr.IsIPv6LinkLocal) return false;
                if (ipAddr.IsIPv6SiteLocal) return false;
                if (ipAddr.IsIPv6Multicast) return false;
                var bytes = ipAddr.GetAddressBytes();
                if (bytes[0] == 0xFC || bytes[0] == 0xFD) return false;
                if (bytes.All(b => b == 0)) return false;

                if (blacklistedAddresses == null || blacklistedAddresses.Count == 0) return true;
                return !blacklistedAddresses.Contains(ipAddr);
            }


            var b4 = ipAddr.GetAddressBytes();
            if (b4.Length != 4) return false;

            if (b4[0] == 10) return false;
            if (b4[0] == 172 && b4[1] >= 16 && b4[1] <= 31) return false;
            if (b4[0] == 192 && b4[1] == 168) return false;
            if (b4[0] == 127) return false;
            if (b4[0] == 0) return false;
            if (b4[0] == 169 && b4[1] == 254) return false;
            if (b4[0] == 255 && b4[1] == 255 && b4[2] == 255 && b4[3] == 255) return false;
            if (b4[0] >= 224 && b4[0] <= 239) return false;

            if (blacklistedAddresses == null || blacklistedAddresses.Count == 0) return true;
            return !blacklistedAddresses.Contains(ipAddr);
        }
        catch (Exception)
        {
            return false;
        }
    }

    private void Window_Activated(object sender, EventArgs e)
    {
        try
        {
            Border.BorderBrush = Globals.Settings.ColorType switch
            {
                ColorType.Custom => new SolidColorBrush(
                    SafeParseColor(Globals.Settings.HexColor)),
                ColorType.Accent => new SolidColorBrush(SystemParameters.WindowGlassColor),
                ColorType.Default => new SolidColorBrush(Color.FromRgb(0, 137, 123)),
                _ => SafeParseColorName(Globals.Settings.ColorType.ToString())
            };
        }
        catch (Exception ex)
        {
            _ = ex.AutoDumpExceptionAsync();
        }
    }

    private async void Window_Closing(object sender, CancelEventArgs e)
    {
        if (closeStoryBoardCompleted) return;


        if (isPoisoning)
        {
            try { StopArpPoisoning(); } catch { }
        }


        try
        {
            if (TrafficControlHost?.Content is RhinoSniff.Views.TrafficControl tcView && tcView.IsRunning)
                tcView.ForceStop();
        }
        catch { }

        if (IsSniffing)
        {
            if (Globals.Container.GetInstance<IThemeUtils>().MsgBox(new MsgBox
                {
                    Icon = MsgBox.MsgBoxIcon.Question, Button = MsgBox.MsgBoxBtn.YesNo,
                    Message = Properties.Resources.CAPTURE_ACTIVE_EXIT
                }) == MsgBox.MsgBoxResult.No)
            {
                e.Cancel = true;
                CloseButton.IsEnabled = true;
                return;
            }

            await Task.Run(Shutdown).ConfigureAwait(true);
        }

        var sb = FindResource("CloseAnim") as BeginStoryboard;
        sb?.Storyboard.Begin();
        e.Cancel = true;
    }

    private void Window_Deactivated(object sender, EventArgs e)
    {
        Border.BorderBrush = new SolidColorBrush(Color.FromRgb(64, 64, 64));
    }


    private RhinoSniff.Classes.GlobalHotkeyManager _hotkeys;


    public RhinoSniff.Classes.GlobalHotkeyManager Hotkeys => _hotkeys;


    public void NotifyPublic(NotificationType type, string message)
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.BeginInvoke(new Action(() => NotifyPublic(type, message))); return; }
        try { ShowNotification(type, message); } catch {  }
    }


    public bool PublicLoadBackground(string path)
    {
        if (!Dispatcher.CheckAccess()) return (bool)Dispatcher.Invoke(new Func<bool>(() => PublicLoadBackground(path)));
        try { return LoadBackground(path); } catch { return false; }
    }


    public void PublicClearBackground()
    {
        if (!Dispatcher.CheckAccess()) { Dispatcher.Invoke(new Action(PublicClearBackground)); return; }
        try { ClearBackground(); } catch { }
    }


    public void FireHotkeyAction(HotkeyAction action)
    {
        try
        {
            switch (action)
            {
                case HotkeyAction.ToggleCapture:
                    if (ToggleCapture.CanExecute(null, this))
                        ToggleCapture.Execute(null, this);
                    break;
                case HotkeyAction.ClearCapture:
                    if (ClearAllCommand.CanExecute(null, this))
                        ClearAllCommand.Execute(null, this);
                    break;
                case HotkeyAction.SwitchTrafficView:
                    try
                    {
                        if (AllTrafficTab != null && FilteredTrafficTab != null)
                        {
                            var nowAll = !(AllTrafficTab.IsChecked ?? false);
                            AllTrafficTab.IsChecked = nowAll;
                            FilteredTrafficTab.IsChecked = !nowAll;
                            if (nowAll) AllTrafficTab_Click(this, new RoutedEventArgs());
                            else FilteredTrafficTab_Click(this, new RoutedEventArgs());
                        }
                    } catch { }
                    break;
                case HotkeyAction.ToggleArp:
                    try { ArpToggleButton_Click(this, new RoutedEventArgs()); } catch { }
                    break;
                case HotkeyAction.GoToNetworkMonitor: ShowNetworkMonitor(); break;
                case HotkeyAction.GoToPacketFilters: ShowPacketFilters(); break;
                case HotkeyAction.GoToArp:

                    try { NavArp_Click(this, new RoutedEventArgs()); } catch { ShowArp(); }
                    break;
                case HotkeyAction.GoToSettings:
                    ShowSettings();
                    break;
                case HotkeyAction.QuickExportCsv:


                    try { ExportMenuItemEvent(this, null); } catch { }
                    break;
            }
        }
        catch (Exception e)
        {
            _ = e.AutoDumpExceptionAsync();
        }
    }

    private void MainWindow_Loaded_Phase5(object sender, RoutedEventArgs e)
    {


        try
        {
            var failures = _hotkeys?.ApplyFromSettings();
            if (failures != null && failures.Count > 0)
            {
                var msg = $"{failures.Count} hotkey binding(s) couldn't be registered (conflict or invalid). Open Hotkeys to reassign.";
                NotifyPublic(NotificationType.Alert, msg);
            }
        }
        catch (Exception ex) { _ = ex.AutoDumpExceptionAsync(); }
    }

    private void MainWindow_Closed_Phase5(object sender, EventArgs e)
    {
        try { _hotkeys?.Dispose(); } catch { }
    }
}