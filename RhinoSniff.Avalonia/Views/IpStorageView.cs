using System.Collections.ObjectModel;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using RhinoSniff.Core.Models;
using RhinoSniff.Core.Services;

namespace RhinoSniff.Avalonia.Views;

public sealed class IpStorageView : UserControl
{
    private readonly IpStorageService _storage;
    private readonly Action _onChanged;
    private readonly ObservableCollection<IpStorageEntry> _items = new();
    private string _search = "";
    private TextBlock? _countPill;
    private TextBlock? _emptyState;
    private TextBox? _ipBox;
    private TextBox? _commentBox;

    public IpStorageView(IpStorageService storage, Action onChanged)
    {
        _storage = storage;
        _onChanged = onChanged;
        Margin = new Thickness(18, 16);
        Build();
        Refresh();
    }

    public void Refresh()
    {
        _items.Clear();
        var q = _search.Trim();
        var all = _storage.GetAll().ToList();
        foreach (var e in all)
        {
            if (string.IsNullOrEmpty(q) ||
                e.Ip.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.Comment.Contains(q, StringComparison.OrdinalIgnoreCase))
                _items.Add(e);
        }
        if (_countPill != null) _countPill.Text = $"{all.Count} ENTR{(all.Count == 1 ? "Y" : "IES")}";
        if (_emptyState != null) _emptyState.IsVisible = _items.Count == 0;
    }

    private void Build()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,Auto,*") };

        var header = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,Auto,*,Auto"), Margin = new Thickness(0, 0, 0, 12) };
        header.Children.Add(new TextBlock
        {
            Text = "IP Storage",
            FontSize = 18,
            FontWeight = FontWeight.SemiBold,
            Foreground = UiFactory.Res("TextPrimary", "#FFFFFF"),
            VerticalAlignment = VerticalAlignment.Center
        });
        _countPill = new TextBlock { Text = "0 ENTRIES", FontSize = 10, FontWeight = FontWeight.Bold, Foreground = UiFactory.Res("AccentBrush", "#00BFA5") };
        var pill = new Border
        {
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(8, 2),
            Margin = new Thickness(10, 0, 0, 0),
            VerticalAlignment = VerticalAlignment.Center,
            Background = UiFactory.Res("AccentSoftBrush", "#1A00BFA5"),
            Child = _countPill
        };
        Grid.SetColumn(pill, 1);
        header.Children.Add(pill);

        var hBtns = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6 };
        var refreshBtn = new Button { Content = "Refresh", Padding = new Thickness(10, 5), FontSize = 11 };
        refreshBtn.Classes.Add("ghost");
        refreshBtn.Click += (_, _) => Refresh();
        var clearBtn = new Button { Content = "Clear All", Padding = new Thickness(10, 5), FontSize = 11 };
        clearBtn.Classes.Add("ghost");
        clearBtn.Foreground = UiFactory.Res("StatusDanger", "#DC2626");
        clearBtn.Click += async (_, _) => await ConfirmClearAllAsync();
        var newBtn = new Button { Content = "New Label", Padding = new Thickness(10, 5), FontSize = 11 };
        newBtn.Classes.Add("rs-primary");
        newBtn.Click += (_, _) => { if (_ipBox != null) { _ipBox.Text = ""; _ipBox.Focus(); } if (_commentBox != null) _commentBox.Text = ""; };
        hBtns.Children.Add(refreshBtn);
        hBtns.Children.Add(clearBtn);
        hBtns.Children.Add(newBtn);
        Grid.SetColumn(hBtns, 3);
        header.Children.Add(hBtns);
        root.Children.Add(header);

        var bar = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };
        _ipBox = new TextBox { Watermark = "IP (e.g. 8.8.8.8)", Width = 165, Margin = new Thickness(0, 0, 8, 6) };
        _commentBox = new TextBox { Watermark = "Comment (e.g. Home router, Work VPN)", Width = 250, Margin = new Thickness(0, 0, 8, 6) };
        var addBtn = new Button { Content = "Add / Update", Margin = new Thickness(0, 0, 8, 6) };
        addBtn.Classes.Add("rs-primary");
        addBtn.Click += (_, _) =>
        {
            if (!string.IsNullOrWhiteSpace(_ipBox.Text))
            {
                _storage.AddOrUpdate(_ipBox.Text.Trim(), _commentBox.Text ?? "");
                _ipBox.Text = _commentBox.Text = "";
                Refresh();
                _onChanged();
            }
        };
        var importBtn = new Button { Content = "Import CSV", Margin = new Thickness(0, 0, 8, 6) };
        importBtn.Classes.Add("ghost");
        importBtn.Click += async (_, _) => await ImportCsvAsync();
        var exportBtn = new Button { Content = "Export CSV", Margin = new Thickness(0, 0, 0, 6) };
        exportBtn.Classes.Add("ghost");
        exportBtn.Click += async (_, _) => await ExportCsvAsync();
        bar.Children.Add(_ipBox);
        bar.Children.Add(_commentBox);
        bar.Children.Add(addBtn);
        bar.Children.Add(importBtn);
        bar.Children.Add(exportBtn);
        Grid.SetRow(bar, 1);
        root.Children.Add(bar);

        var searchBox = new TextBox { Watermark = "Search IP or comment...", Margin = new Thickness(0, 0, 0, 10) };
        searchBox.TextChanged += (_, _) => { _search = searchBox.Text ?? ""; Refresh(); };
        Grid.SetRow(searchBox, 2);
        root.Children.Add(searchBox);

        var gridHost = new Panel();
        var grid = new DataGrid
        {
            AutoGenerateColumns = false,
            IsReadOnly = true,
            ItemsSource = _items,
            BorderThickness = new Thickness(1),
            BorderBrush = UiFactory.Res("CardBorder", "#2A2A35")
        };
        grid.Columns.Add(new DataGridTextColumn { Header = "IP ADDRESS", Binding = new global::Avalonia.Data.Binding("Ip"), Width = new DataGridLength(180) });
        grid.Columns.Add(new DataGridTextColumn { Header = "COMMENT", Binding = new global::Avalonia.Data.Binding("Comment"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        grid.Columns.Add(new DataGridTextColumn { Header = "CREATED", Binding = new global::Avalonia.Data.Binding("CreatedDisplay"), Width = new DataGridLength(150) });
        grid.SelectionChanged += (_, _) =>
        {
            if (grid.SelectedItem is IpStorageEntry e && _ipBox != null && _commentBox != null)
            {
                _ipBox.Text = e.Ip;
                _commentBox.Text = e.Comment;
            }
        };

        var menu = new ContextMenu();
        var copy = new MenuItem { Header = "Copy IP" };
        copy.Click += async (_, _) =>
        {
            if (grid.SelectedItem is IpStorageEntry e && TopLevel.GetTopLevel(this)?.Clipboard is { } cb)
                await cb.SetTextAsync(e.Ip);
        };
        var edit = new MenuItem { Header = "Edit Comment" };
        edit.Click += async (_, _) =>
        {
            if (grid.SelectedItem is IpStorageEntry e) await EditEntryAsync(e);
        };
        var del = new MenuItem { Header = "Delete" };
        del.Click += (_, _) =>
        {
            if (grid.SelectedItem is IpStorageEntry e)
            {
                _storage.Remove(e.Ip);
                Refresh();
                _onChanged();
            }
        };
        menu.Items.Add(copy);
        menu.Items.Add(edit);
        menu.Items.Add(new Separator());
        menu.Items.Add(del);
        grid.ContextMenu = menu;

        _emptyState = new TextBlock
        {
            Text = "No stored IPs yet. Add an IP with a comment above, or right-click a row in Network Monitor.",
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Foreground = UiFactory.Res("TextFaint", "#6B7280"),
            FontSize = 12,
            IsHitTestVisible = false
        };

        gridHost.Children.Add(grid);
        gridHost.Children.Add(_emptyState);
        Grid.SetRow(gridHost, 3);
        root.Children.Add(gridHost);
        Content = root;
    }

    private async Task EditEntryAsync(IpStorageEntry entry)
    {
        var owner = TopLevel.GetTopLevel(this) as Window;
        var input = new TextBox { Text = entry.Comment, Watermark = "Comment" };
        var ok = new Button { Content = "Save" };
        ok.Classes.Add("rs-primary");
        var cancel = new Button { Content = "Cancel" };
        cancel.Classes.Add("ghost");
        var dlg = new Window
        {
            Title = $"Edit {entry.Ip}",
            Width = 360,
            Height = 150,
            CanResize = false,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = UiFactory.Res("AppBg", "#0A0A14"),
            Content = new StackPanel
            {
                Margin = new Thickness(16),
                Spacing = 10,
                Children =
                {
                    new TextBlock { Text = entry.Ip, FontWeight = FontWeight.SemiBold },
                    input,
                    new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right, Children = { cancel, ok } }
                }
            }
        };
        ok.Click += (_, _) =>
        {
            _storage.AddOrUpdate(entry.Ip, input.Text ?? "");
            Refresh();
            _onChanged();
            dlg.Close();
        };
        cancel.Click += (_, _) => dlg.Close();
        if (owner != null) await dlg.ShowDialog(owner);
    }

    private async Task ConfirmClearAllAsync()
    {
        var all = _storage.GetAll().ToList();
        if (all.Count == 0) return;
        var owner = TopLevel.GetTopLevel(this) as Window;
        var confirmed = owner == null;
        if (owner != null)
        {
            var yes = new Button { Content = "Clear All" };
            yes.Classes.Add("rs-danger");
            var no = new Button { Content = "Cancel" };
            no.Classes.Add("ghost");
            var dlg = new Window
            {
                Title = "Clear IP Storage",
                Width = 340,
                Height = 135,
                CanResize = false,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Background = UiFactory.Res("AppBg", "#0A0A14"),
                Content = new StackPanel
                {
                    Margin = new Thickness(16),
                    Spacing = 12,
                    Children =
                    {
                        new TextBlock { Text = $"Delete all {all.Count} stored IP entries?", TextWrapping = TextWrapping.Wrap },
                        new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right, Children = { no, yes } }
                    }
                }
            };
            yes.Click += (_, _) => { confirmed = true; dlg.Close(); };
            no.Click += (_, _) => dlg.Close();
            await dlg.ShowDialog(owner);
        }
        if (!confirmed) return;
        foreach (var e in all) _storage.Remove(e.Ip);
        Refresh();
        _onChanged();
    }

    private async Task ImportCsvAsync()
    {
        var top = TopLevel.GetTopLevel(this);
        if (top == null) return;
        var files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Import IP Storage CSV",
            AllowMultiple = false,
            FileTypeFilter = new[] { new FilePickerFileType("CSV") { Patterns = new[] { "*.csv", "*.txt" } } }
        });
        var path = files.FirstOrDefault()?.TryGetLocalPath();
        if (string.IsNullOrEmpty(path)) return;
        var lines = await File.ReadAllLinesAsync(path);
        foreach (var line in lines.Skip(1))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            var parts = line.Split(',', 3);
            var ip = parts[0].Trim().Trim('"');
            var comment = parts.Length > 1 ? parts[1].Trim().Trim('"').Replace("\"\"", "\"") : "";
            if (!string.IsNullOrWhiteSpace(ip)) _storage.AddOrUpdate(ip, comment);
        }
        Refresh();
        _onChanged();
    }

    private async Task ExportCsvAsync()
    {
        var top = TopLevel.GetTopLevel(this);
        if (top == null) return;
        var file = await top.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Export IP Storage",
            SuggestedFileName = $"rhinosniff-ip-storage-{DateTime.Now:yyyyMMdd}.csv",
            DefaultExtension = "csv"
        });
        var path = file?.TryGetLocalPath();
        if (string.IsNullOrEmpty(path)) return;
        var sb = new StringBuilder();
        sb.AppendLine("IP,Comment,CreatedUtc");
        foreach (var e in _items)
            sb.AppendLine($"\"{e.Ip.Replace("\"", "\"\"")}\",\"{e.Comment.Replace("\"", "\"\"")}\",{e.CreatedUtc:O}");
        await File.WriteAllTextAsync(path, sb.ToString(), Encoding.UTF8);
    }
}
