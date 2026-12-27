using System.Collections.ObjectModel;
using System.Text;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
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
        foreach (var e in _storage.GetAll())
        {
            if (string.IsNullOrEmpty(q) ||
                e.Ip.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.Comment.Contains(q, StringComparison.OrdinalIgnoreCase))
                _items.Add(e);
        }
    }

    private void Build()
    {
        var root = new Grid { RowDefinitions = new RowDefinitions("Auto,Auto,*") };
        root.Children.Add(UiFactory.PageHeader("IP Storage", "Saved IP addresses and labels synced directly with the Network Monitor."));

        var bar = new WrapPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 12) };
        var ipBox = new TextBox { Watermark = "IP address", Width = 165, Margin = new Thickness(0, 0, 8, 6) };
        var commentBox = new TextBox { Watermark = "Label / comment", Width = 225, Margin = new Thickness(0, 0, 8, 6) };
        var addBtn = new Button { Content = "Save / Update", Margin = new Thickness(0, 0, 8, 6) };
        addBtn.Classes.Add("rs-primary");
        addBtn.Click += (_, _) =>
        {
            if (!string.IsNullOrWhiteSpace(ipBox.Text))
            {
                _storage.AddOrUpdate(ipBox.Text, commentBox.Text ?? "");
                ipBox.Text = commentBox.Text = "";
                Refresh();
                _onChanged();
            }
        };
        var searchBox = new TextBox { Watermark = "Search saved IPs...", Width = 195, Margin = new Thickness(0, 0, 8, 6) };
        searchBox.TextChanged += (_, _) => { _search = searchBox.Text ?? ""; Refresh(); };

        var exportBtn = new Button { Content = "Export CSV", Margin = new Thickness(0, 0, 0, 6) };
        exportBtn.Classes.Add("ghost");
        exportBtn.Click += async (_, _) =>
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
        };

        bar.Children.Add(ipBox);
        bar.Children.Add(commentBox);
        bar.Children.Add(addBtn);
        bar.Children.Add(searchBox);
        bar.Children.Add(exportBtn);
        Grid.SetRow(bar, 1);
        root.Children.Add(bar);

        var grid = new DataGrid { AutoGenerateColumns = false, IsReadOnly = true, ItemsSource = _items, BorderThickness = new Thickness(1), BorderBrush = UiFactory.Res("CardBorder", "#2A2A35") };
        grid.Columns.Add(new DataGridTextColumn { Header = "IP Address", Binding = new global::Avalonia.Data.Binding("Ip"), Width = new DataGridLength(180) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Comment / Label", Binding = new global::Avalonia.Data.Binding("Comment"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Saved (UTC)", Binding = new global::Avalonia.Data.Binding("CreatedUtc") { StringFormat = "{0:yyyy-MM-dd HH:mm}" }, Width = new DataGridLength(160) });
        grid.SelectionChanged += (_, _) =>
        {
            if (grid.SelectedItem is IpStorageEntry e)
            {
                ipBox.Text = e.Ip;
                commentBox.Text = e.Comment;
            }
        };

        var menu = new ContextMenu();
        var copy = new MenuItem { Header = "Copy IP" };
        copy.Click += async (_, _) =>
        {
            if (grid.SelectedItem is IpStorageEntry e && TopLevel.GetTopLevel(this)?.Clipboard is { } cb)
                await cb.SetTextAsync(e.Ip);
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
        menu.Items.Add(del);
        grid.ContextMenu = menu;

        Grid.SetRow(grid, 2);
        root.Children.Add(grid);
        Content = root;
    }
}
