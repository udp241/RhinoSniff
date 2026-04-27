using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Newtonsoft.Json;
using RhinoSniff.Models;

namespace RhinoSniff.Classes
{


    public static class IpStorageManager
    {
        private static readonly string StorageDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "RhinoSniff");

        private static readonly string StorageFile = Path.Combine(StorageDir, "ip_storage.json");

        private static readonly object Gate = new();

        private static List<IpStorageEntry> _entries = new();


        public static bool Loaded { get; private set; }


        public static event Action Changed;

        public static IReadOnlyList<IpStorageEntry> Entries
        {
            get { lock (Gate) return _entries.ToList(); }
        }

        public static int Count
        {
            get { lock (Gate) return _entries.Count; }
        }


        public static async Task LoadAsync()
        {
            try
            {
                if (!Directory.Exists(StorageDir))
                    Directory.CreateDirectory(StorageDir);

                if (!File.Exists(StorageFile))
                {

                    var migrated = new List<IpStorageEntry>();
                    if (Globals.Settings?.Labels != null)
                    {
                        foreach (var lbl in Globals.Settings.Labels)
                        {
                            if (string.IsNullOrWhiteSpace(lbl.IpAddress)) continue;
                            migrated.Add(new IpStorageEntry
                            {
                                Ip = lbl.IpAddress.Trim(),
                                Comment = lbl.Name ?? "",
                                CreatedUtc = DateTime.UtcNow
                            });
                        }
                    }
                    lock (Gate) _entries = migrated;
                    await SaveAsyncInternal();
                    Loaded = true;
                    Changed?.Invoke();
                    return;
                }

                var json = await File.ReadAllTextAsync(StorageFile);
                var list = JsonConvert.DeserializeObject<List<IpStorageEntry>>(json) ?? new List<IpStorageEntry>();
                lock (Gate) _entries = list;


                SyncShadow();

                Loaded = true;
                Changed?.Invoke();
            }
            catch (Exception e)
            {
                await e.AutoDumpExceptionAsync();
                lock (Gate) _entries = new List<IpStorageEntry>();
                Loaded = true;
            }
        }

        public static async Task<bool> AddAsync(string ip, string comment)
        {
            if (string.IsNullOrWhiteSpace(ip)) return false;
            ip = ip.Trim();
            comment = (comment ?? "").Trim();

            lock (Gate)
            {


                var existing = _entries.FirstOrDefault(e =>
                    string.Equals(e.Ip, ip, StringComparison.OrdinalIgnoreCase));
                if (existing != null)
                {
                    existing.Comment = comment;
                }
                else
                {
                    _entries.Add(new IpStorageEntry
                    {
                        Ip = ip,
                        Comment = comment,
                        CreatedUtc = DateTime.UtcNow
                    });
                }
            }

            await SaveAsyncInternal();
            Changed?.Invoke();
            return true;
        }

        public static async Task<bool> UpdateAsync(string ip, string newComment)
        {
            if (string.IsNullOrWhiteSpace(ip)) return false;
            lock (Gate)
            {
                var existing = _entries.FirstOrDefault(e =>
                    string.Equals(e.Ip, ip, StringComparison.OrdinalIgnoreCase));
                if (existing == null) return false;
                existing.Comment = (newComment ?? "").Trim();
            }
            await SaveAsyncInternal();
            Changed?.Invoke();
            return true;
        }

        public static async Task<bool> DeleteAsync(string ip)
        {
            if (string.IsNullOrWhiteSpace(ip)) return false;
            bool removed;
            lock (Gate)
            {
                removed = _entries.RemoveAll(e =>
                    string.Equals(e.Ip, ip, StringComparison.OrdinalIgnoreCase)) > 0;
            }
            if (removed)
            {
                await SaveAsyncInternal();
                Changed?.Invoke();
            }
            return removed;
        }

        public static async Task ClearAsync()
        {
            lock (Gate) _entries.Clear();
            await SaveAsyncInternal();
            Changed?.Invoke();
        }


        public static string LookupComment(string ip)
        {
            if (string.IsNullOrWhiteSpace(ip)) return null;
            lock (Gate)
            {
                var hit = _entries.FirstOrDefault(e =>
                    string.Equals(e.Ip, ip, StringComparison.OrdinalIgnoreCase));
                return hit?.Comment;
            }
        }

        private static async Task SaveAsyncInternal()
        {
            try
            {
                List<IpStorageEntry> snapshot;
                lock (Gate) snapshot = _entries.ToList();

                if (!Directory.Exists(StorageDir))
                    Directory.CreateDirectory(StorageDir);

                var json = JsonConvert.SerializeObject(snapshot, Formatting.Indented);
                await File.WriteAllTextAsync(StorageFile, json);


                SyncShadow();
            }
            catch (Exception e)
            {
                await e.AutoDumpExceptionAsync();
            }
        }

        private static void SyncShadow()
        {
            if (Globals.Settings == null) return;
            List<IpStorageEntry> snapshot;
            lock (Gate) snapshot = _entries.ToList();
            Globals.Settings.Labels = snapshot
                .Select(e => new Label { IpAddress = e.Ip, Name = e.Comment })
                .ToList();
        }
    }
}
