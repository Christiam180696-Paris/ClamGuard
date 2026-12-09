using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace ClamGuard
{
    public enum CleanupKind { WindowsTemp, UserTemp, RecycleBin, UpdateCache, Thumbnails, ErrorReports }

    public sealed class CleanupCategory
    {
        public CleanupKind Kind;
        public string Title;
        public long Bytes;
        public int Files;
    }

    public sealed class CleanupSummary
    {
        public long BytesFreed;
        public int FilesDeleted;
        public int FilesSkipped;
        public bool Canceled;
    }

    /// <summary>
    /// Carpetas que limpia cada categoría. Las pruebas crean las suyas;
    /// ForThisComputer devuelve las rutas reales del equipo.
    /// </summary>
    public sealed class CleanupRoots
    {
        public List<string> WindowsTemp = new List<string>();
        public List<string> UserTemp = new List<string>();
        public List<string> UpdateCache = new List<string>();
        /// <summary>Carpetas de miniaturas: solo se borran sus archivos ThumbnailPattern, sin entrar en subcarpetas.</summary>
        public List<string> Thumbnails = new List<string>();
        public List<string> ErrorReports = new List<string>();
        public string ThumbnailPattern = "thumbcache_*.db";

        private static readonly string[] SkippedProfiles = { "Default", "Default User", "Public", "All Users" };

        public static CleanupRoots ForThisComputer()
        {
            CleanupRoots roots = new CleanupRoots();
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (string.IsNullOrEmpty(windows)) windows = Environment.GetEnvironmentVariable("WINDIR");
            if (!string.IsNullOrEmpty(windows))
            {
                roots.WindowsTemp.Add(Path.Combine(windows, "Temp"));
                roots.UpdateCache.Add(Path.Combine(windows, @"SoftwareDistribution\Download"));
            }

            foreach (string profile in ProfileDirectories())
            {
                string temp = Path.Combine(profile, @"AppData\Local\Temp");
                if (Directory.Exists(temp) && !ContainsIgnoreCase(roots.UserTemp, temp)) roots.UserTemp.Add(temp);
            }

            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrEmpty(local)) roots.Thumbnails.Add(Path.Combine(local, @"Microsoft\Windows\Explorer"));

            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (!string.IsNullOrEmpty(programData))
            {
                roots.ErrorReports.Add(Path.Combine(programData, @"Microsoft\Windows\WER\ReportArchive"));
                roots.ErrorReports.Add(Path.Combine(programData, @"Microsoft\Windows\WER\ReportQueue"));
            }
            return roots;
        }

        private static List<string> ProfileDirectories()
        {
            List<string> result = new List<string>();
            string usersDir = null;
            try
            {
                string me = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (!string.IsNullOrEmpty(me)) usersDir = Path.GetDirectoryName(me);
            }
            catch
            {
            }
            if (string.IsNullOrEmpty(usersDir) || !Directory.Exists(usersDir))
            {
                string drive = Environment.GetEnvironmentVariable("SystemDrive");
                if (string.IsNullOrEmpty(drive)) return result;
                usersDir = drive + @"\Users";
            }
            DirectoryInfo[] dirs;
            try
            {
                dirs = new DirectoryInfo(usersDir).GetDirectories();
            }
            catch
            {
                return result;
            }
            foreach (DirectoryInfo dir in dirs)
            {
                bool skip = false;
                foreach (string name in SkippedProfiles)
                {
                    if (string.Equals(dir.Name, name, StringComparison.OrdinalIgnoreCase)) skip = true;
                }
                if (skip) continue;
                if ((dir.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                result.Add(dir.FullName);
            }
            return result;
        }

        private static bool ContainsIgnoreCase(List<string> list, string value)
        {
            foreach (string s in list)
            {
                if (string.Equals(s, value, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }
    }

    /// <summary>
    /// Analiza y borra archivos temporales. Recorre las carpetas a mano, sin
    /// entrar ni borrar puntos de reanálisis (uniones, enlaces simbólicos), y
    /// nunca toca la carpeta de datos de ClamGuard ni nada cuyo nombre empiece
    /// por «ClamGuard». Los archivos en uso o sin acceso se saltan.
    /// </summary>
    public sealed class CleanupEngine
    {
        private readonly CleanupRoots roots;
        private readonly List<string> dataRoots = new List<string>();

        public Func<long> RecycleBinSize;
        public Func<bool> EmptyRecycleBin;
        public Func<bool> StopUpdateService;
        public Action StartUpdateService;

        public CleanupEngine(CleanupRoots roots)
        {
            if (roots == null) throw new ArgumentNullException("roots");
            this.roots = roots;
            RecycleBinSize = DefaultRecycleBinSize;
            EmptyRecycleBin = DefaultEmptyRecycleBin;
            StopUpdateService = DefaultStopUpdateService;
            StartUpdateService = DefaultStartUpdateService;

            string data = Normalize(AppPaths.DataDir);
            if (data != null)
            {
                dataRoots.Add(data);
                string longData = Normalize(LongPath(data));
                if (longData != null && !string.Equals(longData, data, StringComparison.OrdinalIgnoreCase)) dataRoots.Add(longData);
            }
        }

        public static string TitleFor(CleanupKind kind)
        {
            switch (kind)
            {
                case CleanupKind.WindowsTemp: return "Temporales de Windows";
                case CleanupKind.UserTemp: return "Temporales de los usuarios";
                case CleanupKind.RecycleBin: return "Papelera de reciclaje";
                case CleanupKind.UpdateCache: return "Caché de Windows Update";
                case CleanupKind.Thumbnails: return "Miniaturas";
                default: return "Informes de errores de Windows";
            }
        }

        private static readonly CleanupKind[] AllKinds =
        {
            CleanupKind.WindowsTemp, CleanupKind.UserTemp, CleanupKind.RecycleBin,
            CleanupKind.UpdateCache, CleanupKind.Thumbnails, CleanupKind.ErrorReports
        };

        /// <summary>
        /// Calcula tamaño y número de archivos de cada categoría sin borrar
        /// nada. Lanza OperationCanceledException si se cancela.
        /// </summary>
        public List<CleanupCategory> Analyze(CancellationToken token)
        {
            List<CleanupCategory> result = new List<CleanupCategory>();
            foreach (CleanupKind kind in AllKinds)
            {
                token.ThrowIfCancellationRequested();
                CleanupCategory cat = new CleanupCategory();
                cat.Kind = kind;
                cat.Title = TitleFor(kind);
                if (kind == CleanupKind.RecycleBin)
                {
                    long size = 0;
                    try { size = RecycleBinSize != null ? RecycleBinSize() : 0; }
                    catch { size = 0; }
                    cat.Bytes = Math.Max(0, size);
                }
                else
                {
                    Walk walk = new Walk(token, false, null);
                    RunRoots(kind, walk);
                    cat.Bytes = walk.Bytes;
                    cat.Files = walk.Files;
                }
                result.Add(cat);
            }
            return result;
        }

        /// <summary>
        /// Borra las categorías elegidas. Si se cancela, para en el siguiente
        /// archivo y devuelve Canceled = true con lo que ya se liberó.
        /// </summary>
        public CleanupSummary Clean(IEnumerable<CleanupKind> kinds, CancellationToken token, Action<string> progress)
        {
            CleanupSummary summary = new CleanupSummary();
            List<CleanupKind> selected = new List<CleanupKind>();
            if (kinds != null)
            {
                foreach (CleanupKind k in kinds)
                {
                    if (!selected.Contains(k)) selected.Add(k);
                }
            }

            Walk walk = new Walk(token, true, progress);
            try
            {
                foreach (CleanupKind kind in selected)
                {
                    token.ThrowIfCancellationRequested();
                    Report(progress, TitleFor(kind));
                    if (kind == CleanupKind.RecycleBin)
                    {
                        long size = 0;
                        try { size = RecycleBinSize != null ? RecycleBinSize() : 0; }
                        catch { size = 0; }
                        bool emptied = false;
                        try { emptied = EmptyRecycleBin != null && EmptyRecycleBin(); }
                        catch { emptied = false; }
                        if (emptied) summary.BytesFreed += Math.Max(0, size);
                    }
                    else if (kind == CleanupKind.UpdateCache)
                    {
                        bool wasRunning = false;
                        try { wasRunning = StopUpdateService != null && StopUpdateService(); }
                        catch { wasRunning = false; }
                        try
                        {
                            RunRoots(kind, walk);
                        }
                        finally
                        {
                            if (wasRunning && StartUpdateService != null)
                            {
                                try { StartUpdateService(); }
                                catch { }
                            }
                        }
                    }
                    else
                    {
                        RunRoots(kind, walk);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                summary.Canceled = true;
            }
            summary.BytesFreed += walk.Bytes;
            summary.FilesDeleted += walk.Files;
            summary.FilesSkipped += walk.Skipped;
            return summary;
        }

        private static void Report(Action<string> progress, string text)
        {
            if (progress == null) return;
            try { progress(text); }
            catch { }
        }

        private void RunRoots(CleanupKind kind, Walk walk)
        {
            List<string> list;
            string pattern = null;
            bool recurse = true;
            switch (kind)
            {
                case CleanupKind.WindowsTemp: list = roots.WindowsTemp; break;
                case CleanupKind.UserTemp: list = roots.UserTemp; break;
                case CleanupKind.UpdateCache: list = roots.UpdateCache; break;
                case CleanupKind.Thumbnails:
                    list = roots.Thumbnails;
                    pattern = string.IsNullOrEmpty(roots.ThumbnailPattern) ? "thumbcache_*.db" : roots.ThumbnailPattern;
                    recurse = false;
                    break;
                case CleanupKind.ErrorReports: list = roots.ErrorReports; break;
                default: return;
            }
            if (list == null) return;
            Regex filter = pattern == null ? null : WildcardToRegex(pattern);
            foreach (string root in list.ToArray())
            {
                walk.Token.ThrowIfCancellationRequested();
                ProcessRoot(root, filter, recurse, walk);
            }
        }

        private void ProcessRoot(string root, Regex filter, bool recurse, Walk walk)
        {
            if (string.IsNullOrWhiteSpace(root)) return;
            string full = Normalize(root);
            if (full == null) return;
            // Ruta larga: los nombres que se enumeran son largos y así se
            // comparan bien con la carpeta de datos.
            full = Normalize(LongPath(full));
            if (full == null || full.Length <= 3) return; // nunca la raíz de una unidad
            if (IsExcluded(full)) return;
            FileAttributes attrs;
            try
            {
                if (!Directory.Exists(full)) return;
                attrs = File.GetAttributes(full);
            }
            catch
            {
                return;
            }
            if ((attrs & FileAttributes.ReparsePoint) != 0) return;
            WalkDirectory(full, filter, recurse, walk);
        }

        private void WalkDirectory(string dir, Regex filter, bool recurse, Walk walk)
        {
            FileSystemInfo[] entries;
            try
            {
                entries = new DirectoryInfo(dir).GetFileSystemInfos();
            }
            catch (Exception ex)
            {
                if (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException) return;
                throw;
            }

            foreach (FileSystemInfo entry in entries)
            {
                walk.Token.ThrowIfCancellationRequested();
                string path = entry.FullName;
                if (IsExcluded(path)) continue;
                FileAttributes attrs;
                try { attrs = entry.Attributes; }
                catch { walk.Skipped++; continue; }
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    walk.Skipped++;
                    continue;
                }

                if ((attrs & FileAttributes.Directory) != 0)
                {
                    if (!recurse) continue;
                    // Se vuelve a mirar justo antes de entrar por si la cambiaron por una unión.
                    if (!IsPlainDirectory(path)) { walk.Skipped++; continue; }
                    WalkDirectory(path, filter, recurse, walk);
                    if (walk.Delete) TryDeleteEmptyDirectory(path);
                    continue;
                }

                if (filter != null && !filter.IsMatch(entry.Name)) continue;
                long length = 0;
                try { length = ((FileInfo)entry).Length; }
                catch { length = 0; }

                if (!walk.Delete)
                {
                    walk.Bytes += length;
                    walk.Files++;
                    continue;
                }

                if (TryDeleteFile(path))
                {
                    walk.Bytes += length;
                    walk.Files++;
                    Report(walk.Progress, path);
                }
                else
                {
                    walk.Skipped++;
                }
            }
        }

        private static bool IsPlainDirectory(string path)
        {
            try
            {
                FileAttributes a = File.GetAttributes(path);
                return (a & FileAttributes.Directory) != 0 && (a & FileAttributes.ReparsePoint) == 0;
            }
            catch
            {
                return false;
            }
        }

        private static bool TryDeleteFile(string path)
        {
            FileAttributes attrs;
            try
            {
                attrs = File.GetAttributes(path);
            }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
            if ((attrs & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0) return false;

            bool clearedReadOnly = false;
            try
            {
                if ((attrs & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
                    clearedReadOnly = true;
                }
                File.Delete(path);
                return !File.Exists(path);
            }
            catch (Exception ex)
            {
                if (!(ex is IOException) && !(ex is UnauthorizedAccessException)) throw;
                if (clearedReadOnly)
                {
                    try { File.SetAttributes(path, attrs); }
                    catch { }
                }
                return false;
            }
        }

        private static void TryDeleteEmptyDirectory(string path)
        {
            try
            {
                if (!IsPlainDirectory(path)) return;
                using (IEnumerator<string> e = Directory.EnumerateFileSystemEntries(path).GetEnumerator())
                {
                    if (e.MoveNext()) return;
                }
                FileAttributes a = File.GetAttributes(path);
                if ((a & FileAttributes.ReadOnly) != 0) File.SetAttributes(path, a & ~FileAttributes.ReadOnly);
                Directory.Delete(path, false);
            }
            catch
            {
            }
        }

        /// <summary>
        /// Excluye la carpeta de datos de ClamGuard (y todo lo que tenga
        /// dentro) y cualquier archivo o carpeta cuyo nombre empiece por
        /// «ClamGuard».
        /// </summary>
        public bool IsExcluded(string path)
        {
            string full = Normalize(path);
            if (full == null) return true;
            string name = Path.GetFileName(full);
            if (!string.IsNullOrEmpty(name) && name.StartsWith(AppPaths.ProductName, StringComparison.OrdinalIgnoreCase)) return true;
            string withSep = full + "\\";
            foreach (string data in dataRoots)
            {
                if (withSep.StartsWith(data + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static string Normalize(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return null;
            try
            {
                return Path.GetFullPath(path.Trim().Trim('"')).TrimEnd('\\', '/');
            }
            catch
            {
                return null;
            }
        }

        private static Regex WildcardToRegex(string pattern)
        {
            string rx = "^" + Regex.Escape(pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
            return new Regex(rx, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }

        private sealed class Walk
        {
            public readonly CancellationToken Token;
            public readonly bool Delete;
            public readonly Action<string> Progress;
            public long Bytes;
            public int Files;
            public int Skipped;

            public Walk(CancellationToken token, bool delete, Action<string> progress)
            {
                Token = token;
                Delete = delete;
                Progress = progress;
            }
        }

        // ---------------------------------------------------------------
        // Papelera, servicio de Windows Update y rutas largas
        // ---------------------------------------------------------------

        private const int SHERB_NOCONFIRMATION = 0x1;
        private const int SHERB_NOPROGRESSUI = 0x2;
        private const int SHERB_NOSOUND = 0x4;

        // En 32 bits shellapi.h empaqueta la estructura a 1 byte; en 64 bits usa la alineación natural.
        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        private struct SHQUERYRBINFO32
        {
            public int cbSize;
            public long i64Size;
            public long i64NumItems;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SHQUERYRBINFO64
        {
            public int cbSize;
            public long i64Size;
            public long i64NumItems;
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, EntryPoint = "SHQueryRecycleBinW")]
        private static extern int SHQueryRecycleBin32(string pszRootPath, ref SHQUERYRBINFO32 info);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, EntryPoint = "SHQueryRecycleBinW")]
        private static extern int SHQueryRecycleBin64(string pszRootPath, ref SHQUERYRBINFO64 info);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode, EntryPoint = "SHEmptyRecycleBinW")]
        private static extern int SHEmptyRecycleBin(IntPtr hwnd, string pszRootPath, int dwFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int GetLongPathName(string shortPath, StringBuilder longPath, int bufferLength);

        private static long DefaultRecycleBinSize()
        {
            try
            {
                if (IntPtr.Size == 8)
                {
                    SHQUERYRBINFO64 info = new SHQUERYRBINFO64();
                    info.cbSize = Marshal.SizeOf(typeof(SHQUERYRBINFO64));
                    return SHQueryRecycleBin64(null, ref info) == 0 ? info.i64Size : 0;
                }
                SHQUERYRBINFO32 info32 = new SHQUERYRBINFO32();
                info32.cbSize = Marshal.SizeOf(typeof(SHQUERYRBINFO32));
                return SHQueryRecycleBin32(null, ref info32) == 0 ? info32.i64Size : 0;
            }
            catch
            {
                return 0;
            }
        }

        private static bool DefaultEmptyRecycleBin()
        {
            try
            {
                int hr = SHEmptyRecycleBin(IntPtr.Zero, null, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
                // E_UNEXPECTED: la papelera ya estaba vacía.
                return hr == 0 || hr == unchecked((int)0x8000FFFF);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>Detiene wuauserv. Devuelve true si estaba en marcha (hay que volver a arrancarlo).</summary>
        private static bool DefaultStopUpdateService()
        {
            try
            {
                using (ServiceController sc = new ServiceController("wuauserv"))
                {
                    ServiceControllerStatus status = sc.Status;
                    if (status == ServiceControllerStatus.Stopped || status == ServiceControllerStatus.StopPending)
                    {
                        if (status == ServiceControllerStatus.StopPending) WaitStatus(sc, ServiceControllerStatus.Stopped);
                        return false;
                    }
                    try
                    {
                        sc.Stop();
                    }
                    catch
                    {
                        // No se pudo detener: sigue en marcha, no hay que arrancarlo luego.
                        return false;
                    }
                    WaitStatus(sc, ServiceControllerStatus.Stopped);
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        private static void DefaultStartUpdateService()
        {
            try
            {
                using (ServiceController sc = new ServiceController("wuauserv"))
                {
                    sc.Refresh();
                    if (sc.Status == ServiceControllerStatus.Stopped) sc.Start();
                }
            }
            catch
            {
            }
        }

        private static void WaitStatus(ServiceController sc, ServiceControllerStatus status)
        {
            try { sc.WaitForStatus(status, TimeSpan.FromSeconds(30)); }
            catch { }
        }

        private static string LongPath(string path)
        {
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                int n = GetLongPathName(path, sb, sb.Capacity);
                if (n > sb.Capacity)
                {
                    sb = new StringBuilder(n + 1);
                    n = GetLongPathName(path, sb, sb.Capacity);
                }
                return n > 0 && n < sb.Capacity ? sb.ToString() : path;
            }
            catch
            {
                return path;
            }
        }
    }
}
