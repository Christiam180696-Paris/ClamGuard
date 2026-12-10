using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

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
        /// <summary>Raíces que existen pero no se limpiaron porque su ruta real no es la esperada (unión en una carpeta superior, punto de reanálisis…).</summary>
        public int RootsSkipped;
        /// <summary>Archivos y carpetas de temporales que se conservaron por ser recientes (MinimumAge).</summary>
        public int FilesRecent;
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

        private static readonly string[] SkippedProfileNames = { "Default", "Default User", "Public", "All Users" };
        private static readonly string[] ServiceSids = { "S-1-5-18", "S-1-5-19", "S-1-5-20" };
        private const string ProfileListKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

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

            string defaultProfile, publicProfile;
            Dictionary<string, string> profiles = ReadProfileList(out defaultProfile, out publicProfile);
            foreach (string profile in ParseProfileList(profiles, defaultProfile, publicProfile))
            {
                roots.UserTemp.Add(Path.Combine(profile, @"AppData\Local\Temp"));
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

        /// <summary>
        /// Convierte las entradas de ProfileList (SID → ProfileImagePath) en
        /// carpetas de perfil: sin cuentas de servicio (S-1-5-18/19/20), sin
        /// Default/Public ni rutas de red, con las variables expandidas y sin
        /// duplicados. Pública para probarla sin tocar el registro real.
        /// </summary>
        public static List<string> ParseProfileList(IDictionary<string, string> sidToImagePath, string defaultProfile, string publicProfile)
        {
            List<string> result = new List<string>();
            if (sidToImagePath == null) return result;
            string def = NormalizeProfile(defaultProfile);
            string pub = NormalizeProfile(publicProfile);
            foreach (KeyValuePair<string, string> kv in sidToImagePath)
            {
                string sid = (kv.Key ?? "").Trim();
                if (!sid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)) continue;
                bool service = false;
                foreach (string s in ServiceSids)
                {
                    if (string.Equals(sid, s, StringComparison.OrdinalIgnoreCase)) service = true;
                }
                if (service) continue;
                string path = NormalizeProfile(kv.Value);
                if (path == null) continue;
                if (path.StartsWith(@"\\", StringComparison.Ordinal)) continue;
                if (def != null && string.Equals(path, def, StringComparison.OrdinalIgnoreCase)) continue;
                if (pub != null && string.Equals(path, pub, StringComparison.OrdinalIgnoreCase)) continue;
                string name = Path.GetFileName(path);
                bool skipName = false;
                foreach (string n in SkippedProfileNames)
                {
                    if (string.Equals(name, n, StringComparison.OrdinalIgnoreCase)) skipName = true;
                }
                if (skipName) continue;
                bool dup = false;
                foreach (string r in result)
                {
                    if (string.Equals(r, path, StringComparison.OrdinalIgnoreCase)) dup = true;
                }
                if (!dup) result.Add(path);
            }
            return result;
        }

        private static string NormalizeProfile(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return null;
            try
            {
                string expanded = Environment.ExpandEnvironmentVariables(value.Trim().Trim('"'));
                if (expanded.StartsWith(@"\\", StringComparison.Ordinal)) return expanded;
                if (!Path.IsPathRooted(expanded)) return null;
                return Path.GetFullPath(expanded).TrimEnd('\\', '/');
            }
            catch
            {
                return null;
            }
        }

        internal static Dictionary<string, string> ReadProfileList(out string defaultProfile, out string publicProfile)
        {
            Dictionary<string, string> result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            defaultProfile = null;
            publicProfile = null;
            try
            {
                RegistryView view = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default;
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                using (RegistryKey list = hklm.OpenSubKey(ProfileListKey))
                {
                    if (list == null) return result;
                    defaultProfile = list.GetValue("Default") as string;
                    publicProfile = list.GetValue("Public") as string;
                    foreach (string sid in list.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey key = list.OpenSubKey(sid))
                            {
                                if (key == null) continue;
                                string image = key.GetValue("ProfileImagePath") as string;
                                if (!string.IsNullOrEmpty(image)) result[sid] = image;
                            }
                        }
                        catch
                        {
                        }
                    }
                }
            }
            catch
            {
            }
            return result;
        }
    }

    /// <summary>
    /// Analiza y borra archivos temporales. ClamGuard corre como
    /// administrador y estas carpetas las puede escribir cualquier usuario,
    /// así que todo se comprueba por identificador abierto, nunca por ruta:
    /// cada raíz debe tener como ruta real (GetFinalPathNameByHandle) la
    /// esperada; cada carpeta y archivo se abre sin seguir puntos de
    /// reanálisis, se comprueba que su ruta real queda dentro de la raíz y se
    /// borra con FileDispositionInfo sobre ese mismo identificador. Nunca se
    /// toca la carpeta de datos de ClamGuard ni nada cuyo nombre empiece por
    /// «ClamGuard». Lo que está en uso, sin acceso o fuera de la raíz se salta.
    /// </summary>
    public sealed class CleanupEngine
    {
        private readonly CleanupRoots roots;
        private readonly List<string> dataRoots = new List<string>();

        public Func<long> RecycleBinSize;
        public Func<bool> EmptyRecycleBin;
        /// <summary>
        /// Detiene wuauserv y devuelve si estaba en marcha. Si no consigue
        /// dejarlo detenido lanza una excepción y la caché de Update no se limpia.
        /// </summary>
        public Func<bool> StopUpdateService;
        public Action StartUpdateService;

        private volatile bool inUpdateServiceStep;

        /// <summary>
        /// En los temporales (de Windows y de los usuarios) no se tocan archivos
        /// ni carpetas creados o modificados hace menos de este tiempo: pueden ser
        /// de una instalación en curso o de otro usuario con la sesión abierta.
        /// Las pruebas lo ponen a cero para sus archivos recién creados.
        /// </summary>
        public TimeSpan MinimumAge = TimeSpan.FromHours(24);

        /// <summary>
        /// La limpieza está en el paso de la caché de Windows Update (parar
        /// wuauserv, borrar y volver a arrancarlo). Quien cierra la aplicación
        /// espera más en este paso para no dejar Windows Update detenido.
        /// </summary>
        public bool InUpdateServiceStep { get { return inUpdateServiceStep; } }

        /// <summary>
        /// Lo más que puede tardar ese paso tras una cancelación: parar el
        /// servicio (hasta ServiceWait), y si no se para, intentar arrancarlo
        /// (otro ServiceWait), con algo de margen.
        /// </summary>
        public static readonly TimeSpan UpdateServiceWorstCase = TimeSpan.FromSeconds(65);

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
                AddDataRoot(data);
                AddDataRoot(Normalize(LongPath(data)));
                AddDataRoot(RealPathOf(data));
            }
        }

        private void AddDataRoot(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            foreach (string d in dataRoots)
            {
                if (string.Equals(d, path, StringComparison.OrdinalIgnoreCase)) return;
            }
            dataRoots.Add(path);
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
                    List<VerifiedRoot> verified = new List<VerifiedRoot>();
                    try
                    {
                        // Dentro del try: si se cancela a mitad, las raíces ya abiertas se cierran.
                        ResolveRoots(kind, walk, verified);
                        WalkRoots(kind, verified, walk);
                    }
                    finally
                    {
                        DisposeRoots(verified);
                    }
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
                        continue;
                    }

                    List<VerifiedRoot> verified = new List<VerifiedRoot>();
                    bool wasRunning = false;
                    try
                    {
                        // Dentro del try: si se cancela a mitad, las raíces ya abiertas se cierran.
                        ResolveRoots(kind, walk, verified);
                        if (verified.Count == 0) continue;
                        if (kind == CleanupKind.UpdateCache)
                        {
                            inUpdateServiceStep = true;
                            try
                            {
                                wasRunning = StopUpdateService != null && StopUpdateService();
                            }
                            catch (OperationCanceledException)
                            {
                                throw;
                            }
                            catch
                            {
                                // El servicio no quedó detenido: sus archivos siguen en uso.
                                continue;
                            }
                        }
                        WalkRoots(kind, verified, walk);
                    }
                    finally
                    {
                        DisposeRoots(verified);
                        if (wasRunning && StartUpdateService != null)
                        {
                            try { StartUpdateService(); }
                            catch { }
                        }
                        inUpdateServiceStep = false;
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
            summary.RootsSkipped += walk.RootsSkipped;
            summary.FilesRecent += walk.Recent;
            return summary;
        }

        private static void Report(Action<string> progress, string text)
        {
            if (progress == null) return;
            try { progress(text); }
            catch { }
        }

        // ---------------------------------------------------------------
        // Raíces
        // ---------------------------------------------------------------

        private sealed class VerifiedRoot
        {
            public string Real;
            public SafeFileHandle Handle;
        }

        private List<string> RootsFor(CleanupKind kind)
        {
            switch (kind)
            {
                case CleanupKind.WindowsTemp: return roots.WindowsTemp;
                case CleanupKind.UserTemp: return roots.UserTemp;
                case CleanupKind.UpdateCache: return roots.UpdateCache;
                case CleanupKind.Thumbnails: return roots.Thumbnails;
                case CleanupKind.ErrorReports: return roots.ErrorReports;
                default: return null;
            }
        }

        /// <summary>
        /// Abre y comprueba las raíces de la categoría y las añade a result a
        /// medida que se abren: el que llama las cierra en su finally aunque
        /// se cancele a mitad.
        /// </summary>
        private void ResolveRoots(CleanupKind kind, Walk walk, List<VerifiedRoot> result)
        {
            List<string> list = RootsFor(kind);
            if (list == null) return;
            foreach (string root in list.ToArray())
            {
                walk.Token.ThrowIfCancellationRequested();
                VerifiedRoot v = ResolveRoot(root, walk);
                if (v == null) continue;
                bool dup = false;
                foreach (VerifiedRoot r in result)
                {
                    if (string.Equals(r.Real, v.Real, StringComparison.OrdinalIgnoreCase)) dup = true;
                }
                if (dup) v.Handle.Dispose();
                else result.Add(v);
            }
        }

        private static void DisposeRoots(List<VerifiedRoot> list)
        {
            foreach (VerifiedRoot r in list)
            {
                if (r.Handle != null) r.Handle.Dispose();
            }
        }

        /// <summary>
        /// Abre la raíz sin seguir un punto de reanálisis final y exige que
        /// su ruta real sea exactamente la esperada: así una unión en una
        /// carpeta superior (o un enlace de \RPC Control) la descarta.
        /// </summary>
        private VerifiedRoot ResolveRoot(string root, Walk walk)
        {
            string expected = AcceptableRootPath(root);
            if (expected == null) return null;
            expected = Normalize(LongPath(expected));
            if (expected == null || AcceptableRootPath(expected) == null) return null;
            if (IsExcluded(expected)) return null;
            if (!Directory.Exists(expected)) return null;

            // Con FILE_LIST_DIRECTORY el modo de compartir cuenta (con solo
            // atributos Windows no lo aplica): sin FILE_SHARE_DELETE nadie puede
            // renombrar ni borrar la raíz mientras está abierta. FILE_SHARE_WRITE
            // sí hace falta: renombrar algo dentro abre la carpeta para escribir,
            // y los programas siguen usando sus temporales durante la limpieza.
            SafeFileHandle h = Native.Open(expected, Native.TraverseAccess, Native.TraverseShare,
                Native.FILE_FLAG_BACKUP_SEMANTICS | Native.FILE_FLAG_OPEN_REPARSE_POINT);
            if (h == null) { walk.RootsSkipped++; return null; }
            Native.BY_HANDLE_FILE_INFORMATION info;
            string real = null;
            bool ok = Native.GetInfo(h, out info)
                && (info.dwFileAttributes & Native.FILE_ATTRIBUTE_DIRECTORY) != 0
                && (info.dwFileAttributes & Native.FILE_ATTRIBUTE_REPARSE_POINT) == 0;
            if (ok)
            {
                real = Native.FinalPath(h);
                ok = real != null && string.Equals(real, expected, StringComparison.OrdinalIgnoreCase) && !IsExcluded(real);
            }
            if (!ok)
            {
                h.Dispose();
                walk.RootsSkipped++;
                return null;
            }
            VerifiedRoot v = new VerifiedRoot();
            v.Real = real;
            v.Handle = h;
            return v;
        }

        /// <summary>
        /// Devuelve la ruta normalizada si sirve como raíz de limpieza: local
        /// (sin UNC ni \\?\), no la raíz de una unidad y con al menos dos
        /// carpetas por debajo de ella. Si no, null.
        /// </summary>
        public static string AcceptableRootPath(string root)
        {
            if (string.IsNullOrWhiteSpace(root)) return null;
            string t = root.Trim().Trim('"');
            if (t.StartsWith(@"\\", StringComparison.Ordinal) || t.StartsWith("//", StringComparison.Ordinal)) return null;
            // Solo rutas completas X:\…; «C:» o «C:temp» dependen de la carpeta actual.
            if (t.Length < 3 || t[1] != ':' || (t[2] != '\\' && t[2] != '/')) return null;
            string full = Normalize(t);
            if (full == null || full.StartsWith(@"\\", StringComparison.Ordinal)) return null;
            string driveRoot;
            try { driveRoot = Path.GetPathRoot(full); }
            catch { return null; }
            if (string.IsNullOrEmpty(driveRoot) || driveRoot.Length != 3 || driveRoot[1] != ':') return null;
            if (string.Equals(full.TrimEnd('\\') + "\\", driveRoot, StringComparison.OrdinalIgnoreCase)) return null;
            string rest = full.Substring(driveRoot.Length);
            string[] parts = rest.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) return null;
            return full;
        }

        // ---------------------------------------------------------------
        // Recorrido
        // ---------------------------------------------------------------

        private void WalkRoots(CleanupKind kind, List<VerifiedRoot> verified, Walk walk)
        {
            Regex filter = null;
            bool recurse = true;
            if (kind == CleanupKind.Thumbnails)
            {
                string pattern = string.IsNullOrEmpty(roots.ThumbnailPattern) ? "thumbcache_*.db" : roots.ThumbnailPattern;
                filter = WildcardToRegex(pattern);
                recurse = false;
            }
            // Solo los temporales tienen edad mínima: la caché de Update se borra
            // con el servicio parado y las miniaturas o informes no son de instalaciones.
            bool temp = kind == CleanupKind.WindowsTemp || kind == CleanupKind.UserTemp;
            walk.RecentSince = temp && MinimumAge > TimeSpan.Zero ? DateTime.UtcNow - MinimumAge : (DateTime?)null;
            foreach (VerifiedRoot root in verified)
            {
                walk.Token.ThrowIfCancellationRequested();
                WalkDirectory(root.Real, root.Real, filter, recurse, walk);
            }
        }

        private void WalkDirectory(string dirReal, string rootReal, Regex filter, bool recurse, Walk walk)
        {
            FileSystemInfo[] entries;
            try
            {
                entries = new DirectoryInfo(dirReal).GetFileSystemInfos();
            }
            catch (Exception ex)
            {
                if (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException) return;
                throw;
            }

            foreach (FileSystemInfo entry in entries)
            {
                walk.Token.ThrowIfCancellationRequested();
                if (IsExcludedName(entry.Name)) continue;
                string path = Path.Combine(dirReal, entry.Name);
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
                    // La carpeta se abre sin seguir reanálisis, con permiso de
                    // listar y sin compartir el borrado: mientras se recorre nadie
                    // puede renombrarla ni cambiarla por una unión. Se recorre por
                    // su ruta real comprobada.
                    string childReal;
                    Native.BY_HANDLE_FILE_INFORMATION childInfo;
                    SafeFileHandle child = OpenVerified(path, rootReal, true,
                        Native.TraverseAccess, Native.TraverseShare, out childReal, out childInfo);
                    if (child == null)
                    {
                        if (!IsDataPath(path)) walk.Skipped++;
                        continue;
                    }
                    // Carpeta reciente en un temporal: se conserva entera.
                    if (IsRecent(walk, Native.ToUtc(childInfo.ftCreationLow, childInfo.ftCreationHigh),
                        Native.ToUtc(childInfo.ftWriteLow, childInfo.ftWriteHigh)))
                    {
                        child.Dispose();
                        walk.Recent++;
                        continue;
                    }
                    try
                    {
                        WalkDirectory(childReal, rootReal, filter, recurse, walk);
                    }
                    finally
                    {
                        child.Dispose();
                    }
                    if (walk.Delete) TryDeleteDirectory(childReal, rootReal);
                    continue;
                }

                if (filter != null && !filter.IsMatch(entry.Name)) continue;
                if (!walk.Delete)
                {
                    // El análisis usa las fechas de la enumeración (el borrado, las del identificador).
                    DateTime created, written;
                    try { created = entry.CreationTimeUtc; written = entry.LastWriteTimeUtc; }
                    catch { walk.Skipped++; continue; }
                    if (IsRecent(walk, created, written))
                    {
                        walk.Recent++;
                        continue;
                    }
                    long length = 0;
                    try { length = ((FileInfo)entry).Length; }
                    catch { length = 0; }
                    walk.Bytes += length;
                    walk.Files++;
                    continue;
                }

                long freed;
                bool recent;
                if (TryDeleteFile(path, rootReal, walk, out freed, out recent))
                {
                    walk.Bytes += freed;
                    walk.Files++;
                    Report(walk.Progress, path);
                }
                else if (recent)
                {
                    walk.Recent++;
                }
                else
                {
                    walk.Skipped++;
                }
            }
        }

        /// <summary>
        /// Abre una entrada sin seguir puntos de reanálisis y comprueba que es
        /// del tipo esperado, que no es un punto de reanálisis y que su ruta
        /// real está dentro de la raíz y no está excluida. Si no, null.
        /// </summary>
        private SafeFileHandle OpenVerified(string path, string rootReal, bool directory, uint access, uint share, out string real)
        {
            Native.BY_HANDLE_FILE_INFORMATION info;
            return OpenVerified(path, rootReal, directory, access, share, out real, out info);
        }

        /// <summary>Igual, y devuelve la información leída del identificador.</summary>
        private SafeFileHandle OpenVerified(string path, string rootReal, bool directory, uint access, uint share,
            out string real, out Native.BY_HANDLE_FILE_INFORMATION info)
        {
            real = null;
            uint flags = Native.FILE_FLAG_OPEN_REPARSE_POINT | (directory ? Native.FILE_FLAG_BACKUP_SEMANTICS : 0);
            SafeFileHandle h = Native.Open(path, access, share, flags);
            if (h == null)
            {
                info = new Native.BY_HANDLE_FILE_INFORMATION();
                return null;
            }
            bool ok = Native.GetInfo(h, out info)
                && (info.dwFileAttributes & Native.FILE_ATTRIBUTE_REPARSE_POINT) == 0
                && ((info.dwFileAttributes & Native.FILE_ATTRIBUTE_DIRECTORY) != 0) == directory;
            if (ok)
            {
                real = Native.FinalPath(h);
                ok = real != null && IsAllowedUnderRoot(real, rootReal);
            }
            if (!ok)
            {
                h.Dispose();
                real = null;
                return null;
            }
            return h;
        }

        /// <summary>En un temporal con edad mínima, true si se creó o se modificó hace poco.</summary>
        private static bool IsRecent(Walk walk, DateTime createdUtc, DateTime writtenUtc)
        {
            if (!walk.RecentSince.HasValue) return false;
            DateTime since = walk.RecentSince.Value;
            return createdUtc > since || writtenUtc > since;
        }

        private bool TryDeleteFile(string path, string rootReal, Walk walk, out long freed, out bool recent)
        {
            freed = 0;
            recent = false;
            string real;
            uint share = Native.FILE_SHARE_READ | Native.FILE_SHARE_WRITE | Native.FILE_SHARE_DELETE;
            SafeFileHandle h = OpenVerified(path, rootReal, false,
                Native.DELETE | Native.FILE_READ_ATTRIBUTES | Native.FILE_WRITE_ATTRIBUTES, share, out real);
            if (h == null)
            {
                h = OpenVerified(path, rootReal, false, Native.DELETE | Native.FILE_READ_ATTRIBUTES, share, out real);
            }
            if (h == null) return false;
            using (h)
            {
                Native.BY_HANDLE_FILE_INFORMATION info;
                if (!Native.GetInfo(h, out info)) return false;
                if (IsRecent(walk, Native.ToUtc(info.ftCreationLow, info.ftCreationHigh), Native.ToUtc(info.ftWriteLow, info.ftWriteHigh)))
                {
                    recent = true;
                    return false;
                }
                // Con varios enlaces físicos solo se quita un nombre: no se libera espacio.
                long size = info.nNumberOfLinks <= 1 ? ((long)info.nFileSizeHigh << 32) | info.nFileSizeLow : 0;
                bool readOnly = (info.dwFileAttributes & Native.FILE_ATTRIBUTE_READONLY) != 0;
                if (readOnly)
                {
                    // Con varios enlaces físicos el atributo es del archivo
                    // compartido: no se cambia, se salta.
                    if (info.nNumberOfLinks > 1) return false;
                    if (!Native.SetAttributes(h, info.dwFileAttributes & ~Native.FILE_ATTRIBUTE_READONLY)) return false;
                }
                if (Native.MarkForDeletion(h))
                {
                    freed = size;
                    return true;
                }
                if (readOnly) Native.SetAttributes(h, info.dwFileAttributes);
                return false;
            }
        }

        private void TryDeleteDirectory(string dirReal, string rootReal)
        {
            string real;
            uint share = Native.FILE_SHARE_READ | Native.FILE_SHARE_WRITE | Native.FILE_SHARE_DELETE;
            SafeFileHandle h = OpenVerified(dirReal, rootReal, true,
                Native.DELETE | Native.FILE_READ_ATTRIBUTES | Native.FILE_WRITE_ATTRIBUTES, share, out real);
            if (h == null)
            {
                h = OpenVerified(dirReal, rootReal, true, Native.DELETE | Native.FILE_READ_ATTRIBUTES, share, out real);
            }
            if (h == null) return;
            using (h)
            {
                Native.BY_HANDLE_FILE_INFORMATION info;
                if (!Native.GetInfo(h, out info)) return;
                // Una carpeta de solo lectura no se puede borrar: se quita el
                // atributo en este mismo identificador comprobado y, si al final
                // no se borra (no está vacía), se vuelve a poner.
                bool readOnly = (info.dwFileAttributes & Native.FILE_ATTRIBUTE_READONLY) != 0;
                if (readOnly && !Native.SetAttributes(h, info.dwFileAttributes & ~Native.FILE_ATTRIBUTE_READONLY)) return;
                // Falla sola si la carpeta no está vacía.
                if (!Native.MarkForDeletion(h) && readOnly) Native.SetAttributes(h, info.dwFileAttributes);
            }
        }

        // ---------------------------------------------------------------
        // Exclusiones
        // ---------------------------------------------------------------

        /// <summary>
        /// Excluye la carpeta de datos de ClamGuard (y todo lo que tenga
        /// dentro) y cualquier archivo o carpeta cuyo nombre empiece por
        /// «ClamGuard».
        /// </summary>
        public bool IsExcluded(string path)
        {
            string full = Normalize(path);
            if (full == null) return true;
            if (IsExcludedName(Path.GetFileName(full))) return true;
            return IsDataPath(full);
        }

        private bool IsDataPath(string path)
        {
            string full = Normalize(path);
            if (full == null) return false;
            string withSep = full + "\\";
            foreach (string data in dataRoots)
            {
                if (withSep.StartsWith(data + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static bool IsExcludedName(string name)
        {
            return !string.IsNullOrEmpty(name) && name.StartsWith(AppPaths.ProductName, StringComparison.OrdinalIgnoreCase);
        }

        private bool IsAllowedUnderRoot(string real, string rootReal)
        {
            if (!IsPathUnder(real, rootReal)) return false;
            if (IsDataPath(real)) return false;
            string rest = StripFinalPathPrefix(real).Substring(StripFinalPathPrefix(rootReal).TrimEnd('\\').Length);
            foreach (string part in rest.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (IsExcludedName(part)) return false;
            }
            return true;
        }

        /// <summary>
        /// Indica si una ruta real (tal como la da GetFinalPathNameByHandle,
        /// con o sin \\?\) queda estrictamente dentro de la raíz. Las rutas
        /// de red (\\?\UNC\…) nunca cuentan.
        /// </summary>
        public static bool IsPathUnder(string finalPath, string rootPath)
        {
            string p = StripFinalPathPrefix(finalPath);
            string r = StripFinalPathPrefix(rootPath);
            if (p == null || r == null) return false;
            r = r.TrimEnd('\\');
            p = p.TrimEnd('\\');
            if (r.Length == 0) return false;
            if (p.Length <= r.Length + 1) return false;
            return p.StartsWith(r + "\\", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Quita \\?\ de una ruta real; null si es de red o no es una ruta X:\ local.</summary>
        public static string StripFinalPathPrefix(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            string p = path;
            if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return null;
            if (p.StartsWith(@"\\?\", StringComparison.Ordinal) || p.StartsWith(@"\\.\", StringComparison.Ordinal)) p = p.Substring(4);
            if (p.Length < 3 || p[1] != ':' || p[2] != '\\') return null;
            if (p.IndexOf('/') >= 0) return null;
            return p;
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

        private static string RealPathOf(string path)
        {
            try
            {
                if (!Directory.Exists(path)) return null;
                SafeFileHandle h = Native.Open(path, Native.FILE_READ_ATTRIBUTES,
                    Native.FILE_SHARE_READ | Native.FILE_SHARE_WRITE | Native.FILE_SHARE_DELETE, Native.FILE_FLAG_BACKUP_SEMANTICS);
                if (h == null) return null;
                using (h) { return Native.FinalPath(h); }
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
            public int RootsSkipped;
            public int Recent;
            /// <summary>Lo creado o modificado después de esta fecha (UTC) se conserva; null: sin límite.</summary>
            public DateTime? RecentSince;

            public Walk(CancellationToken token, bool delete, Action<string> progress)
            {
                Token = token;
                Delete = delete;
                Progress = progress;
            }
        }

        // ---------------------------------------------------------------
        // Papelera y servicio de Windows Update
        // ---------------------------------------------------------------

        private static long DefaultRecycleBinSize()
        {
            try
            {
                if (IntPtr.Size == 8)
                {
                    Native.SHQUERYRBINFO64 info = new Native.SHQUERYRBINFO64();
                    info.cbSize = Marshal.SizeOf(typeof(Native.SHQUERYRBINFO64));
                    return Native.SHQueryRecycleBin64(null, ref info) == 0 ? info.i64Size : 0;
                }
                Native.SHQUERYRBINFO32 info32 = new Native.SHQUERYRBINFO32();
                info32.cbSize = Marshal.SizeOf(typeof(Native.SHQUERYRBINFO32));
                return Native.SHQueryRecycleBin32(null, ref info32) == 0 ? info32.i64Size : 0;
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
                int hr = Native.SHEmptyRecycleBin(IntPtr.Zero, null,
                    Native.SHERB_NOCONFIRMATION | Native.SHERB_NOPROGRESSUI | Native.SHERB_NOSOUND);
                // E_UNEXPECTED: la papelera ya estaba vacía.
                return hr == 0 || hr == unchecked((int)0x8000FFFF);
            }
            catch
            {
                return false;
            }
        }

        private static readonly TimeSpan ServiceWait = TimeSpan.FromSeconds(30);

        /// <summary>
        /// Detiene wuauserv. Devuelve true si estaba en marcha (hay que
        /// volver a arrancarlo) y false si ya estaba detenido. Si no queda
        /// detenido en 30 s lanza InvalidOperationException (y, si lo
        /// detuvimos nosotros, intenta arrancarlo de nuevo).
        /// </summary>
        private static bool DefaultStopUpdateService()
        {
            using (ServiceController sc = new ServiceController("wuauserv"))
            {
                ServiceControllerStatus status = sc.Status;
                if (status == ServiceControllerStatus.Stopped) return false;
                if (status == ServiceControllerStatus.StopPending)
                {
                    if (!WaitStatus(sc, ServiceControllerStatus.Stopped))
                        throw new InvalidOperationException("wuauserv no se detuvo.");
                    return false;
                }
                sc.Stop();
                if (!WaitStatus(sc, ServiceControllerStatus.Stopped))
                {
                    DefaultStartUpdateService();
                    throw new InvalidOperationException("wuauserv no se detuvo.");
                }
                return true;
            }
        }

        private static void DefaultStartUpdateService()
        {
            try
            {
                using (ServiceController sc = new ServiceController("wuauserv"))
                {
                    sc.Refresh();
                    if (sc.Status == ServiceControllerStatus.StopPending) WaitStatus(sc, ServiceControllerStatus.Stopped);
                    if (sc.Status == ServiceControllerStatus.Stopped) sc.Start();
                }
            }
            catch
            {
            }
        }

        private static bool WaitStatus(ServiceController sc, ServiceControllerStatus status)
        {
            try
            {
                sc.WaitForStatus(status, ServiceWait);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static string LongPath(string path)
        {
            try
            {
                StringBuilder sb = new StringBuilder(1024);
                int n = Native.GetLongPathName(path, sb, sb.Capacity);
                if (n > sb.Capacity)
                {
                    sb = new StringBuilder(n + 1);
                    n = Native.GetLongPathName(path, sb, sb.Capacity);
                }
                return n > 0 && n < sb.Capacity ? sb.ToString() : path;
            }
            catch
            {
                return path;
            }
        }

        // ---------------------------------------------------------------
        // Win32
        // ---------------------------------------------------------------

        private static class Native
        {
            public const uint DELETE = 0x00010000;
            public const uint FILE_READ_ATTRIBUTES = 0x0080;
            public const uint FILE_WRITE_ATTRIBUTES = 0x0100;
            public const uint FILE_LIST_DIRECTORY = 0x0001;
            public const uint FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2, FILE_SHARE_DELETE = 4;
            /// <summary>Carpetas que se recorren: listar (para que el modo de compartir cuente) y atributos.</summary>
            public const uint TraverseAccess = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES;
            /// <summary>Sin FILE_SHARE_DELETE: no se pueden renombrar ni borrar mientras están abiertas.</summary>
            public const uint TraverseShare = FILE_SHARE_READ | FILE_SHARE_WRITE;
            public const uint OPEN_EXISTING = 3;
            public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
            public const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
            public const uint FILE_ATTRIBUTE_READONLY = 0x1;
            public const uint FILE_ATTRIBUTE_DIRECTORY = 0x10;
            public const uint FILE_ATTRIBUTE_NORMAL = 0x80;
            public const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x400;
            private const int FileBasicInfo = 0;
            private const int FileDispositionInfo = 4;
            public const int SHERB_NOCONFIRMATION = 0x1, SHERB_NOPROGRESSUI = 0x2, SHERB_NOSOUND = 0x4;

            [StructLayout(LayoutKind.Sequential)]
            public struct BY_HANDLE_FILE_INFORMATION
            {
                public uint dwFileAttributes;
                public uint ftCreationLow, ftCreationHigh;
                public uint ftAccessLow, ftAccessHigh;
                public uint ftWriteLow, ftWriteHigh;
                public uint dwVolumeSerialNumber;
                public uint nFileSizeHigh;
                public uint nFileSizeLow;
                public uint nNumberOfLinks;
                public uint nFileIndexHigh;
                public uint nFileIndexLow;
            }

            [StructLayout(LayoutKind.Sequential)]
            private struct FILE_BASIC_INFO
            {
                public long CreationTime;
                public long LastAccessTime;
                public long LastWriteTime;
                public long ChangeTime;
                public uint FileAttributes;
            }

            [StructLayout(LayoutKind.Sequential)]
            private struct FILE_DISPOSITION_INFO
            {
                public byte DeleteFile;
            }

            // En 32 bits shellapi.h empaqueta la estructura a 1 byte; en 64 bits usa la alineación natural.
            [StructLayout(LayoutKind.Sequential, Pack = 1)]
            public struct SHQUERYRBINFO32
            {
                public int cbSize;
                public long i64Size;
                public long i64NumItems;
            }

            [StructLayout(LayoutKind.Sequential)]
            public struct SHQUERYRBINFO64
            {
                public int cbSize;
                public long i64Size;
                public long i64NumItems;
            }

            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateFileW")]
            private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security,
                uint disposition, uint flags, IntPtr template);

            [DllImport("kernel32.dll", SetLastError = true)]
            [return: MarshalAs(UnmanagedType.Bool)]
            private static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);

            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "GetFinalPathNameByHandleW")]
            private static extern uint GetFinalPathNameByHandle(SafeFileHandle h, StringBuilder buffer, uint size, uint flags);

            [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "SetFileInformationByHandle")]
            [return: MarshalAs(UnmanagedType.Bool)]
            private static extern bool SetBasicInfo(SafeFileHandle h, int infoClass, ref FILE_BASIC_INFO info, uint size);

            [DllImport("kernel32.dll", SetLastError = true, EntryPoint = "SetFileInformationByHandle")]
            [return: MarshalAs(UnmanagedType.Bool)]
            private static extern bool SetDispositionInfo(SafeFileHandle h, int infoClass, ref FILE_DISPOSITION_INFO info, uint size);

            [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "GetLongPathNameW")]
            public static extern int GetLongPathName(string shortPath, StringBuilder longPath, int bufferLength);

            [DllImport("shell32.dll", CharSet = CharSet.Unicode, EntryPoint = "SHQueryRecycleBinW")]
            public static extern int SHQueryRecycleBin32(string pszRootPath, ref SHQUERYRBINFO32 info);

            [DllImport("shell32.dll", CharSet = CharSet.Unicode, EntryPoint = "SHQueryRecycleBinW")]
            public static extern int SHQueryRecycleBin64(string pszRootPath, ref SHQUERYRBINFO64 info);

            [DllImport("shell32.dll", CharSet = CharSet.Unicode, EntryPoint = "SHEmptyRecycleBinW")]
            public static extern int SHEmptyRecycleBin(IntPtr hwnd, string pszRootPath, int dwFlags);

            /// <summary>Abre una ruta local (con prefijo \\?\ para rutas largas). Devuelve null si falla.</summary>
            public static SafeFileHandle Open(string path, uint access, uint share, uint flags)
            {
                string p = StripFinalPathPrefix(path);
                if (p == null) return null;
                SafeFileHandle h = CreateFile(@"\\?\" + p, access, share, IntPtr.Zero, OPEN_EXISTING, flags, IntPtr.Zero);
                if (h.IsInvalid)
                {
                    h.Dispose();
                    return null;
                }
                return h;
            }

            public static DateTime ToUtc(uint low, uint high)
            {
                long ft = ((long)high << 32) | low;
                try { return DateTime.FromFileTimeUtc(ft); }
                catch (ArgumentOutOfRangeException) { return DateTime.MaxValue; }
            }

            public static bool GetInfo(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info)
            {
                return GetFileInformationByHandle(h, out info);
            }

            /// <summary>Ruta real (FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) sin \\?\; null si falla o es de red.</summary>
            public static string FinalPath(SafeFileHandle h)
            {
                StringBuilder sb = new StringBuilder(1024);
                uint n = GetFinalPathNameByHandle(h, sb, (uint)sb.Capacity, 0);
                if (n >= sb.Capacity)
                {
                    sb = new StringBuilder((int)n + 1);
                    n = GetFinalPathNameByHandle(h, sb, (uint)sb.Capacity, 0);
                }
                if (n == 0 || n >= sb.Capacity) return null;
                string p = StripFinalPathPrefix(sb.ToString());
                return p == null ? null : p.TrimEnd('\\');
            }

            public static bool SetAttributes(SafeFileHandle h, uint attributes)
            {
                FILE_BASIC_INFO basic = new FILE_BASIC_INFO();
                // Tiempos a 0 = no cambiar; atributos a 0 = no cambiar, por eso NORMAL.
                basic.FileAttributes = attributes == 0 ? FILE_ATTRIBUTE_NORMAL : attributes;
                return SetBasicInfo(h, FileBasicInfo, ref basic, (uint)Marshal.SizeOf(typeof(FILE_BASIC_INFO)));
            }

            public static bool MarkForDeletion(SafeFileHandle h)
            {
                FILE_DISPOSITION_INFO d = new FILE_DISPOSITION_INFO();
                d.DeleteFile = 1;
                return SetDispositionInfo(h, FileDispositionInfo, ref d, (uint)Marshal.SizeOf(typeof(FILE_DISPOSITION_INFO)));
            }
        }
    }
}
