using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace ClamGuard
{
    /// <summary>
    /// Vigila las carpetas configuradas y analiza los archivos nuevos o
    /// modificados con varios hilos.
    /// - Los eventos se agrupan para esperar a que el archivo termine de escribirse.
    /// - Una carpeta movida o renombrada hacia una ruta vigilada se analiza entera.
    /// - Si el analisis falla (archivo bloqueado, motor reiniciandose), se reintenta.
    /// - Si llegan demasiados eventos o el vigilante pierde eventos, no se descarta
    ///   nada: la carpeta afectada se analiza completa cuando hay calma.
    /// - Los archivos limpios se recuerdan (ruta, tamano y fecha) hasta que cambian
    ///   las firmas, para no analizarlos de nuevo.
    /// </summary>
    public sealed class FileMonitor
    {
        private const int QuietMilliseconds = 1500;
        private const int MaxPendingMilliseconds = 30000;
        private const int MaxPending = 4000;
        private const int MaxAttempts = 5;
        private const int MaxDirectoryExpansion = 5000;
        private const int MaxCacheEntries = 50000;
        // Archivos que se siguen escribiendo (descargas, copias grandes): se espera
        // a que el programa que escribe los suelte, sin pasar de BusyMaxSeconds.
        private const int BusyFirstDelaySeconds = 5;
        private const int BusyMaxDelaySeconds = 60;
        private const int BusyMaxSeconds = 300;
        // Si un archivo se vuelve a modificar poco después de analizarlo, la calma
        // exigida se duplica cada vez (1,5 s, 3 s, 6 s… hasta 60 s).
        private const int MaxQuietMilliseconds = 60000;
        private const int RecentScanWindowSeconds = 120;
        private const int MaxRecentScans = 5000;
        /// <summary>
        /// Como mucho un análisis completo por carpeta en este periodo: perder eventos en
        /// AppData o en un disco USB con mucho movimiento no debe analizarlo todo una y
        /// otra vez. Lo que se pida mientras tanto se junta en uno solo, al acabar el periodo.
        /// </summary>
        public static readonly TimeSpan RescanCooldown = TimeSpan.FromMinutes(60);

        // Cachés y carpetas que no se analizan aunque estén dentro de una carpeta vigilada.
        private static readonly List<string> Exclusions = AppPaths.MonitorExclusions();
        // Los mismos patrones ya partidos, para cada evento de archivo.
        private static readonly PathPatternSet CompiledExclusions = PathPatterns.Compile(Exclusions);

        private readonly Func<AppSettings> _settings;
        private readonly ClamdHost _clamd;
        private readonly CancellationToken _token;
        private readonly object _sync = new object();
        private readonly Dictionary<string, PendingFile> _pending =
            new Dictionary<string, PendingFile>(StringComparer.OrdinalIgnoreCase);
        private readonly Queue<PendingFile> _ready = new Queue<PendingFile>();
        private readonly HashSet<string> _inFlight = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly RescanThrottle _rescans = new RescanThrottle(RescanCooldown, null);
        private readonly Dictionary<string, CacheEntry> _cache =
            new Dictionary<string, CacheEntry>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, RecentScan> _recentScans =
            new Dictionary<string, RecentScan>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, long> _sizeWarned =
            new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        private readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
        private readonly List<string> _roots = new List<string>();
        private readonly AutoResetEvent _wake = new AutoResetEvent(false);
        private readonly SemaphoreSlim _readySignal = new SemaphoreSlim(0);
        private Thread _dispatcher;
        private readonly List<Thread> _workers = new List<Thread>();
        private string _pathsSignature = string.Empty;
        private long _signatureStamp;
        private DateTime _stampCheckedUtc = DateTime.MinValue;
        private volatile bool _running;
        private volatile bool _rescanRunning;

        public FileMonitor(Func<AppSettings> settings, ClamdHost clamd, CancellationToken token)
        {
            _settings = settings;
            _clamd = clamd;
            _token = token;
        }

        public bool IsRunning { get { return _running; } }

        /// <summary>Carpetas con un vigilante activo.</summary>
        public IList<string> WatchedRoots
        {
            get
            {
                lock (_sync)
                {
                    List<string> list = new List<string>();
                    for (int i = 0; i < _watchers.Count; i++) list.Add(_watchers[i].Path);
                    return list;
                }
            }
        }

        /// <summary>
        /// Ruta completa sin barra final; la raíz de una unidad queda «E:\» (con «E:»
        /// Windows entendería la carpeta actual de esa unidad).
        /// </summary>
        public static string NormalizeWatchPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            if (path.Length == 2 && path[1] == ':') path += "\\";
            string full = Path.GetFullPath(path);
            string root = Path.GetPathRoot(full);
            if (!string.IsNullOrEmpty(root) && string.Equals(full.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                return root.TrimEnd('\\') + "\\";
            return full.TrimEnd('\\');
        }

        public void Start()
        {
            if (_running) return;
            _running = true;
            _dispatcher = new Thread(Dispatch);
            _dispatcher.IsBackground = true;
            _dispatcher.Name = "ClamGuard file monitor";
            _dispatcher.Start();

            int threads = Math.Max(1, Math.Min(8, _settings().ScanThreads));
            for (int i = 0; i < threads; i++)
            {
                Thread worker = new Thread(Work);
                worker.IsBackground = true;
                worker.Name = "ClamGuard scan worker " + (i + 1);
                worker.Start();
                _workers.Add(worker);
            }
            UpdatePaths(AppPaths.EffectiveMonitorPaths(_settings()), true);
            AppLog.Ok("Protección al acceder activa (" + threads + " hilo(s) de análisis).");
        }

        public void Stop()
        {
            _running = false;
            _wake.Set();
            FileSystemWatcher[] old;
            lock (_sync)
            {
                old = DetachWatchers();
                _pending.Clear();
                _ready.Clear();
                // Sin esto, lo que estaba listo al parar no se volvía a analizar
                // tras reactivar el análisis al acceder.
                _inFlight.Clear();
                _recentScans.Clear();
                _sizeWarned.Clear();
            }
            DisposeWatchers(old);
            for (int i = 0; i < _workers.Count; i++) _readySignal.Release();
            if (_dispatcher != null)
            {
                try { _dispatcher.Join(TimeSpan.FromSeconds(5)); } catch { }
                _dispatcher = null;
            }
            for (int i = 0; i < _workers.Count; i++)
            {
                try { _workers[i].Join(TimeSpan.FromSeconds(5)); } catch { }
            }
            _workers.Clear();
        }

        public void UpdatePaths(List<string> paths)
        {
            UpdatePaths(paths, false);
        }

        private void UpdatePaths(List<string> paths, bool force)
        {
            if (!_running) return;
            if (paths == null) paths = new List<string>();

            List<string> valid = new List<string>();
            for (int i = 0; i < paths.Count; i++)
            {
                try
                {
                    string full = NormalizeWatchPath(paths[i]);
                    if (Directory.Exists(full) && !AppPaths.IsUnder(full, AppPaths.DataDir))
                    {
                        if (!AppPaths.ContainsPath(valid, full)) valid.Add(full);
                    }
                }
                catch
                {
                }
            }
            valid = WatchRoots(valid);
            valid.Sort(StringComparer.OrdinalIgnoreCase);
            string signature = string.Join("|", valid.ToArray()).ToLowerInvariant();

            FileSystemWatcher[] old = null;
            try
            {
            lock (_sync)
            {
                if (!force && string.Equals(signature, _pathsSignature, StringComparison.Ordinal)) return;
                _pathsSignature = signature;
                old = DetachWatchers();
                _roots.Clear();
                _roots.AddRange(valid);
                _rescans.Keep(valid);
                for (int i = 0; i < valid.Count; i++)
                {
                    try
                    {
                        FileSystemWatcher watcher = new FileSystemWatcher(valid[i]);
                        // La raíz de ProgramData se vigila sin sus subcarpetas.
                        watcher.IncludeSubdirectories = !AppPaths.IsRootOnlyMonitorPath(valid[i]);
                        watcher.InternalBufferSize = 64 * 1024;
                        watcher.NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName |
                            NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.CreationTime;
                        string root = valid[i];
                        watcher.Created += OnCreatedOrChanged;
                        watcher.Changed += OnCreatedOrChanged;
                        watcher.Renamed += OnRenamed;
                        watcher.Error += delegate(object sender, ErrorEventArgs e) { OnWatcherError(root, sender as FileSystemWatcher, e); };
                        watcher.EnableRaisingEvents = true;
                        _watchers.Add(watcher);
                    }
                    catch (Exception ex)
                    {
                        AppLog.Warn("No se pudo vigilar " + valid[i] + ": " + ex.Message);
                    }
                }
            }
            }
            finally
            {
                DisposeWatchers(old);
            }

            if (valid.Count > 0)
                AppLog.Info("Vigilando " + valid.Count + " carpeta(s) en tiempo real.");
            else
                AppLog.Warn("No hay carpetas válidas que vigilar.");
        }

        /// <summary>
        /// Carpetas que necesitan vigilante propio: una carpeta dentro de otra
        /// vigilada con subcarpetas (Temp dentro de AppData\Local) ya genera sus
        /// eventos allí y no se vigila dos veces. Dentro de una carpeta vigilada
        /// solo en su raíz (ProgramData), las anidadas sí llevan vigilante.
        /// </summary>
        public static List<string> WatchRoots(List<string> paths)
        {
            List<string> result = new List<string>();
            if (paths == null) return result;
            for (int i = 0; i < paths.Count; i++)
            {
                string path = paths[i];
                if (string.IsNullOrEmpty(path) || AppPaths.ContainsPath(result, path)) continue;
                bool nested = false;
                for (int j = 0; j < paths.Count && !nested; j++)
                {
                    string other = paths[j];
                    nested = !string.IsNullOrEmpty(other) &&
                        !string.Equals(other, path, StringComparison.OrdinalIgnoreCase) &&
                        !AppPaths.IsRootOnlyMonitorPath(other) && AppPaths.IsUnder(path, other);
                }
                if (!nested) result.Add(path);
            }
            return result;
        }

        /// <summary>Saca los vigilantes de la lista. Se llama con _sync tomado.</summary>
        private FileSystemWatcher[] DetachWatchers()
        {
            FileSystemWatcher[] old = _watchers.ToArray();
            _watchers.Clear();
            return old;
        }

        /// <summary>
        /// Libera vigilantes FUERA de _sync: Dispose toma el candado del vigilante,
        /// bajo el que .NET ejecuta los manejadores de eventos, y estos esperan
        /// _sync. Liberarlos con _sync tomado provocaba un interbloqueo.
        /// </summary>
        private static void DisposeWatchers(FileSystemWatcher[] watchers)
        {
            if (watchers == null) return;
            for (int i = 0; i < watchers.Length; i++)
            {
                try
                {
                    watchers[i].EnableRaisingEvents = false;
                    watchers[i].Dispose();
                }
                catch
                {
                }
            }
        }

        private void OnCreatedOrChanged(object sender, FileSystemEventArgs e)
        {
            // Solo se expande una carpeta cuando se crea. Windows emite «Changed» de
            // la carpeta cada vez que cambia algo dentro; expandirla entonces volvía a
            // encolar todo su contenido por cada archivo nuevo (coste cuadrático).
            Enqueue(e.FullPath, e.ChangeType == WatcherChangeTypes.Created);
        }

        private void OnRenamed(object sender, RenamedEventArgs e)
        {
            Enqueue(e.FullPath, true);
        }

        private void OnWatcherError(string root, FileSystemWatcher watcher, ErrorEventArgs e)
        {
            if (watcher != null && !Directory.Exists(root))
            {
                ReleaseVanishedRoot(root, watcher);
                return;
            }
            Exception ex = e.GetException();
            // Solo se anota la primera pérdida de cada análisis pendiente: con mucho
            // movimiento el vigilante se desborda a menudo y llenaría el registro.
            if (RequestRescan(root))
                AppLog.Warn("El vigilante de " + root + " perdió eventos (" + (ex == null ? "desconocido" : ex.Message) +
                    "); se analizará la carpeta completa.");
        }

        /// <summary>
        /// La carpeta vigilada desapareció (disco USB desconectado, carpeta borrada):
        /// se suelta su vigilante una sola vez, sin análisis completo. La firma de
        /// rutas pasa a ser la de las que quedan, así que volver a pedir la misma
        /// lista no recrea nada; si la carpeta vuelve, se vigila de nuevo.
        /// </summary>
        private void ReleaseVanishedRoot(string root, FileSystemWatcher watcher)
        {
            bool removed;
            lock (_sync)
            {
                removed = _watchers.Remove(watcher);
                if (removed)
                {
                    _roots.Remove(root);
                    _rescans.Forget(root);
                    _pathsSignature = string.Join("|", _roots.ToArray()).ToLowerInvariant();
                }
            }
            if (!removed) return;
            AppLog.Info("La carpeta vigilada " + root + " ya no está disponible; se deja de vigilar.");
            // Se libera en otro hilo: este es el del propio vigilante.
            ThreadPool.QueueUserWorkItem(delegate { DisposeWatchers(new FileSystemWatcher[] { watcher }); });
        }

        /// <summary>
        /// Pide un análisis completo de la carpeta. Devuelve false si ya había uno
        /// pendiente (la petición se junta con él). Si la carpeta se analizó entera
        /// hace poco, espera a que pase <see cref="RescanCooldown"/>.
        /// </summary>
        private bool RequestRescan(string root)
        {
            bool fresh;
            DateTime next;
            lock (_sync)
            {
                fresh = _rescans.Request(root);
                next = _rescans.NextAllowedUtc(root);
            }
            if (fresh && next > DateTime.UtcNow)
                AppLog.Info("La carpeta " + root + " ya se analizó entera hace poco; el próximo análisis completo será a las " +
                    next.ToLocalTime().ToString("HH:mm") + ".");
            _wake.Set();
            return fresh;
        }

        /// <summary>
        /// Carpeta vigilada de la que viene la ruta: la más profunda que la
        /// contiene. Una carpeta vigilada solo en su raíz solo cuenta para lo que
        /// está directamente en ella.
        /// </summary>
        private string RootOf(string path)
        {
            string best = null;
            lock (_sync)
            {
                for (int i = 0; i < _roots.Count; i++)
                {
                    string root = _roots[i];
                    if (!AppPaths.IsUnder(path, root)) continue;
                    if (AppPaths.IsRootOnlyMonitorPath(root) && !IsDirectChild(path, root)) continue;
                    if (best == null || root.Length > best.Length) best = root;
                }
            }
            return best;
        }

        private static bool IsDirectChild(string path, string directory)
        {
            try
            {
                string parent = Path.GetDirectoryName(Path.GetFullPath(path).TrimEnd('\\'));
                return string.Equals((parent ?? string.Empty).TrimEnd('\\'), directory.TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Rutas que el residente descarta sin encolarlas: datos de ClamGuard y de
        /// Windows Defender, cachés de AppData (<see cref="AppPaths.MonitorExclusions"/>),
        /// archivos trampa, papelera y System Volume Information.
        /// </summary>
        public static bool IsIgnoredPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return true;
            if (AppPaths.IsUnder(path, AppPaths.DataDir)) return true;
            if (PathPatterns.IsExcluded(path, CompiledExclusions)) return true;
            if (DefenderPaths.IsDefenderPath(path)) return true;
            if (CanaryStore.IsCanaryName(Path.GetFileName(path))) return true;
            if (path.IndexOf(@"\System Volume Information", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (path.IndexOf(@"\$Recycle.Bin", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            return false;
        }

        private void Enqueue(string path, bool expandDirectories)
        {
            if (!_running || string.IsNullOrEmpty(path)) return;
            try
            {
                if (IsIgnoredPath(path)) return;
                if (_settings().IsUserExcluded(path)) return;

                if (Directory.Exists(path) && !File.Exists(path))
                {
                    // Carpeta creada, movida o renombrada: su contenido no genera
                    // eventos propios, así que se encola entero. En la raíz de
                    // ProgramData no se recorren las subcarpetas.
                    if (expandDirectories)
                    {
                        string root = RootOf(path);
                        if (root == null || !AppPaths.IsRootOnlyMonitorPath(root)) EnqueueDirectory(path);
                    }
                    return;
                }
                if (!File.Exists(path)) return;

                DateTime now = DateTime.UtcNow;
                bool overflow = false;
                lock (_sync)
                {
                    PendingFile entry;
                    if (!_pending.TryGetValue(path, out entry))
                    {
                        if (_pending.Count >= MaxPending)
                        {
                            overflow = true;
                        }
                        else
                        {
                            entry = new PendingFile();
                            entry.Path = path;
                            entry.FirstUtc = now;
                            entry.QuietMs = QuietFor(path, now);
                            _pending[path] = entry;
                        }
                    }
                    if (entry != null)
                    {
                        entry.LastUtc = now;
                        if (entry.BusySinceUtc == DateTime.MinValue)
                        {
                            entry.NotBeforeUtc = DateTime.MinValue;
                        }
                        else
                        {
                            // Archivo que se estaba escribiendo: cada evento nuevo (por
                            // ejemplo, al cerrarlo) adelanta la comprobación, para no
                            // analizar con retraso una descarga recién terminada.
                            DateTime soon = now.AddSeconds(2);
                            if (entry.NotBeforeUtc > soon) entry.NotBeforeUtc = soon;
                        }
                    }
                }
                if (overflow)
                {
                    // Antes se vaciaba la cola y se perdían archivos (también el
                    // malware recién escrito). Ahora se programa un análisis completo.
                    string root = RootOf(path);
                    if (root != null) RequestRescan(root);
                    return;
                }
                _wake.Set();
            }
            catch
            {
            }
        }

        private void EnqueueDirectory(string dir)
        {
            int count = 0;
            Stack<string> stack = new Stack<string>();
            stack.Push(dir);
            while (stack.Count > 0 && _running)
            {
                string current = stack.Pop();
                try
                {
                    DirectoryInfo info = new DirectoryInfo(current);
                    if ((info.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    foreach (FileInfo file in info.GetFiles())
                    {
                        if (++count > MaxDirectoryExpansion)
                        {
                            string root = RootOf(dir);
                            if (root != null) RequestRescan(root);
                            return;
                        }
                        Enqueue(file.FullName, false);
                    }
                    foreach (DirectoryInfo sub in info.GetDirectories())
                    {
                        if (!SkipWhole(sub.FullName, Exclusions)) stack.Push(sub.FullName);
                    }
                }
                catch
                {
                }
            }
        }

        // ------------------------------------------------------------------
        // Reparto del trabajo
        // ------------------------------------------------------------------

        private void Dispatch()
        {
            while (_running && !_token.IsCancellationRequested)
            {
                try
                {
                    DateTime now = DateTime.UtcNow;
                    List<PendingFile> ready = new List<PendingFile>();
                    lock (_sync)
                    {
                        foreach (KeyValuePair<string, PendingFile> pair in _pending)
                        {
                            PendingFile p = pair.Value;
                            if (_inFlight.Contains(p.Path)) continue;
                            if (now < p.NotBeforeUtc) continue;
                            double quiet = (now - p.LastUtc).TotalMilliseconds;
                            double age = (now - p.FirstUtc).TotalMilliseconds;
                            // Con la calma ampliada (archivo que se reescribe a menudo) no se
                            // fuerza el análisis a los 30 s: se espera esa calma.
                            double maxAge = p.QuietMs > QuietMilliseconds ? p.QuietMs : MaxPendingMilliseconds;
                            if (quiet >= p.QuietMs || age >= maxAge) ready.Add(p);
                        }
                        for (int i = 0; i < ready.Count; i++)
                        {
                            _pending.Remove(ready[i].Path);
                            _inFlight.Add(ready[i].Path);
                            _ready.Enqueue(ready[i]);
                        }
                    }
                    for (int i = 0; i < ready.Count; i++) _readySignal.Release();

                    MaybeStartRescan();
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Cola de análisis: " + ex.Message);
                }
                _wake.WaitOne(350);
            }
        }

        private void Work()
        {
            while (_running && !_token.IsCancellationRequested)
            {
                try { _readySignal.Wait(_token); }
                catch (OperationCanceledException) { return; }
                if (!_running) return;

                PendingFile item = null;
                lock (_sync)
                {
                    if (_ready.Count > 0) item = _ready.Dequeue();
                }
                if (item == null) continue;

                bool retry = false;
                bool busy = false;
                try
                {
                    // Si otro programa sigue escribiendo el archivo (una descarga en
                    // curso), se pospone: analizarlo ahora obligaría a repetirlo entero
                    // en cada pausa de escritura.
                    busy = IsBeingWritten(item);
                    if (!busy) retry = !ScanFile(item.Path);
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Error analizando " + item.Path + ": " + ex.Message);
                    retry = true;
                }

                lock (_sync)
                {
                    _inFlight.Remove(item.Path);
                    if (busy && _running)
                    {
                        DateTime now = DateTime.UtcNow;
                        if (item.BusySinceUtc == DateTime.MinValue) item.BusySinceUtc = now;
                        item.BusyDelaySeconds = item.BusyDelaySeconds <= 0
                            ? BusyFirstDelaySeconds
                            : Math.Min(BusyMaxDelaySeconds, item.BusyDelaySeconds * 2);
                        item.NotBeforeUtc = now.AddSeconds(item.BusyDelaySeconds);
                        item.FirstUtc = item.LastUtc = now;
                        PendingFile existing;
                        if (_pending.TryGetValue(item.Path, out existing))
                        {
                            existing.BusySinceUtc = item.BusySinceUtc;
                            existing.BusyDelaySeconds = item.BusyDelaySeconds;
                            existing.NotBeforeUtc = item.NotBeforeUtc;
                        }
                        else
                        {
                            _pending[item.Path] = item;
                        }
                    }
                    else if (retry && item.Attempts + 1 < MaxAttempts && _running)
                    {
                        // Reintento con espera creciente: 2, 4, 8, 16 segundos.
                        item.Attempts++;
                        item.NotBeforeUtc = DateTime.UtcNow.AddSeconds(Math.Pow(2, item.Attempts));
                        item.FirstUtc = item.LastUtc = DateTime.UtcNow;
                        if (!_pending.ContainsKey(item.Path)) _pending[item.Path] = item;
                    }
                    else if (retry)
                    {
                        AppLog.Error("No se pudo analizar " + item.Path + " tras " + MaxAttempts + " intentos.");
                    }
                }
            }
        }

        /// <summary>
        /// Devuelve true si otro programa tiene el archivo abierto para escribir y
        /// todavía no se ha agotado la espera máxima. Un análisis de ClamGuard abre
        /// el archivo compartiendo escritura, así que no se detecta a sí mismo.
        /// </summary>
        private static bool IsBeingWritten(PendingFile item)
        {
            if (item.BusySinceUtc != DateTime.MinValue &&
                (DateTime.UtcNow - item.BusySinceUtc).TotalSeconds >= BusyMaxSeconds)
            {
                // Se acabó la espera: se analiza tal como esté.
                return false;
            }
            try
            {
                using (new FileStream(item.Path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
                {
                    return false;
                }
            }
            catch (IOException ex)
            {
                // ERROR_SHARING_VIOLATION (32) o ERROR_LOCK_VIOLATION (33).
                int code = System.Runtime.InteropServices.Marshal.GetHRForException(ex) & 0xFFFF;
                return code == 32 || code == 33;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Calma exigida antes de analizar: se duplica por cada análisis reciente
        /// del mismo archivo. Se llama con _sync tomado.
        /// </summary>
        private int QuietFor(string path, DateTime now)
        {
            RecentScan recent;
            if (!_recentScans.TryGetValue(path, out recent)) return QuietMilliseconds;
            if ((now - recent.LastUtc).TotalSeconds > RecentScanWindowSeconds)
            {
                _recentScans.Remove(path);
                return QuietMilliseconds;
            }
            long quiet = (long)QuietMilliseconds << Math.Min(recent.Count, 10);
            return (int)Math.Min(MaxQuietMilliseconds, quiet);
        }

        private bool RecentlyScanned(string path)
        {
            lock (_sync)
            {
                RecentScan recent;
                return _recentScans.TryGetValue(path, out recent) &&
                    (DateTime.UtcNow - recent.LastUtc).TotalSeconds <= RecentScanWindowSeconds;
            }
        }

        private void NoteScanned(string path)
        {
            DateTime now = DateTime.UtcNow;
            lock (_sync)
            {
                RecentScan recent;
                if (_recentScans.TryGetValue(path, out recent) &&
                    (now - recent.LastUtc).TotalSeconds <= RecentScanWindowSeconds)
                {
                    recent.Count++;
                    recent.LastUtc = now;
                    return;
                }
                if (_recentScans.Count >= MaxRecentScans)
                {
                    List<string> old = new List<string>();
                    foreach (KeyValuePair<string, RecentScan> pair in _recentScans)
                        if ((now - pair.Value.LastUtc).TotalSeconds > RecentScanWindowSeconds) old.Add(pair.Key);
                    for (int i = 0; i < old.Count; i++) _recentScans.Remove(old[i]);
                    if (_recentScans.Count >= MaxRecentScans) _recentScans.Clear();
                }
                recent = new RecentScan();
                recent.LastUtc = now;
                _recentScans[path] = recent;
            }
        }

        /// <summary>
        /// Analiza un archivo. Devuelve false si hay que reintentarlo.
        /// </summary>
        private bool ScanFile(string path)
        {
            FileInfo info = new FileInfo(path);
            if (!info.Exists) return true;
            if (info.Length <= 0) return true;

            AppSettings settings = _settings();
            long maxBytes = (long)Math.Max(1, settings.MaxScanFileSizeMB) * 1024 * 1024;
            if (info.Length > maxBytes)
            {
                // El aviso se escribe una vez por archivo, no en cada modificación.
                bool warn;
                lock (_sync)
                {
                    warn = !_sizeWarned.ContainsKey(path);
                    if (warn)
                    {
                        if (_sizeWarned.Count >= 1000) _sizeWarned.Clear();
                        _sizeWarned[path] = info.Length;
                    }
                }
                if (warn) AppLog.Warn("Omitido por tamaño (> " + settings.MaxScanFileSizeMB + " MB): " + path);
                return true;
            }

            long stamp = SignatureStamp();
            if (IsCachedClean(path, info, stamp)) return true;

            ClamdScanResult scan = ClamAv.ScanStream(path, settings.ClamdPort, 180000);
            if (scan.BlockedByAntivirus)
            {
                // Windows Defender ya lo bloqueó al abrirlo: está gestionado, no hay
                // que reintentar ni dar el motor por caído.
                // Cada evento del mismo archivo no añade otra línea al historial.
                if (!RecentlyScanned(path))
                {
                    AppLog.Info("Windows Defender ya ha bloqueado este archivo: " + path);
                    ThreatHistory.Add(path, "Bloqueado por Windows Defender", "gestionado por Windows Defender", string.Empty);
                }
                NoteScanned(path);
                return true;
            }
            if (scan.Infected || scan.Clean) NoteScanned(path);
            if (scan.Infected)
            {
                if (IsLimitsExceeded(scan.Signature))
                {
                    AppLog.Warn("No se pudo analizar por completo (supera los límites): " + path);
                    return true;
                }
                AppLog.Threat("AMENAZA: " + path + "  [" + scan.Signature + "]");
                // Apply anota la amenaza (RecordThreat) al terminar, con el resultado.
                ThreatActions.Apply(settings, path, scan.Signature, AppLog.Write);
                return true;
            }
            if (scan.Clean)
            {
                RememberClean(path, info, stamp);
                return true;
            }

            AppLog.Warn("No se pudo analizar " + path + ": " + scan.Error);
            if (!ClamAv.PingTrusted(settings.ClamdPort, 800)) _clamd.EnsureRunning();
            return false;
        }

        public static bool IsLimitsExceeded(string signature)
        {
            return !string.IsNullOrEmpty(signature) &&
                signature.StartsWith("Heuristics.Limits.Exceeded", StringComparison.OrdinalIgnoreCase);
        }

        // ------------------------------------------------------------------
        // Caché de archivos limpios
        // ------------------------------------------------------------------

        private long SignatureStamp()
        {
            if (DateTime.UtcNow - _stampCheckedUtc < TimeSpan.FromSeconds(60)) return _signatureStamp;
            long stamp = 0;
            try
            {
                foreach (FileInfo fi in new DirectoryInfo(AppPaths.DatabaseDir).GetFiles())
                    stamp = unchecked(stamp * 31 + fi.LastWriteTimeUtc.Ticks + fi.Length);
            }
            catch
            {
            }
            lock (_sync)
            {
                if (stamp != _signatureStamp) _cache.Clear();
                _signatureStamp = stamp;
                _stampCheckedUtc = DateTime.UtcNow;
            }
            return stamp;
        }

        private bool IsCachedClean(string path, FileInfo info, long stamp)
        {
            lock (_sync)
            {
                CacheEntry entry;
                return _cache.TryGetValue(path, out entry) && entry.Length == info.Length &&
                    entry.LastWriteUtc == info.LastWriteTimeUtc.Ticks && entry.Stamp == stamp;
            }
        }

        private void RememberClean(string path, FileInfo info, long stamp)
        {
            lock (_sync)
            {
                if (_cache.Count >= MaxCacheEntries) _cache.Clear();
                CacheEntry entry = new CacheEntry();
                entry.Length = info.Length;
                entry.LastWriteUtc = info.LastWriteTimeUtc.Ticks;
                entry.Stamp = stamp;
                _cache[path] = entry;
            }
        }

        // ------------------------------------------------------------------
        // Análisis completo de una carpeta cuando se perdieron eventos
        // ------------------------------------------------------------------

        private void MaybeStartRescan()
        {
            if (_rescanRunning) return;
            string root = null;
            lock (_sync)
            {
                if (_rescans.PendingCount == 0 || _pending.Count > 0 || _ready.Count > 0) return;
                root = _rescans.TakeDue();
            }
            if (root == null) return;

            _rescanRunning = true;
            Thread thread = new Thread(delegate()
            {
                try
                {
                    AppLog.Info("Analizando la carpeta completa " + root + " (se perdieron eventos del vigilante).");
                    AppSettings settings = _settings();
                    // Lo que el residente no analizaría (datos de ClamGuard y de Defender, papelera,
                    // System Volume Information, exclusiones del usuario) tampoco entra aquí.
                    List<string> targets = RescanTargets(root, AppPaths.IsRootOnlyMonitorPath(root), Exclusions,
                        delegate(string path) { return IsIgnoredPath(path) || settings.IsUserExcluded(path); });
                    if (targets.Count == 0) return;
                    ScanResult result = Scanner.Scan(settings, targets, _token, null,
                        delegate(LogLevel level, string message)
                        {
                            if (level == LogLevel.Warn || level == LogLevel.Error) AppLog.Write(level, message);
                        });
                    for (int i = 0; i < result.Threats.Count; i++)
                    {
                        ScanThreat threat = result.Threats[i];
                        if (IsLimitsExceeded(threat.Signature)) continue;
                        AppLog.Threat("AMENAZA: " + threat.Path + "  [" + threat.Signature + "]");
                        // Apply anota la amenaza (RecordThreat) al terminar, con el resultado.
                        ThreatActions.Apply(settings, threat.Path, threat.Signature, AppLog.Write);
                    }
                    AppLog.Ok("Análisis completo de " + root + " terminado: " + result.FilesScanned + " archivo(s), " +
                        result.Threats.Count + " amenaza(s).");
                }
                catch (Exception ex)
                {
                    AppLog.Error("Análisis completo de " + root + ": " + ex.Message);
                }
                finally
                {
                    _rescanRunning = false;
                }
            });
            thread.IsBackground = true;
            thread.Name = "ClamGuard rescan";
            thread.Start();
        }

        /// <summary>
        /// Qué analizar cuando se perdieron eventos de una carpeta vigilada: la
        /// carpeta entera salvo las rutas excluidas. Las carpetas donde puede haber
        /// algo excluido se abren y se toman sus partes; el resto va entero. Si la
        /// carpeta se vigila solo en su raíz, solo se toman sus archivos.
        /// </summary>
        public static List<string> RescanTargets(string root, bool rootOnly, IList<string> patterns)
        {
            return RescanTargets(root, rootOnly, patterns, null);
        }

        /// <summary>
        /// Como <see cref="RescanTargets(string, bool, IList{string})"/>, pero además
        /// salta lo que <paramref name="skip"/> descarte (archivos y carpetas). Una
        /// carpeta con algo descartado dentro se abre para no analizarlo.
        /// </summary>
        public static List<string> RescanTargets(string root, bool rootOnly, IList<string> patterns, Func<string, bool> skip)
        {
            List<string> targets = new List<string>();
            if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) return targets;
            if (patterns == null) patterns = new List<string>();
            PathPatternSet compiled = PathPatterns.Compile(patterns);
            if (rootOnly)
            {
                try
                {
                    foreach (string file in Directory.GetFiles(root))
                        if (!PathPatterns.IsExcluded(file, compiled) && !Skips(skip, file)) targets.Add(file);
                }
                catch
                {
                }
                return targets;
            }

            Stack<string> stack = new Stack<string>();
            if (!SkipWhole(root, patterns) && !Skips(skip, root)) stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                if (!NeedsSplit(dir, patterns) && !HasSkippedChild(skip, dir))
                {
                    targets.Add(dir);
                    continue;
                }
                try
                {
                    DirectoryInfo info = new DirectoryInfo(dir);
                    if ((info.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    foreach (FileInfo file in info.GetFiles())
                        if (!PathPatterns.IsExcluded(file.FullName, compiled) && !Skips(skip, file.FullName)) targets.Add(file.FullName);
                    foreach (DirectoryInfo sub in info.GetDirectories())
                        if (!SkipWhole(sub.FullName, patterns) && !Skips(skip, sub.FullName)) stack.Push(sub.FullName);
                }
                catch
                {
                }
            }
            return targets;
        }

        private static bool Skips(Func<string, bool> skip, string path)
        {
            if (skip == null) return false;
            try { return skip(path); }
            catch { return false; }
        }

        /// <summary>
        /// Alguna subcarpeta directa se descarta: entonces la carpeta no se pasa entera
        /// al motor, se abre. Solo mira un nivel; lo de más abajo lo mira el recorrido.
        /// </summary>
        private static bool HasSkippedChild(Func<string, bool> skip, string dir)
        {
            if (skip == null) return false;
            try
            {
                foreach (string sub in Directory.GetDirectories(dir))
                    if (Skips(skip, sub)) return true;
                foreach (string file in Directory.GetFiles(dir))
                    if (Skips(skip, file)) return true;
            }
            catch
            {
            }
            return false;
        }

        /// <summary>Carpeta excluida sin ninguna excepción dentro.</summary>
        private static bool SkipWhole(string dir, IList<string> patterns)
        {
            if (!PathPatterns.IsExcluded(dir, patterns)) return false;
            for (int i = 0; i < patterns.Count; i++)
            {
                string p = patterns[i];
                if (PathPatterns.IsException(p) &&
                    PathPatterns.CouldMatchBelow(dir, p.Substring(PathPatterns.ExceptionPrefix.Length))) return false;
            }
            return true;
        }

        /// <summary>Hay que abrirla: está excluida (con excepciones dentro) o algún patrón llega más abajo.</summary>
        private static bool NeedsSplit(string dir, IList<string> patterns)
        {
            if (PathPatterns.IsExcluded(dir, patterns)) return true;
            for (int i = 0; i < patterns.Count; i++)
            {
                string p = patterns[i];
                if (PathPatterns.IsException(p)) p = p.Substring(PathPatterns.ExceptionPrefix.Length);
                if (PathPatterns.CouldMatchBelow(dir, p)) return true;
            }
            return false;
        }

        private sealed class PendingFile
        {
            public string Path;
            public DateTime FirstUtc;
            public DateTime LastUtc;
            public DateTime NotBeforeUtc;
            public int Attempts;
            public int QuietMs = QuietMilliseconds;
            public DateTime BusySinceUtc = DateTime.MinValue;
            public int BusyDelaySeconds;
        }

        private sealed class RecentScan
        {
            public int Count;
            public DateTime LastUtc;
        }

        private sealed class CacheEntry
        {
            public long Length;
            public long LastWriteUtc;
            public long Stamp;
        }
    }

    /// <summary>Resultado de la cuarentena o el borrado de una amenaza.</summary>
    public enum ThreatActionOutcome
    {
        // En cuarentena o eliminado.
        Done,
        // El archivo ya no existía (lo eliminó otro programa).
        Gone,
        // En uso: queda en pending-quarantine.json para el reinicio.
        Pending,
        // Error.
        Failed
    }

    /// <summary>Lo que hizo <see cref="ThreatActions.Apply(AppSettings, string, string, Action{LogLevel, string})"/>.</summary>
    public sealed class ThreatApplyResult
    {
        /// <summary>False si no se actuó: límites, Windows Defender, excluido, permitido o heurística firmada.</summary>
        public bool Acted;
        /// <summary>Heurística firmada de la que ya se avisó: no se repite el aviso.</summary>
        public bool AlreadyWarned;
        /// <summary>Procesos cortados de verdad (el lanzador y los del archivo).</summary>
        public int Stopped;
        /// <summary>Notas del historial (origen y corte), o vacío.</summary>
        public string Note = string.Empty;
        /// <summary>Cuarentena o borrado (solo si <see cref="Acted"/>).</summary>
        public ThreatActionOutcome Outcome = ThreatActionOutcome.Failed;
    }

    /// <summary>
    /// Aplica la política configurada ante una amenaza detectada.
    /// </summary>
    public static class ThreatActions
    {
        /// <summary>Nota del historial: la detección es del análisis al arrancar.</summary>
        public const string NoteProcessStart = "Detectado al arrancar";

        /// <summary>
        /// Las detecciones heurísticas o de programas no deseados pueden ser
        /// falsos positivos: nunca se borran automáticamente, solo se aíslan.
        /// </summary>
        public static bool IsHeuristic(string signature)
        {
            if (string.IsNullOrEmpty(signature)) return false;
            return signature.StartsWith("Heuristics.", StringComparison.OrdinalIgnoreCase) ||
                signature.StartsWith("PUA.", StringComparison.OrdinalIgnoreCase) ||
                signature.IndexOf(".PUA.", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <summary>Acción del historial: heurística o PUA en un programa con firma válida; solo se avisa.</summary>
        public const string ActionSignedHeuristic = "aviso (programa firmado; detección heurística)";

        // Avisos ya dados (ruta, tamaño, fecha y detección): el archivo sigue en su sitio y se
        // volvería a detectar en cada arranque del programa.
        private static readonly HashSet<string> SignedWarned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private const int MaxSignedWarned = 4096;

        /// <summary>
        /// Heurística o PUA en un archivo con firma Authenticode válida: casi seguro un falso
        /// positivo. Las vías automáticas solo avisan; lo que elige el usuario se respeta.
        /// </summary>
        public static bool IsSignedHeuristic(string path, string signature)
        {
            if (!IsHeuristic(signature)) return false;
            try { return ProcessTerminator.HasValidSignature(path); }
            catch { return false; }
        }

        // True la primera vez que se avisa de ese archivo tal como está.
        private static bool FirstSignedWarning(string path, string signature)
        {
            string key;
            try
            {
                FileInfo fi = new FileInfo(path);
                key = fi.FullName + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks + "|" + signature;
            }
            catch { return true; }
            lock (SignedWarned)
            {
                if (SignedWarned.Count >= MaxSignedWarned) SignedWarned.Clear();
                return SignedWarned.Add(key);
            }
        }

        /// <summary>Acción del historial cuando la cuarentena queda pendiente (archivo en uso).</summary>
        public const string ActionPendingQuarantine = "se pondrá en cuarentena al reiniciar";
        /// <summary>Acción del historial con la política de borrar y el archivo en uso.</summary>
        public const string ActionPendingDelete = "se eliminará al reiniciar";

        /// <summary>Espera antes de reintentar la cuarentena de un archivo en uso.</summary>
        public static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(2);

        /// <summary>Corte de los procesos del archivo detectado (sustituible en las pruebas).</summary>
        public static Func<string, string, KillReport> StopProcesses = ProcessTerminator.StopForDetection;

        /// <summary>
        /// Corte confirmado por el usuario, para el reintento de un pendiente que eligió en el
        /// análisis manual (sustituible en las pruebas).
        /// </summary>
        public static Func<string, string, KillReport> StopConfirmedProcesses = ProcessTerminator.StopConfirmed;

        /// <summary>Cuarentena con nota (sustituible en las pruebas; null = la real).</summary>
        public static Func<string, string, string, QuarantineResult> Quarantine = QuarantineStore.QuarantineFile;

        /// <summary>Espera del reintento (sustituible en las pruebas).</summary>
        public static Action<TimeSpan> Wait = Thread.Sleep;

        /// <summary>
        /// Actúa sobre una detección del motor: primero corta sus procesos (según
        /// <see cref="ProcessKillPolicy"/>), luego la cuarentena o el borrado. Si el archivo
        /// sigue en uso (también si otro proceso lo tiene abierto en exclusiva) se reintenta
        /// una vez tras <see cref="RetryDelay"/> y, si aún falla, queda en
        /// <see cref="PendingQuarantine"/>, que el servicio reintenta al arrancar (nunca se
        /// programa un borrado al reiniciar por ruta). La nota del corte va al historial y,
        /// al terminar, la amenaza se anota una sola vez en el estado (RecordThreat), así el
        /// globo de la bandeja ya ve el resultado.
        /// </summary>
        public static ThreatApplyResult Apply(AppSettings settings, string path, string signature,
            Action<LogLevel, string> log)
        {
            return Apply(settings, path, signature, log, null, null);
        }

        /// <summary>
        /// Igual que la anterior, con una nota de origen para el historial
        /// (<see cref="NoteProcessStart"/>) y un corte previo (<paramref name="stopFirst"/>, el
        /// lanzador que ejecuta el archivo), que se hace tras las exclusiones y antes del corte
        /// de los procesos del archivo. Devuelve lo que se hizo.
        /// </summary>
        public static ThreatApplyResult Apply(AppSettings settings, string path, string signature,
            Action<LogLevel, string> log, string sourceNote, Func<KillReport> stopFirst)
        {
            ThreatApplyResult result = new ThreatApplyResult();
            if (FileMonitor.IsLimitsExceeded(signature)) return result;
            try
            {
                ApplyCore(settings, path, signature, log, sourceNote, stopFirst, result);
            }
            finally
            {
                if (!result.AlreadyWarned) StateStore.RecordThreat(path, signature);
            }
            return result;
        }

        private static void ApplyCore(AppSettings settings, string path, string signature,
            Action<LogLevel, string> log, string sourceNote, Func<KillReport> stopFirst, ThreatApplyResult result)
        {
            if (settings == null) settings = AppSettings.Load();
            if (DefenderPaths.IsDefenderPath(path))
            {
                if (log != null) log(LogLevel.Info, "Archivo de Windows Defender; no se actúa sobre él: " + path);
                ThreatHistory.Add(path, signature, "ignorada (archivo de Windows Defender)", string.Empty);
                return;
            }
            if (settings.IsUserExcluded(path))
            {
                if (log != null) log(LogLevel.Info, "Amenaza en ruta excluida; no se actúa sobre ella: " + path);
                ThreatHistory.Add(path, signature, "ignorada (excluida)", string.Empty);
                return;
            }
            string allowedHash;
            if (AllowList.IsAllowed(path, out allowedHash))
            {
                if (log != null) log(LogLevel.Info, "Archivo permitido por el usuario; no se actúa sobre él: " + path);
                ThreatHistory.Add(path, signature, "ignorada (permitida)", allowedHash);
                return;
            }
            if (IsSignedHeuristic(path, signature))
            {
                result.AlreadyWarned = !FirstSignedWarning(path, signature);
                if (result.AlreadyWarned) return;
                if (log != null) log(LogLevel.Warn, "Detección heurística en un programa firmado; solo se avisa: " + path);
                ThreatHistory.Add(path, signature, ThreatHistory.WithNote(ActionSignedHeuristic, sourceNote), allowedHash);
                return;
            }

            result.Acted = true;
            // Primero se corta (el lanzador, luego los procesos del archivo): así deja de estar en uso.
            KillReport first = null;
            if (stopFirst != null)
            {
                try { first = stopFirst(); }
                catch (Exception ex) { AppLog.Warn("Corte del lanzador: " + ex.Message); }
                if (first != null && !string.IsNullOrEmpty(first.Note) && log != null)
                    log(LogLevel.Info, "Corte del lanzador (" + path + "): " + first.Note);
            }
            KillReport own = StopReport(path, signature, log, false);

            List<string> notes = new List<string>();
            if (!string.IsNullOrEmpty(sourceNote)) notes.Add(sourceNote);
            if (first != null && !string.IsNullOrEmpty(first.Note)) notes.Add(first.Note);
            // Si el lanzador ya se cortó, «protegido» del resto (el propio lanzador de Windows) sobra.
            bool firstStopped = first != null && first.Stopped > 0;
            if (own != null && !string.IsNullOrEmpty(own.Note) && !(firstStopped && own.Stopped == 0 && own.Failed == 0))
                notes.Add(own.Note);
            string note = string.Join(ThreatHistory.NoteSeparator, notes.ToArray());
            result.Stopped = (first == null ? 0 : first.Stopped) + (own == null ? 0 : own.Stopped);
            result.Note = note;

            if (settings.IsDeletePolicy && !IsHeuristic(signature))
                result.Outcome = DeleteOrPend(path, signature, note, log);
            else
                result.Outcome = QuarantineOrPend(path, signature, note, log);
        }

        /// <summary>
        /// Borra el archivo (con la nota del corte en el historial). Si está en uso se reintenta
        /// una vez tras <see cref="RetryDelay"/> y, si aún falla, queda en
        /// <see cref="PendingQuarantine"/>. No comprueba exclusiones ni corta: quien llama ya
        /// lo hizo. También lo usa el diálogo del análisis manual.
        /// </summary>
        public static ThreatActionOutcome DeleteOrPend(string path, string signature, string note,
            Action<LogLevel, string> log)
        {
            return DeleteOrPend(path, signature, note, log, false);
        }

        /// <summary>
        /// Igual que la anterior; con <paramref name="userChose"/> (Borrar en el análisis manual)
        /// el pendiente guarda la elección y la confirmación, y el reintento borra y corta como
        /// eligió el usuario.
        /// </summary>
        public static ThreatActionOutcome DeleteOrPend(string path, string signature, string note,
            Action<LogLevel, string> log, bool userChose)
        {
            bool inUse;
            string error;
            bool deleted = QuarantineStore.DeleteFilePermanently(path, signature, note, out inUse, out error);
            if (!deleted && inUse && File.Exists(path))
            {
                Pause();
                deleted = QuarantineStore.DeleteFilePermanently(path, signature, note, out inUse, out error);
            }
            if (deleted)
            {
                if (log != null) log(LogLevel.Ok, "Archivo eliminado: " + path);
                return ThreatActionOutcome.Done;
            }
            if (!File.Exists(path))
            {
                NoteRemovedByOther(path, signature, note, log);
                return ThreatActionOutcome.Gone;
            }
            if (inUse)
            {
                if (userChose) PendingQuarantine.Add(path, signature, PendingItem.ActionDelete, true);
                else PendingQuarantine.Add(path, signature);
                ThreatHistory.Add(FullPath(path), signature ?? string.Empty, ThreatHistory.WithNote(ActionPendingDelete, note), string.Empty);
                // Error: la vigilancia del arranque lo anota como «en uso». Lo borra el
                // servicio al arrancar (PendingQuarantine), con la ruta verificada.
                if (log != null) log(LogLevel.Error, "El archivo está en uso; se eliminará al reiniciar: " + path);
                return ThreatActionOutcome.Pending;
            }
            if (log != null) log(LogLevel.Error, "No se pudo eliminar " + path + ": " + error);
            return ThreatActionOutcome.Failed;
        }

        /// <summary>
        /// Pone el archivo en cuarentena (con la nota del corte en el historial). Si está en uso
        /// se reintenta una vez tras <see cref="RetryDelay"/> y, si aún falla, queda en
        /// <see cref="PendingQuarantine"/>. No comprueba exclusiones ni corta: quien llama ya
        /// lo hizo. También lo usa el diálogo del análisis manual.
        /// </summary>
        public static ThreatActionOutcome QuarantineOrPend(string path, string signature, string note,
            Action<LogLevel, string> log)
        {
            return QuarantineOrPend(path, signature, note, log, false);
        }

        /// <summary>
        /// Igual que la anterior; con <paramref name="userChose"/> (Cuarentena en el análisis
        /// manual) el pendiente guarda la elección y la confirmación.
        /// </summary>
        public static ThreatActionOutcome QuarantineOrPend(string path, string signature, string note,
            Action<LogLevel, string> log, bool userChose)
        {
            Func<string, string, string, QuarantineResult> quarantine = QuarantineAction();
            QuarantineResult result = quarantine(path, signature, note);
            if (!result.Success && result.InUse && File.Exists(path))
            {
                Pause();
                result = quarantine(path, signature, note);
            }
            if (result.Success)
            {
                if (log != null) log(LogLevel.Ok, "Puesto en cuarentena: " + path);
                return ThreatActionOutcome.Done;
            }
            if (!File.Exists(path))
            {
                NoteRemovedByOther(path, signature, note, log);
                return ThreatActionOutcome.Gone;
            }
            if (result.InUse)
            {
                if (userChose) PendingQuarantine.Add(path, signature, PendingItem.ActionQuarantine, true);
                else PendingQuarantine.Add(path, signature);
                ThreatHistory.Add(FullPath(path), signature ?? string.Empty, ThreatHistory.WithNote(ActionPendingQuarantine, note),
                    result.Entry == null ? string.Empty : result.Entry.Sha256);
                // Error: la vigilancia del arranque lo anota como «en uso».
                if (log != null) log(LogLevel.Error, "El archivo está en uso; se pondrá en cuarentena al reiniciar: " + path);
                return ThreatActionOutcome.Pending;
            }
            if (log != null) log(LogLevel.Error, "No se pudo poner en cuarentena " + path + ": " + result.Error);
            return ThreatActionOutcome.Failed;
        }

        /// <summary>
        /// Reintento de un archivo de <see cref="PendingQuarantine"/> (el servicio, al arrancar
        /// y cada 10 min): corta y aplica la política sin volver a esperar ni apuntarlo. True
        /// si ya está resuelto (en cuarentena, borrado, desaparecido, permitido o excluido).
        /// </summary>
        public static bool RetryPending(AppSettings settings, string path, string signature)
        {
            PendingItem item = new PendingItem();
            item.Path = path;
            item.Signature = signature;
            return RetryPending(settings, item);
        }

        /// <summary>
        /// Igual que la anterior, con la elección guardada: si el usuario eligió Borrar o
        /// Cuarentena se hace eso (aunque la política diga otra cosa o sea heurística) y, si lo
        /// confirmó, se corta como él eligió (también una heurística firmada). Sin elección se
        /// sigue la política de los ajustes.
        /// </summary>
        public static bool RetryPending(AppSettings settings, PendingItem item)
        {
            if (item == null) return true;
            string path = item.Path;
            string signature = item.Signature;
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return true;
            if (settings == null) settings = AppSettings.Load();
            if (DefenderPaths.IsDefenderPath(path) || settings.IsUserExcluded(path)) return true;
            string allowedHash;
            if (AllowList.IsAllowed(path, out allowedHash)) return true;
            if (!item.UserConfirmed && string.IsNullOrEmpty(item.Action) && IsSignedHeuristic(path, signature))
            {
                AppLog.Info("Cuarentena pendiente: detección heurística en un programa firmado; no se actúa: " + path);
                return true;
            }
            string note = StopFor(path, signature, AppLog.Write, item.UserConfirmed);
            bool delete;
            if (item.Action == PendingItem.ActionDelete) delete = true;
            else if (item.Action == PendingItem.ActionQuarantine) delete = false;
            else delete = settings.IsDeletePolicy && !IsHeuristic(signature);
            if (delete)
            {
                bool inUse;
                string error;
                bool deleted = QuarantineStore.DeleteFilePermanently(path, signature, note, out inUse, out error);
                if (!deleted && File.Exists(path)) AppLog.Warn("Cuarentena pendiente: no se pudo eliminar " + path + ": " + error);
                return deleted || !File.Exists(path);
            }
            QuarantineResult result = QuarantineAction()(path, signature, note);
            if (result.Success) AppLog.Ok("Cuarentena pendiente completada: " + path);
            else if (File.Exists(path)) AppLog.Warn("Cuarentena pendiente: " + path + ": " + result.Error);
            return result.Success || !File.Exists(path);
        }

        // Corta los procesos del archivo; nunca lanza. Devuelve la nota para el historial.
        private static string StopFor(string path, string signature, Action<LogLevel, string> log)
        {
            return StopFor(path, signature, log, false);
        }

        private static string StopFor(string path, string signature, Action<LogLevel, string> log, bool userConfirmed)
        {
            KillReport report = StopReport(path, signature, log, userConfirmed);
            return report == null || report.Note == null ? string.Empty : report.Note;
        }

        // Corte de los procesos del archivo; null si no hay corte o falla.
        private static KillReport StopReport(string path, string signature, Action<LogLevel, string> log, bool userConfirmed)
        {
            Func<string, string, KillReport> stop = userConfirmed ? StopConfirmedProcesses : StopProcesses;
            if (stop == null) return null;
            try
            {
                KillReport report = stop(path, signature);
                if (report == null) return null;
                if (!string.IsNullOrEmpty(report.Note) && log != null)
                    log(LogLevel.Info, "Corte de procesos (" + path + "): " + report.Note);
                return report;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Corte de procesos: " + ex.Message);
                return null;
            }
        }

        private static Func<string, string, string, QuarantineResult> QuarantineAction()
        {
            Func<string, string, string, QuarantineResult> quarantine = Quarantine;
            if (quarantine != null) return quarantine;
            return QuarantineStore.QuarantineFile;
        }

        private static void Pause()
        {
            Action<TimeSpan> wait = Wait;
            try { if (wait != null) wait(RetryDelay); }
            catch { }
        }

        private static string FullPath(string path)
        {
            try { return Path.GetFullPath(path); }
            catch { return path; }
        }

        /// <summary>
        /// El archivo desapareció antes de poder actuar: lo normal es que Windows
        /// Defender lo detectara a la vez y lo eliminara. No es un error.
        /// </summary>
        private static void NoteRemovedByOther(string path, string signature, string note, Action<LogLevel, string> log)
        {
            if (log != null)
                log(LogLevel.Info, "El archivo ya no existe; probablemente lo eliminó Windows Defender: " + path);
            ThreatHistory.Add(path, signature, ThreatHistory.WithNote("eliminada por otro programa", note), string.Empty);
        }
    }

    /// <summary>
    /// Análisis completos pendientes por carpeta: como mucho uno por carpeta cada
    /// <c>cooldown</c>. Las peticiones de una carpeta que ya tiene uno pendiente se
    /// juntan con él. No es seguro entre hilos: quien lo usa pone su candado.
    /// </summary>
    public sealed class RescanThrottle
    {
        private readonly TimeSpan _cooldown;
        private readonly Func<DateTime> _clock;
        private readonly List<string> _pending = new List<string>();
        private readonly Dictionary<string, DateTime> _lastRun =
            new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        public RescanThrottle(TimeSpan cooldown, Func<DateTime> clock)
        {
            _cooldown = cooldown;
            _clock = clock ?? delegate { return DateTime.UtcNow; };
        }

        public int PendingCount { get { return _pending.Count; } }

        /// <summary>Pide un análisis completo. Devuelve false si ya había uno pendiente.</summary>
        public bool Request(string root)
        {
            if (string.IsNullOrEmpty(root) || Contains(root)) return false;
            _pending.Add(root);
            return true;
        }

        /// <summary>Hora (UTC) a partir de la que la carpeta puede volver a analizarse entera.</summary>
        public DateTime NextAllowedUtc(string root)
        {
            DateTime last;
            if (root == null || !_lastRun.TryGetValue(root, out last)) return DateTime.MinValue;
            return last + _cooldown;
        }

        /// <summary>
        /// Una carpeta pendiente cuyo periodo ya pasó (se quita de pendientes y se anota
        /// la hora), o null si ninguna puede analizarse todavía.
        /// </summary>
        public string TakeDue()
        {
            DateTime now = _clock();
            for (int i = 0; i < _pending.Count; i++)
            {
                string root = _pending[i];
                if (now < NextAllowedUtc(root)) continue;
                _pending.RemoveAt(i);
                _lastRun[root] = now;
                return root;
            }
            return null;
        }

        /// <summary>La carpeta ya no se vigila: se olvida lo pendiente (no la hora del último análisis).</summary>
        public void Forget(string root)
        {
            for (int i = _pending.Count - 1; i >= 0; i--)
                if (string.Equals(_pending[i], root, StringComparison.OrdinalIgnoreCase)) _pending.RemoveAt(i);
        }

        /// <summary>Solo quedan pendientes las carpetas de la lista.</summary>
        public void Keep(IList<string> roots)
        {
            for (int i = _pending.Count - 1; i >= 0; i--)
            {
                bool keep = false;
                if (roots != null)
                    for (int j = 0; j < roots.Count && !keep; j++)
                        keep = string.Equals(_pending[i], roots[j], StringComparison.OrdinalIgnoreCase);
                if (!keep) _pending.RemoveAt(i);
            }
        }

        private bool Contains(string root)
        {
            for (int i = 0; i < _pending.Count; i++)
                if (string.Equals(_pending[i], root, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
    }
}
