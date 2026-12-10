using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace ClamGuard
{
    /// <summary>Unidad USB con letra: un pendrive o un disco externo.</summary>
    public sealed class UsbVolume
    {
        public string Root;
        public string Serial;
        /// <summary>Disco fijo conectado por USB (no extraíble para Windows).</summary>
        public bool IsFixed;
        public string Label;
    }

    /// <summary>
    /// Detecta unidades USB nuevas (extraíbles y discos fijos en bus USB) y las
    /// analiza por completo. Mientras están conectadas, y solo si sus avisos de
    /// expulsión quedaron registrados, sus raíces están en <see cref="ConnectedRoots"/>
    /// para que el residente las vigile: un vigilante sin esos avisos haría fallar la
    /// expulsión segura («dispositivo en uso»).
    /// </summary>
    public sealed class RemovableDriveWatcher
    {
        private readonly Func<AppSettings> _settings;
        private readonly CancellationToken _token;
        private readonly HashSet<string> _known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly object _sync = new object();
        private readonly object _pollSync = new object();
        private List<string> _connected = new List<string>();
        // Unidades presentes en la última revisión, las que se están expulsando
        // (fuera de la vigilancia hasta que se retiren o falle la expulsión) y las
        // registradas en el notificador de expulsión.
        private List<string> _present = new List<string>();
        private readonly HashSet<string> _ejecting = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _tracked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // Unidades cuyo registro falló (anotado una vez mientras sigan conectadas).
        private readonly HashSet<string> _trackWarned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private bool _noNotifierWarned;
        private IDeviceRemovalNotifier _notifier;
        private string _fixedSignature;
        private HashSet<string> _usbFixedRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private Thread _thread;
        private volatile bool _running;

        /// <summary>Unidades USB presentes. Por defecto, DriveInfo más WMI; las pruebas la sustituyen.</summary>
        public Func<IList<UsbVolume>> VolumeSource;
        /// <summary>Análisis de una unidad recién conectada. Las pruebas lo sustituyen.</summary>
        public Action<UsbVolume> ScanAction;
        /// <summary>Cambió la lista de unidades conectadas.</summary>
        public event EventHandler RootsChanged;

        public RemovableDriveWatcher(Func<AppSettings> settings, CancellationToken token)
        {
            _settings = settings;
            _token = token;
            VolumeSource = DefaultVolumes;
            ScanAction = ScanVolume;
        }

        /// <summary>
        /// Avisos de expulsión segura. Al pedir Windows la expulsión de una unidad,
        /// sale de <see cref="ConnectedRoots"/> y se avisa con <see cref="RootsChanged"/>
        /// antes de responder; si la expulsión falla, vuelve. Las pruebas usan uno falso.
        /// </summary>
        public IDeviceRemovalNotifier RemovalNotifier
        {
            get { return _notifier; }
            set
            {
                if (_notifier != null)
                {
                    _notifier.QueryRemove -= OnQueryRemove;
                    _notifier.QueryRemoveFailed -= OnQueryRemoveFailed;
                    _notifier.RemoveComplete -= OnRemoveComplete;
                }
                lock (_sync) { _tracked.Clear(); }
                _notifier = value;
                if (_notifier != null)
                {
                    _notifier.QueryRemove += OnQueryRemove;
                    _notifier.QueryRemoveFailed += OnQueryRemoveFailed;
                    _notifier.RemoveComplete += OnRemoveComplete;
                }
            }
        }

        /// <summary>Raíces (E:\) de las unidades USB conectadas que se vigilan.</summary>
        public IList<string> ConnectedRoots
        {
            get { lock (_sync) { return _connected.ToArray(); } }
        }

        public void Start()
        {
            if (_running) return;
            _running = true;
            _thread = new Thread(Work);
            _thread.IsBackground = true;
            _thread.Name = "ClamGuard removable drives";
            _thread.Start();
        }

        public void Stop()
        {
            _running = false;
            if (_thread != null)
            {
                try { _thread.Join(TimeSpan.FromSeconds(3)); } catch { }
                _thread = null;
            }
        }

        private void Work()
        {
            while (_running && !_token.IsCancellationRequested)
            {
                try
                {
                    Poll();
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Unidades extraíbles: " + ex.Message);
                }
                if (_token.WaitHandle.WaitOne(TimeSpan.FromSeconds(15))) break;
            }
        }

        /// <summary>
        /// Revisa las unidades: analiza las nuevas, olvida las retiradas y avisa
        /// con <see cref="RootsChanged"/> si cambió la lista de conectadas. Con el
        /// análisis de unidades extraíbles desactivado no se vigila ninguna.
        /// </summary>
        public void Poll()
        {
            lock (_pollSync)
            {
                List<string> roots = new List<string>();
                AppSettings settings = _settings();
                if (settings != null && settings.ScanRemovableDrives)
                {
                    IList<UsbVolume> volumes = VolumeSource == null ? null : VolumeSource();
                    HashSet<string> present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    List<UsbVolume> fresh = new List<UsbVolume>();
                    if (volumes != null)
                    {
                        for (int i = 0; i < volumes.Count; i++)
                        {
                            UsbVolume volume = volumes[i];
                            string root = volume == null ? null : DriveRoot(volume.Root);
                            if (root == null || IsProtectedRoot(root) || roots.Contains(root)) continue;
                            volume.Root = root;
                            roots.Add(root);
                            // Se identifica por letra y número de serie del volumen: así un
                            // USB distinto (o el mismo reconectado) se vuelve a analizar.
                            string key = root + "|" + (volume.Serial ?? "?");
                            present.Add(key);
                            lock (_sync)
                            {
                                if (_known.Add(key)) fresh.Add(volume);
                            }
                        }
                    }
                    lock (_sync)
                    {
                        // Las unidades retiradas se olvidan para analizarlas al volver.
                        _known.RemoveWhere(delegate(string k) { return !present.Contains(k); });
                    }
                    for (int i = 0; i < fresh.Count; i++)
                    {
                        try
                        {
                            if (ScanAction != null) ScanAction(fresh[i]);
                        }
                        catch (Exception ex)
                        {
                            AppLog.Error("Análisis de unidad extraíble: " + ex.Message);
                        }
                    }
                }

                roots.Sort(StringComparer.OrdinalIgnoreCase);
                List<string> toTrack = new List<string>();
                List<string> toUntrack = new List<string>();
                lock (_sync)
                {
                    _present = roots;
                    // Una unidad expulsada deja de estar «en expulsión» cuando desaparece.
                    _ejecting.RemoveWhere(delegate(string r) { return !roots.Contains(r); });
                    if (_notifier != null)
                    {
                        foreach (string r in _tracked)
                            if (!roots.Contains(r)) toUntrack.Add(r);
                        for (int i = 0; i < roots.Count; i++)
                            if (!_tracked.Contains(roots[i]) && !_ejecting.Contains(roots[i])) toTrack.Add(roots[i]);
                    }
                }
                for (int i = 0; i < toUntrack.Count; i++) Untrack(toUntrack[i]);
                // Los registros que fallaron se reintentan en cada revisión.
                for (int i = 0; i < toTrack.Count; i++) Track(toTrack[i]);
                lock (_sync)
                {
                    _trackWarned.RemoveWhere(delegate(string r) { return !roots.Contains(r); });
                }
                if (_notifier == null && roots.Count > 0 && !_noNotifierWarned)
                {
                    _noNotifierWarned = true;
                    AppLog.Warn("Sin avisos de expulsión segura: las unidades USB se analizan al conectarlas, pero no se vigilan en tiempo real.");
                }
                UpdateConnected();
            }
        }

        /// <summary>
        /// Registra los avisos de expulsión de la unidad. Solo si funciona queda en
        /// <c>_tracked</c> (y se vigila); si no, se reintenta en la siguiente revisión y
        /// se anota una sola vez.
        /// </summary>
        private bool Track(string root)
        {
            IDeviceRemovalNotifier notifier = _notifier;
            if (notifier == null) return false;
            bool ok = false;
            string reason = null;
            try
            {
                ok = notifier.Track(root);
            }
            catch (Exception ex)
            {
                reason = ex.Message;
            }
            bool warn;
            lock (_sync)
            {
                if (ok)
                {
                    _tracked.Add(root);
                    _trackWarned.Remove(root);
                    warn = false;
                }
                else
                {
                    _tracked.Remove(root);
                    warn = _trackWarned.Add(root);
                }
            }
            if (warn)
                AppLog.Warn("Avisos de expulsión de " + root + " no disponibles" + (reason == null ? "" : " (" + reason + ")") +
                    ": se analiza, pero no se vigila en tiempo real para no impedir la expulsión segura. Se reintentará.");
            return ok;
        }

        private void Untrack(string root)
        {
            IDeviceRemovalNotifier notifier = _notifier;
            lock (_sync) { _tracked.Remove(root); }
            if (notifier == null) return;
            try
            {
                notifier.Untrack(root);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Avisos de expulsión de " + root + ": " + ex.Message);
            }
        }

        /// <summary>
        /// Windows pide expulsar la unidad: sale de la vigilancia ya, en este hilo,
        /// para que el residente suelte su vigilante antes de responder.
        /// </summary>
        private void OnQueryRemove(string root)
        {
            string r = DriveRoot(root);
            if (r == null) return;
            lock (_sync)
            {
                if (!_present.Contains(r)) return;
                _ejecting.Add(r);
            }
            AppLog.Info("Expulsión segura de " + r + ": se deja de vigilar.");
            UpdateConnected();
        }

        private void OnQueryRemoveFailed(string root)
        {
            string r = DriveRoot(root);
            if (r == null) return;
            bool retrack;
            lock (_sync)
            {
                if (!_ejecting.Remove(r)) return;
                retrack = _present.Contains(r) && _tracked.Contains(r);
            }
            AppLog.Info("La expulsión de " + r + " no se completó; se vuelve a vigilar.");
            // Si no se puede volver a registrar, no se vigila (se reintenta en la siguiente revisión).
            if (retrack) Track(r);
            UpdateConnected();
        }

        private void OnRemoveComplete(string root)
        {
            string r = DriveRoot(root);
            if (r == null) return;
            // El registro ya no existe; sigue «en expulsión» hasta que la revisión vea que no está.
            lock (_sync)
            {
                _tracked.Remove(r);
                if (_present.Contains(r)) _ejecting.Add(r);
            }
        }

        /// <summary>Conectadas = presentes con avisos registrados, menos las que se están expulsando; avisa si cambió.</summary>
        private void UpdateConnected()
        {
            bool changed;
            lock (_sync)
            {
                List<string> roots = new List<string>();
                // Solo las que tienen avisos de expulsión registrados.
                for (int i = 0; i < _present.Count; i++)
                    if (!_ejecting.Contains(_present[i]) && _tracked.Contains(_present[i])) roots.Add(_present[i]);
                changed = !string.Equals(string.Join("|", _connected.ToArray()), string.Join("|", roots.ToArray()),
                    StringComparison.OrdinalIgnoreCase);
                if (changed) _connected = roots;
            }
            if (!changed) return;
            EventHandler handler = RootsChanged;
            if (handler == null) return;
            try
            {
                handler(this, EventArgs.Empty);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Unidades extraíbles: " + ex.Message);
            }
        }

        /// <summary>«E:\» para una raíz de unidad con letra («E:», «e:\»); null para lo demás.</summary>
        public static string DriveRoot(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length < 2 || path[1] != ':' || !char.IsLetter(path[0])) return null;
            string rest = path.Substring(2).TrimEnd('\\');
            if (rest.Length > 0) return null;
            return char.ToUpperInvariant(path[0]) + @":\";
        }

        /// <summary>La unidad del sistema y la de los datos de ClamGuard nunca se tratan como USB.</summary>
        private static bool IsProtectedRoot(string root)
        {
            return string.Equals(root, DriveRoot(SafeRoot(Environment.SystemDirectory)), StringComparison.OrdinalIgnoreCase) ||
                string.Equals(root, DriveRoot(SafeRoot(AppPaths.DataDir)), StringComparison.OrdinalIgnoreCase);
        }

        private static string SafeRoot(string path)
        {
            try { return Path.GetPathRoot(Path.GetFullPath(path)); }
            catch { return null; }
        }

        /// <summary>
        /// Carpetas vigiladas más las raíces USB conectadas, sin duplicados. No
        /// modifica <paramref name="paths"/>.
        /// </summary>
        public static List<string> MergeRoots(List<string> paths, IList<string> roots)
        {
            List<string> result = new List<string>();
            List<string> keys = new List<string>();
            if (paths != null)
            {
                for (int i = 0; i < paths.Count; i++) AddMerged(result, keys, paths[i]);
            }
            if (roots != null)
            {
                for (int i = 0; i < roots.Count; i++)
                {
                    AddMerged(result, keys, DriveRoot(roots[i]) ?? roots[i]);
                }
            }
            return result;
        }

        private static void AddMerged(List<string> result, List<string> keys, string value)
        {
            if (string.IsNullOrEmpty(value)) return;
            string key = (DriveRoot(value) ?? value).TrimEnd('\\');
            if (AppPaths.ContainsPath(keys, key)) return;
            keys.Add(key);
            result.Add(value);
        }

        /// <summary>
        /// Unidad que cuenta como USB: extraíble, o fija con el disco en bus USB
        /// (<paramref name="usbFixedRoots"/>). Las que no están listas (sin
        /// soporte, BitLocker bloqueado) se saltan. Devuelve null si no cuenta.
        /// </summary>
        public static UsbVolume Classify(string root, DriveType type, bool isReady, string serial,
            ICollection<string> usbFixedRoots)
        {
            string letter = DriveRoot(root);
            if (letter == null || !isReady) return null;
            bool isFixed;
            if (type == DriveType.Removable) isFixed = false;
            else if (type == DriveType.Fixed && usbFixedRoots != null && usbFixedRoots.Contains(letter)) isFixed = true;
            else return null;
            UsbVolume volume = new UsbVolume();
            volume.Root = letter;
            volume.Serial = serial;
            volume.IsFixed = isFixed;
            return volume;
        }

        /// <summary>Fuente real: DriveInfo y, para los discos fijos, el bus según WMI.</summary>
        private IList<UsbVolume> DefaultVolumes()
        {
            List<UsbVolume> result = new List<UsbVolume>();
            List<DriveInfo> candidates = new List<DriveInfo>();
            List<string> serials = new List<string>();
            StringBuilder fixedSignature = new StringBuilder();
            DriveInfo[] drives = DriveInfo.GetDrives();
            for (int i = 0; i < drives.Length; i++)
            {
                try
                {
                    DriveInfo drive = drives[i];
                    DriveType type = drive.DriveType;
                    if (type != DriveType.Removable && type != DriveType.Fixed) continue;
                    string root = DriveRoot(drive.RootDirectory.FullName);
                    if (root == null || IsProtectedRoot(root) || !drive.IsReady) continue;
                    string serial = VolumeSerial(root);
                    candidates.Add(drive);
                    serials.Add(serial);
                    if (type == DriveType.Fixed) fixedSignature.Append(root).Append(serial).Append('|');
                }
                catch
                {
                }
            }

            // WMI solo se consulta cuando cambian los discos fijos presentes.
            string signature = fixedSignature.ToString();
            if (!string.Equals(signature, _fixedSignature, StringComparison.OrdinalIgnoreCase))
            {
                bool ok = true;
                _usbFixedRoots = signature.Length == 0
                    ? new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                    : UsbFixedRoots(out ok);
                // Si WMI falló del todo, se vuelve a preguntar en la siguiente vuelta.
                if (ok) _fixedSignature = signature;
            }

            for (int i = 0; i < candidates.Count; i++)
            {
                try
                {
                    DriveInfo drive = candidates[i];
                    UsbVolume volume = Classify(drive.RootDirectory.FullName, drive.DriveType, true, serials[i], _usbFixedRoots);
                    if (volume == null) continue;
                    volume.Label = drive.VolumeLabel;
                    result.Add(volume);
                }
                catch
                {
                }
            }
            return result;
        }

        /// <summary>
        /// Raíces (E:\) de las particiones de discos en bus USB: MSFT_Disk.BusType = 7
        /// y, además, Win32_DiskDrive.InterfaceType = 'USB'.
        /// </summary>
        private static HashSet<string> UsbFixedRoots(out bool ok)
        {
            HashSet<string> roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            ok = false;
            try
            {
                HashSet<long> disks = new HashSet<long>();
                foreach (System.Management.ManagementBaseObject o in WmiQuery(@"root\Microsoft\Windows\Storage",
                    "SELECT Number, BusType FROM MSFT_Disk"))
                {
                    using (o)
                    {
                        if (o["BusType"] != null && Convert.ToInt64(o["BusType"]) == 7 && o["Number"] != null)
                            disks.Add(Convert.ToInt64(o["Number"]));
                    }
                }
                if (disks.Count > 0)
                {
                    foreach (System.Management.ManagementBaseObject o in WmiQuery(@"root\Microsoft\Windows\Storage",
                        "SELECT DiskNumber, DriveLetter FROM MSFT_Partition"))
                    {
                        using (o)
                        {
                            if (o["DiskNumber"] == null || o["DriveLetter"] == null) continue;
                            if (!disks.Contains(Convert.ToInt64(o["DiskNumber"]))) continue;
                            char letter = (char)Convert.ToUInt16(o["DriveLetter"]);
                            string root = DriveRoot(letter + ":");
                            if (root != null) roots.Add(root);
                        }
                    }
                }
                ok = true;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Discos USB (MSFT_Disk): " + ex.Message);
            }

            try
            {
                foreach (System.Management.ManagementBaseObject disk in WmiQuery(@"root\cimv2",
                    "SELECT DeviceID FROM Win32_DiskDrive WHERE InterfaceType = 'USB'"))
                {
                    using (disk)
                    {
                        string diskId = Convert.ToString(disk["DeviceID"]);
                        if (string.IsNullOrEmpty(diskId)) continue;
                        foreach (System.Management.ManagementBaseObject part in WmiQuery(@"root\cimv2",
                            "ASSOCIATORS OF {Win32_DiskDrive.DeviceID=\"" + WqlEscape(diskId) +
                            "\"} WHERE AssocClass = Win32_DiskDriveToDiskPartition"))
                        {
                            using (part)
                            {
                                string partId = Convert.ToString(part["DeviceID"]);
                                if (string.IsNullOrEmpty(partId)) continue;
                                foreach (System.Management.ManagementBaseObject logical in WmiQuery(@"root\cimv2",
                                    "ASSOCIATORS OF {Win32_DiskPartition.DeviceID=\"" + WqlEscape(partId) +
                                    "\"} WHERE AssocClass = Win32_LogicalDiskToPartition"))
                                {
                                    using (logical)
                                    {
                                        string root = DriveRoot(Convert.ToString(logical["DeviceID"]));
                                        if (root != null) roots.Add(root);
                                    }
                                }
                            }
                        }
                    }
                }
                ok = true;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Discos USB (Win32_DiskDrive): " + ex.Message);
            }
            return roots;
        }

        /// <summary>Clave entre comillas dobles de una ruta de objeto WMI (con comillas simples, WMI responde «No encontrado»).</summary>
        private static string WqlEscape(string value)
        {
            return value.Replace(@"\", @"\\").Replace("\"", "\\\"");
        }

        private static List<System.Management.ManagementBaseObject> WmiQuery(string scopePath, string wql)
        {
            List<System.Management.ManagementBaseObject> list = new List<System.Management.ManagementBaseObject>();
            System.Management.ManagementScope scope = new System.Management.ManagementScope(scopePath);
            scope.Options.Timeout = TimeSpan.FromSeconds(15);
            System.Management.EnumerationOptions options = new System.Management.EnumerationOptions();
            options.Timeout = TimeSpan.FromSeconds(15);
            options.ReturnImmediately = true;
            options.Rewindable = false;
            using (System.Management.ManagementObjectSearcher searcher = new System.Management.ManagementObjectSearcher(
                scope, new System.Management.ObjectQuery(wql), options))
            using (System.Management.ManagementObjectCollection results = searcher.Get())
            {
                foreach (System.Management.ManagementBaseObject o in results) list.Add(o);
            }
            return list;
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeInformationW(string root, StringBuilder name, int nameSize, out uint serial,
            out uint maxComponent, out uint flags, StringBuilder fileSystem, int fileSystemSize);

        private static string VolumeSerial(string root)
        {
            uint serial, maxComponent, flags;
            if (GetVolumeInformationW(root, null, 0, out serial, out maxComponent, out flags, null, 0))
                return serial.ToString("X8");
            return "?";
        }

        private void ScanVolume(UsbVolume volume)
        {
            string root = volume.Root;
            string label = string.IsNullOrEmpty(volume.Label) ? root : volume.Label + " (" + root + ")";
            AppLog.Info((volume.IsFixed ? "Disco USB externo detectado: " : "Unidad extraíble detectada: ") +
                label + ". Iniciando análisis...");

            Thread worker = new Thread(delegate()
            {
                try
                {
                    AppSettings settings = _settings();
                    List<string> targets = new List<string>();
                    targets.Add(root);
                    ScanResult result = Scanner.Scan(settings, targets, _token, null,
                        delegate(LogLevel level, string message)
                        {
                            if (level == LogLevel.Warn || level == LogLevel.Error || level == LogLevel.Threat)
                                AppLog.Write(level, message);
                        });

                    if (result.Canceled)
                    {
                        AppLog.Warn("Análisis de " + label + " cancelado.");
                        return;
                    }
                    if (result.Failed)
                    {
                        AppLog.Error("Análisis de " + label + " falló: " + result.Error);
                        return;
                    }
                    if (result.Threats.Count == 0)
                    {
                        AppLog.Ok("Unidad " + label + " limpia (" + result.FilesScanned + " archivo(s)).");
                        return;
                    }

                    AppLog.Threat("Unidad " + label + ": " + result.Threats.Count + " amenaza(s).");
                    for (int i = 0; i < result.Threats.Count; i++)
                    {
                        ScanThreat threat = result.Threats[i];
                        AppLog.Threat("AMENAZA: " + threat.Path + "  [" + threat.Signature + "]");
                        // Apply anota la amenaza (RecordThreat) al terminar, con el resultado.
                        ThreatActions.Apply(settings, threat.Path, threat.Signature, AppLog.Write);
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Error("Análisis de unidad extraíble: " + ex.Message);
                }
            });
            worker.IsBackground = true;
            worker.Name = "ClamGuard USB scan";
            worker.Start();
        }
    }
}
