using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace ClamGuard
{
    public enum CanaryState
    {
        Intact,
        Missing,
        Modified,
        // No se pudo leer (bloqueada en exclusiva, error de la nube, permisos...):
        // no es prueba de nada; se vuelve a mirar en el siguiente evento o verificación.
        Unreadable
    }

    /// <summary>
    /// Archivos trampa ocultos que se colocan en las carpetas vigiladas. Guarda en un
    /// manifiesto la ruta y el SHA-256 de cada uno para poder detectar si se tocan.
    /// El contenido es determinista por (etiqueta, ruta): recrear una trampa o
    /// restaurar una copia antigua da los mismos bytes.
    /// Seguro para usar desde varios hilos (un cerrojo por instancia).
    /// </summary>
    public sealed class CanaryStore
    {
        private const string Prefix = "ClamGuard-no-tocar-";
        // Esperas tras no poder crear las trampas de una carpeta: 1 h, 6 h y 24 h.
        private static readonly TimeSpan[] CreateBackoff = new TimeSpan[]
        {
            TimeSpan.FromHours(1), TimeSpan.FromHours(6), TimeSpan.FromHours(24)
        };

        private sealed class Backoff
        {
            public int Step;
            public DateTime Until;
        }

        private readonly object _sync = new object();
        private readonly string _manifestPath;
        private readonly string _machineTag;
        // ruta (sin distinguir mayúsculas) -> SHA-256 esperado
        private readonly Dictionary<string, string> _entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        // carpeta normalizada -> espera antes de volver a intentar crear sus trampas
        private readonly Dictionary<string, Backoff> _backoff = new Dictionary<string, Backoff>(StringComparer.OrdinalIgnoreCase);
        // trampas antiguas propias que no se pudieron borrar (se avisa una sola vez)
        private readonly HashSet<string> _staleWarned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private Func<DateTime> _clock;

        public CanaryStore(string manifestPath, string machineTag)
        {
            _manifestPath = manifestPath;
            _machineTag = string.IsNullOrEmpty(machineTag) ? "PC" : machineTag;
            LoadManifest();
        }

        /// <summary>Reloj (UTC) de las esperas de creación; las pruebas lo sustituyen.</summary>
        public Func<DateTime> UtcNow
        {
            get { lock (_sync) { return _clock; } }
            set { lock (_sync) { _clock = value; } }
        }

        public string Tag
        {
            get { return _machineTag; }
        }

        /// <summary>
        /// Nombre del equipo saneado más un sufijo único por equipo (4 hex del SHA-256
        /// de MachineGuid): dos equipos con el mismo nombre no se pisan las trampas.
        /// </summary>
        public static string MachineTag()
        {
            string name;
            try { name = Environment.MachineName; }
            catch { name = null; }
            StringBuilder sb = new StringBuilder();
            if (name != null)
            {
                for (int i = 0; i < name.Length; i++)
                {
                    char c = name[i];
                    bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
                    sb.Append(ok ? c : '-');
                }
            }
            string tag = sb.Length == 0 ? "PC" : sb.ToString();
            string suffix = MachineSuffix();
            return suffix == null ? tag : tag + "-" + suffix;
        }

        // Primeros 4 hex del SHA-256 de MachineGuid (vista de 64 bits), o null si no se puede leer.
        private static string MachineSuffix()
        {
            try
            {
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (RegistryKey key = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography"))
                {
                    if (key == null) return null;
                    string guid = key.GetValue("MachineGuid") as string;
                    if (string.IsNullOrEmpty(guid)) return null;
                    using (SHA256 sha = SHA256.Create())
                    {
                        return QuarantineStore.ToHex(sha.ComputeHash(Encoding.UTF8.GetBytes(guid))).Substring(0, 4);
                    }
                }
            }
            catch
            {
                return null;
            }
        }

        public static string[] CanaryNames(string machineTag)
        {
            return new string[]
            {
                "!!!" + Prefix + machineTag + ".docx",
                "~~~" + Prefix + machineTag + ".xlsx"
            };
        }

        public static bool IsCanaryName(string fileName)
        {
            if (string.IsNullOrEmpty(fileName)) return false;
            // Forma exacta: !!!Prefijo-ETIQUETA.docx o ~~~Prefijo-ETIQUETA.xlsx (etiqueta no vacía).
            string ext;
            if (fileName.StartsWith("!!!" + Prefix, StringComparison.OrdinalIgnoreCase)) ext = ".docx";
            else if (fileName.StartsWith("~~~" + Prefix, StringComparison.OrdinalIgnoreCase)) ext = ".xlsx";
            else return false;
            if (!fileName.EndsWith(ext, StringComparison.OrdinalIgnoreCase)) return false;
            int start = 3 + Prefix.Length;
            int end = fileName.Length - ext.Length;
            if (end <= start) return false;
            for (int i = start; i < end; i++)
            {
                char c = fileName[i];
                bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
                if (!ok) return false;
            }
            return true;
        }

        public bool IsOwnCanary(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string name = Path.GetFileName(path);
            string[] own = CanaryNames(_machineTag);
            for (int i = 0; i < own.Length; i++)
                if (string.Equals(name, own[i], StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public bool IsForeignCanary(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            return IsCanaryName(Path.GetFileName(path)) && !IsOwnCanary(path);
        }

        public static List<string> CanaryRoots(List<string> monitorPaths)
        {
            List<string> result = new List<string>();
            if (monitorPaths == null) return result;
            for (int i = 0; i < monitorPaths.Count; i++)
            {
                string p = monitorPaths[i];
                if (string.IsNullOrEmpty(p)) continue;
                string last = Path.GetFileName(p.TrimEnd('\\', '/'));
                if (string.Equals(last, "Temp", StringComparison.OrdinalIgnoreCase)) continue;
                result.Add(p);
            }
            return result;
        }

        public List<string> Ensure(List<string> roots)
        {
            return Ensure(roots, null);
        }

        /// <summary>
        /// Coloca las trampas que falten en las carpetas dadas (salvo las de
        /// <paramref name="skip"/>, p. ej. borrados pendientes de decisión) y retira las
        /// trampas propias con el formato de nombre antiguo. Si una carpeta no admite
        /// trampas, no se reintenta en 1 h, luego 6 h y luego 24 h.
        /// </summary>
        public List<string> Ensure(List<string> roots, ICollection<string> skip)
        {
            List<string> existing = new List<string>();
            if (roots == null) return existing;
            lock (_sync)
            {
                DateTime now = Now();
                string[] names = CanaryNames(_machineTag);
                bool changed = RemoveStaleEntries();
                for (int r = 0; r < roots.Count; r++)
                {
                    string root = roots[r];
                    try
                    {
                        if (string.IsNullOrEmpty(root) || !Directory.Exists(root))
                        {
                            AppLog.Warn("Trampas: la carpeta no existe, se omite: " + root);
                            continue;
                        }
                        string key = NormalizeRoot(root);
                        Backoff backoff;
                        _backoff.TryGetValue(key, out backoff);
                        if (backoff != null && now < backoff.Until)
                        {
                            // En espera: no se intenta crear nada; se informa de las que ya hay.
                            for (int n = 0; n < names.Length; n++)
                            {
                                string path = Path.Combine(root, names[n]);
                                if (_entries.ContainsKey(path) && File.Exists(path)) existing.Add(path);
                            }
                            continue;
                        }

                        string firstError = null;
                        for (int n = 0; n < names.Length; n++)
                        {
                            string path = Path.Combine(root, names[n]);
                            if (skip != null && skip.Contains(path)) continue;
                            try
                            {
                                if (EnsureOne(path)) changed = true;
                                existing.Add(path);
                            }
                            catch (Exception ex)
                            {
                                if (firstError == null) firstError = ex.Message;
                            }
                        }

                        if (firstError != null)
                        {
                            int step = backoff == null ? 1 : Math.Min(backoff.Step + 1, CreateBackoff.Length);
                            bool newStep = backoff == null || step != backoff.Step;
                            if (backoff == null) { backoff = new Backoff(); _backoff[key] = backoff; }
                            backoff.Step = step;
                            backoff.Until = now + CreateBackoff[step - 1];
                            if (newStep)
                            {
                                AppLog.Warn("Trampas: no se pudieron crear en " + root + ": " + firstError +
                                    " Se reintentará dentro de " + (int)CreateBackoff[step - 1].TotalHours + " h." +
                                    " Si la carpeta está protegida por el acceso controlado a carpetas de Windows, añade ClamGuard.exe a las aplicaciones permitidas.");
                            }
                        }
                        else if (backoff != null)
                        {
                            _backoff.Remove(key);
                            AppLog.Info("Trampas: ya se pudieron crear en " + root + ".");
                        }
                    }
                    catch (Exception ex)
                    {
                        AppLog.Warn("Trampas: carpeta no usable " + root + ": " + ex.Message);
                    }
                }
                if (changed) SaveManifest();
            }
            return existing;
        }

        /// <summary>Hasta cuándo (UTC) no se reintenta crear trampas en la carpeta; MinValue si no hay espera.</summary>
        public DateTime CreateBackoffUntil(string root)
        {
            lock (_sync)
            {
                Backoff b;
                if (string.IsNullOrEmpty(root) || !_backoff.TryGetValue(NormalizeRoot(root), out b)) return DateTime.MinValue;
                return b.Until;
            }
        }

        // Crea o adopta una trampa. Devuelve true si cambió el manifiesto. Lanza si no se puede crear.
        private bool EnsureOne(string path)
        {
            string expected = ExpectedHash(path);
            if (!File.Exists(path))
            {
                _entries[path] = WriteCanary(path);
                return true;
            }
            if (_entries.ContainsKey(path)) return false;

            // Existe pero no está en el manifiesto (manifiesto perdido, carpeta sincronizada...):
            // con el contenido esperado se adopta; con otro se reescribe (el nombre es nuestro).
            string actual = null;
            try { actual = HashFile(path); }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
            catch (IOException) { actual = null; }
            catch (UnauthorizedAccessException) { actual = null; }
            if (actual != null && !string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
            {
                DeleteQuietly(path);
                _entries[path] = WriteCanary(path);
                return true;
            }
            // Igual que la esperada, o ilegible por ahora: se espera ese contenido.
            _entries[path] = expected;
            return true;
        }

        // Trampas propias del formato de nombre antiguo (otra etiqueta) que figuran en el
        // manifiesto: son nuestras, así que se borran. Se llama con _sync tomado.
        private bool RemoveStaleEntries()
        {
            List<string> stale = null;
            foreach (string path in _entries.Keys)
            {
                string name;
                try { name = Path.GetFileName(path); }
                catch { continue; }
                if (!IsOwnCanary(path) && IsCanaryName(name))
                {
                    if (stale == null) stale = new List<string>();
                    stale.Add(path);
                }
            }
            if (stale == null) return false;
            bool changed = false;
            for (int i = 0; i < stale.Count; i++)
            {
                try
                {
                    DeleteQuietly(stale[i]);
                    _entries.Remove(stale[i]);
                    _staleWarned.Remove(stale[i]);
                    changed = true;
                    AppLog.Info("Trampas: se retira la trampa antigua " + stale[i] + ".");
                }
                catch (Exception ex)
                {
                    if (_staleWarned.Add(stale[i]))
                        AppLog.Warn("Trampas: no se pudo retirar la trampa antigua " + stale[i] + ": " + ex.Message);
                }
            }
            return changed;
        }

        public CanaryState Check(string path)
        {
            string error;
            return Check(path, out error);
        }

        /// <summary>
        /// Estado de la trampa. Solo es Modified si se pudo leer y el contenido es otro;
        /// si no se puede leer, Unreadable (con el motivo en <paramref name="error"/>).
        /// </summary>
        public CanaryState Check(string path, out string error)
        {
            error = null;
            lock (_sync)
            {
                string expected;
                if (!_entries.TryGetValue(path, out expected)) return CanaryState.Missing;
                try
                {
                    if (!File.Exists(path)) return CanaryState.Missing;
                    return string.Equals(HashFile(path), expected, StringComparison.OrdinalIgnoreCase)
                        ? CanaryState.Intact : CanaryState.Modified;
                }
                catch (FileNotFoundException) { return CanaryState.Missing; }
                catch (DirectoryNotFoundException) { return CanaryState.Missing; }
                catch (Exception ex)
                {
                    // Bloqueo exclusivo, error del proveedor de la nube, permisos...
                    error = ex.Message;
                    return CanaryState.Unreadable;
                }
            }
        }

        public void Recreate(string path)
        {
            lock (_sync)
            {
                try
                {
                    DeleteQuietly(path);
                    _entries[path] = WriteCanary(path);
                    SaveManifest();
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Trampas: no se pudo recrear " + path + ": " + ex.Message);
                }
            }
        }

        public void RemoveAll()
        {
            lock (_sync)
            {
                foreach (string path in _entries.Keys)
                {
                    try { DeleteQuietly(path); }
                    catch (Exception ex) { AppLog.Warn("Trampas: no se pudo borrar " + path + ": " + ex.Message); }
                }
                _entries.Clear();
                _backoff.Clear();
                try { if (File.Exists(_manifestPath)) File.Delete(_manifestPath); }
                catch (Exception ex) { AppLog.Warn("Trampas: no se pudo borrar el manifiesto: " + ex.Message); }
            }
        }

        public List<string> All()
        {
            lock (_sync) { return new List<string>(_entries.Keys); }
        }

        private DateTime Now()
        {
            Func<DateTime> clock = _clock;
            if (clock == null) return DateTime.UtcNow;
            try { return clock(); }
            catch { return DateTime.UtcNow; }
        }

        private static string NormalizeRoot(string root)
        {
            return root == null ? string.Empty : root.TrimEnd('\\', '/');
        }

        private static void DeleteQuietly(string path)
        {
            if (!File.Exists(path)) return;
            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
        }

        // Crea la trampa (oculta, sin atributo de sistema) y devuelve su SHA-256.
        private string WriteCanary(string path)
        {
            byte[] data = CanaryContent(_machineTag, path);
            File.WriteAllBytes(path, data);
            File.SetAttributes(path, FileAttributes.Hidden);
            return Hex(data);
        }

        private string ExpectedHash(string path)
        {
            return Hex(CanaryContent(_machineTag, path));
        }

        /// <summary>
        /// Contenido de la trampa: cabecera ZIP (docx y xlsx son ZIP) y bytes derivados
        /// del SHA-256 de "etiqueta|ruta completa en minúsculas"; de 4 a 7 KB.
        /// </summary>
        private static byte[] CanaryContent(string tag, string path)
        {
            string full;
            try { full = Path.GetFullPath(path); }
            catch { full = path; }
            using (SHA256 sha = SHA256.Create())
            {
                byte[] seed = sha.ComputeHash(Encoding.UTF8.GetBytes(tag + "|" + full.ToLowerInvariant()));
                byte[] data = new byte[4096 + 1024 * (seed[0] % 4)];
                byte[] input = new byte[seed.Length + 4];
                Buffer.BlockCopy(seed, 0, input, 0, seed.Length);
                int offset = 0;
                for (int block = 0; offset < data.Length; block++)
                {
                    input[seed.Length] = (byte)block;
                    input[seed.Length + 1] = (byte)(block >> 8);
                    input[seed.Length + 2] = (byte)(block >> 16);
                    input[seed.Length + 3] = (byte)(block >> 24);
                    byte[] chunk = sha.ComputeHash(input);
                    int n = Math.Min(chunk.Length, data.Length - offset);
                    Buffer.BlockCopy(chunk, 0, data, offset, n);
                    offset += n;
                }
                data[0] = 0x50; data[1] = 0x4B; data[2] = 0x03; data[3] = 0x04;
                return data;
            }
        }

        // Se abre compartiendo lectura, escritura y borrado para no estorbar a nadie.
        // Si otro proceso la tiene bloqueada en exclusiva, la apertura falla y Check()
        // la da por ilegible (Unreadable): se vuelve a mirar más tarde.
        private static string HashFile(string path)
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete))
            using (MemoryStream ms = new MemoryStream())
            {
                fs.CopyTo(ms);
                return Hex(ms.ToArray());
            }
        }

        private static string Hex(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
            {
                return QuarantineStore.ToHex(sha.ComputeHash(data));
            }
        }

        private void LoadManifest()
        {
            try
            {
                if (!File.Exists(_manifestPath)) return;
                string[] lines = File.ReadAllLines(_manifestPath, Encoding.UTF8);
                for (int i = 0; i < lines.Length; i++)
                {
                    int tab = lines[i].IndexOf('\t');
                    if (tab <= 0 || tab >= lines[i].Length - 1) continue;
                    _entries[lines[i].Substring(tab + 1)] = lines[i].Substring(0, tab);
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Trampas: no se pudo leer el manifiesto: " + ex.Message);
            }
        }

        private void SaveManifest()
        {
            try
            {
                string dir = Path.GetDirectoryName(_manifestPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                StringBuilder sb = new StringBuilder();
                foreach (KeyValuePair<string, string> kv in _entries)
                    sb.Append(kv.Value).Append('\t').Append(kv.Key).Append("\r\n");
                File.WriteAllText(_manifestPath, sb.ToString(), new UTF8Encoding(false));
            }
            catch (Exception ex)
            {
                AppLog.Warn("Trampas: no se pudo guardar el manifiesto: " + ex.Message);
            }
        }
    }
}
