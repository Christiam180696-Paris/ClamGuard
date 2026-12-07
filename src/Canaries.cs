using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace ClamGuard
{
    public enum CanaryState
    {
        Intact,
        Missing,
        Modified
    }

    /// <summary>
    /// Archivos trampa ocultos que se colocan en las carpetas vigiladas. Guarda en un
    /// manifiesto la ruta y el SHA-256 de cada uno para poder detectar si se tocan.
    /// Seguro para usar desde varios hilos (un cerrojo por instancia).
    /// </summary>
    public sealed class CanaryStore
    {
        private const string Prefix = "ClamGuard-no-tocar-";
        private readonly object _sync = new object();
        private readonly string _manifestPath;
        private readonly string _machineTag;
        // ruta (sin distinguir mayúsculas) -> SHA-256 esperado
        private readonly Dictionary<string, string> _entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public CanaryStore(string manifestPath, string machineTag)
        {
            _manifestPath = manifestPath;
            _machineTag = string.IsNullOrEmpty(machineTag) ? "PC" : machineTag;
            LoadManifest();
        }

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
            return sb.Length == 0 ? "PC" : sb.ToString();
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
            List<string> existing = new List<string>();
            if (roots == null) return existing;
            lock (_sync)
            {
                string[] names = CanaryNames(_machineTag);
                bool changed = false;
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
                        for (int n = 0; n < names.Length; n++)
                        {
                            string path = Path.Combine(root, names[n]);
                            try
                            {
                                if (!File.Exists(path))
                                {
                                    _entries[path] = WriteCanary(path);
                                    changed = true;
                                }
                                else if (!_entries.ContainsKey(path))
                                {
                                    _entries[path] = HashFile(path);
                                    changed = true;
                                }
                                existing.Add(path);
                            }
                            catch (Exception ex)
                            {
                                AppLog.Warn("Trampas: no se pudo crear " + path + ": " + ex.Message);
                            }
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

        public CanaryState Check(string path)
        {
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
                    AppLog.Warn("Trampas: no se pudo comprobar " + path + ": " + ex.Message);
                    return CanaryState.Modified;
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
                try { if (File.Exists(_manifestPath)) File.Delete(_manifestPath); }
                catch (Exception ex) { AppLog.Warn("Trampas: no se pudo borrar el manifiesto: " + ex.Message); }
            }
        }

        public List<string> All()
        {
            lock (_sync) { return new List<string>(_entries.Keys); }
        }

        private static void DeleteQuietly(string path)
        {
            if (!File.Exists(path)) return;
            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
        }

        // Crea la trampa (oculta, sin atributo de sistema) y devuelve su SHA-256.
        private static string WriteCanary(string path)
        {
            byte[] data = new byte[4096 + 1024 * (Math.Abs(path.GetHashCode()) % 4)];
            using (RandomNumberGenerator rng = RandomNumberGenerator.Create()) { rng.GetBytes(data); }
            // Cabecera plausible: docx y xlsx son contenedores ZIP.
            data[0] = 0x50; data[1] = 0x4B; data[2] = 0x03; data[3] = 0x04;
            File.WriteAllBytes(path, data);
            File.SetAttributes(path, FileAttributes.Hidden);
            return Hex(data);
        }

        // Se abre compartiendo lectura, escritura y borrado para no estorbar a nadie.
        // Si otro proceso la tiene bloqueada en exclusiva, la apertura falla y Check()
        // la trata como modificada: ningún programa legítimo bloquea una trampa.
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
