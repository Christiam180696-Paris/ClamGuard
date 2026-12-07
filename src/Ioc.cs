using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Security.Cryptography;

namespace ClamGuard
{
    public sealed class IocIndicator
    {
        public string Type = string.Empty;
        public string Value = string.Empty;
        public string Source = string.Empty;
    }

    public sealed class IocMatch
    {
        public string Type = string.Empty;
        public string Indicator = string.Empty;
        public string Location = string.Empty;
        public string Source = string.Empty;
    }

    public sealed class IocProgress
    {
        public string Stage = string.Empty;
        public int Percent;
        public bool Indeterminate;
        public long Current;
        public long Total;
        public string CurrentItem = string.Empty;
    }

    public static class IocStore
    {
        // Todas las expresiones tienen tiempo máximo: los archivos de IOCs vienen
        // de Internet y un contenido malicioso no debe poder colgar el programa.
        private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(2);
        private static readonly Regex PatternRegex =
            new Regex("\"pattern\"\\s*:\\s*\"([^\"]{1,4096})\"", RegexOptions.IgnoreCase | RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex ConditionRegex =
            new Regex("\\[\\s*([^\\]]{1,2048}?)\\s*\\]", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex CompareRegex =
            new Regex("^\\s*([^:=]{1,128}):([^=]{1,256}?)\\s*=\\s*'([^']{0,2048})'\\s*$", RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex YamlBlockRegex =
            new Regex("github:[ \\t]*\\r?\\n[ \\t]*owner:[ \\t]*(\\S+)[ \\t]*\\r?\\n[ \\t]*repo:[ \\t]*(\\S+)[ \\t]*\\r?\\n[ \\t]*branch:[ \\t]*(\\S+)[ \\t]*\\r?\\n[ \\t]*path:[ \\t]*(\\S+)",
                RegexOptions.Compiled, RegexTimeout);
        private static readonly Regex SafeSegment = new Regex("^[A-Za-z0-9._-]{1,100}$", RegexOptions.Compiled, RegexTimeout);

        private const string IndexUrl = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml";
        private const long MaxIndexBytes = 2L * 1024 * 1024;
        private const long MaxIocFileBytes = 50L * 1024 * 1024;
        private const int MaxSources = 200;
        private const int MinSubstringLength = 6;
        private const long MaxHashedFileBytes = 25L * 1024 * 1024;

        public static string IocDir
        {
            get { return Path.Combine(AppPaths.DataDir, "iocs"); }
        }

        public static void EnsureLayout()
        {
            try { AppPaths.EnsureLayout(); } catch { }
            try { if (!Directory.Exists(IocDir)) Directory.CreateDirectory(IocDir); } catch { }
        }

        public static int LocalIndicatorCount()
        {
            int n = 0;
            try
            {
                List<IocIndicator> list = LoadAll();
                n = list.Count;
            }
            catch { }
            return n;
        }

        private static readonly object CacheSync = new object();
        private static List<IocIndicator> _cache;
        private static string _cacheStamp;

        public static void InvalidateCache()
        {
            lock (CacheSync) { _cache = null; _cacheStamp = null; }
        }

        /// <summary>
        /// Carga todos los indicadores. Se guarda en memoria y solo se vuelve a
        /// leer si cambian los archivos (nombre, tamaño o fecha).
        /// </summary>
        public static List<IocIndicator> LoadAll()
        {
            EnsureLayout();
            List<string> files = new List<string>();
            try
            {
                files.AddRange(Directory.GetFiles(IocDir, "*.stix2"));
                files.AddRange(Directory.GetFiles(IocDir, "*.json"));
            }
            catch { }
            files.Sort(StringComparer.OrdinalIgnoreCase);

            StringBuilder stamp = new StringBuilder();
            for (int i = 0; i < files.Count; i++)
            {
                try
                {
                    FileInfo fi = new FileInfo(files[i]);
                    stamp.Append(fi.Name).Append('|').Append(fi.Length).Append('|').Append(fi.LastWriteTimeUtc.Ticks).Append(';');
                }
                catch { }
            }
            string currentStamp = stamp.ToString();
            lock (CacheSync)
            {
                if (_cache != null && string.Equals(_cacheStamp, currentStamp, StringComparison.Ordinal))
                    return new List<IocIndicator>(_cache);
            }

            List<IocIndicator> result = new List<IocIndicator>();
            for (int i = 0; i < files.Count; i++)
            {
                try
                {
                    FileInfo fi = new FileInfo(files[i]);
                    if (fi.Length > MaxIocFileBytes)
                    {
                        AppLog.Warn("Se ignora el archivo de IOCs " + fi.Name + " por su tamaño.");
                        continue;
                    }
                    string json = File.ReadAllText(files[i], Encoding.UTF8);
                    result.AddRange(ParseStix2(json, fi.Name));
                }
                catch (RegexMatchTimeoutException)
                {
                    AppLog.Warn("Se ignora el archivo de IOCs " + Path.GetFileName(files[i]) + ": formato no válido.");
                }
                catch { }
            }
            lock (CacheSync)
            {
                _cache = result;
                _cacheStamp = currentStamp;
            }
            return new List<IocIndicator>(result);
        }

        public static List<IocIndicator> ParseStix2(string json, string source)
        {
            List<IocIndicator> result = new List<IocIndicator>();
            if (string.IsNullOrEmpty(json)) return result;

            MatchCollection matches = PatternRegex.Matches(json);
            for (int i = 0; i < matches.Count; i++)
            {
                string pattern = matches[i].Groups[1].Value;
                MatchCollection conds = ConditionRegex.Matches(pattern);
                for (int j = 0; j < conds.Count; j++)
                {
                    string cond = conds[j].Groups[1].Value.Trim();
                    Match m = CompareRegex.Match(cond);
                    if (!m.Success) continue;

                    string left = m.Groups[1].Value.Trim().ToLowerInvariant();
                    string mid = m.Groups[2].Value.Trim().ToLowerInvariant();
                    string value = m.Groups[3].Value;

                    string type = NormalizeType(left, mid);
                    if (type == null) continue;

                    if (string.IsNullOrEmpty(value)) continue;
                    IocIndicator ind = new IocIndicator();
                    ind.Type = type;
                    ind.Value = value;
                    ind.Source = source ?? string.Empty;
                    result.Add(ind);
                }
            }
            return result;
        }

        /// <summary>
        /// Construye la URL raw.githubusercontent.com de un origen del índice de
        /// MVT, o null si algún componente no es seguro (rutas con «..»,
        /// caracteres raros, extensiones que no son de IOCs…).
        /// </summary>
        public static string BuildSourceUrl(string owner, string repo, string branch, string path)
        {
            try
            {
                if (!SafeSegment.IsMatch(owner ?? string.Empty) || !SafeSegment.IsMatch(repo ?? string.Empty) ||
                    !SafeSegment.IsMatch(branch ?? string.Empty)) return null;
                if (string.IsNullOrEmpty(path)) return null;
                string[] parts = path.Trim('/').Split('/');
                if (parts.Length == 0 || parts.Length > 10) return null;
                for (int i = 0; i < parts.Length; i++)
                {
                    if (!SafeSegment.IsMatch(parts[i]) || parts[i] == "." || parts[i] == "..") return null;
                }
                string last = parts[parts.Length - 1];
                if (!last.EndsWith(".stix2", StringComparison.OrdinalIgnoreCase) &&
                    !last.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) return null;
                return "https://raw.githubusercontent.com/" + owner + "/" + repo + "/" + branch + "/" + string.Join("/", parts);
            }
            catch (RegexMatchTimeoutException)
            {
                return null;
            }
        }

        /// <summary>
        /// Normaliza el tipo de un indicador STIX. Los hashes se escriben como
        /// file:hashes.'SHA-256' y se convierten en file:hashes.sha256.
        /// </summary>
        public static string NormalizeType(string left, string mid)
        {
            left = (left ?? string.Empty).Trim().ToLowerInvariant();
            mid = (mid ?? string.Empty).Trim().ToLowerInvariant();
            if (left.Length == 0 || mid.Length == 0) return null;
            if (mid.StartsWith("hashes."))
            {
                string algo = mid.Substring(7).Replace("'", string.Empty).Replace("\"", string.Empty)
                    .Replace("-", string.Empty).Trim();
                if (algo.Length == 0) return null;
                return left + ":hashes." + algo;
            }
            return left + ":" + mid;
        }

        public static List<string> ResolveDownloadUrls()
        {
            List<string> urls = new List<string>();
            try
            {
                string yaml = Encoding.UTF8.GetString(HttpGetLimited(IndexUrl, MaxIndexBytes, CancellationToken.None));
                MatchCollection mc = YamlBlockRegex.Matches(yaml);
                for (int i = 0; i < mc.Count && urls.Count < MaxSources; i++)
                {
                    string url = BuildSourceUrl(mc[i].Groups[1].Value.Trim(), mc[i].Groups[2].Value.Trim(),
                        mc[i].Groups[3].Value.Trim(), mc[i].Groups[4].Value.Trim());
                    if (url != null && !urls.Contains(url)) urls.Add(url);
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo leer el índice de IOCs de MVT: " + ex.Message);
            }

            string[] extra = new string[]
            {
                "https://raw.githubusercontent.com/Te-k/stalkerware-indicators/master/generated/stalkerware.stix2"
            };
            for (int i = 0; i < extra.Length; i++)
                if (!urls.Contains(extra[i])) urls.Add(extra[i]);

            return urls;
        }

        /// <summary>
        /// Nombre de archivo local único por origen (propietario, repositorio y
        /// archivo), para que dos orígenes con el mismo nombre no se pisen.
        /// </summary>
        public static string LocalFileName(string url)
        {
            Uri uri = new Uri(url);
            string[] parts = uri.AbsolutePath.Trim('/').Split('/');
            string owner = parts.Length > 0 ? parts[0] : "origen";
            string repo = parts.Length > 1 ? parts[1] : "repo";
            string file = parts[parts.Length - 1];
            StringBuilder sb = new StringBuilder();
            foreach (char c in owner + "__" + repo + "__" + file)
                sb.Append(char.IsLetterOrDigit(c) || c == '.' || c == '_' || c == '-' ? c : '_');
            string name = sb.ToString();
            if (!name.EndsWith(".stix2", StringComparison.OrdinalIgnoreCase) &&
                !name.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                name += ".stix2";
            return name;
        }

        /// <summary>
        /// Comprobación básica de que el contenido es un documento STIX2 en JSON.
        /// </summary>
        public static bool LooksLikeStix(string text)
        {
            if (string.IsNullOrEmpty(text)) return false;
            string trimmed = text.TrimStart();
            if (trimmed.Length == 0 || (trimmed[0] != '{' && trimmed[0] != '[')) return false;
            return text.IndexOf("\"type\"", StringComparison.Ordinal) >= 0 &&
                (text.IndexOf("\"indicator\"", StringComparison.Ordinal) >= 0 ||
                 text.IndexOf("\"bundle\"", StringComparison.Ordinal) >= 0);
        }

        public static int DownloadAll(IProgress<IocProgress> progress, CancellationToken token, Action<LogLevel, string> log)
        {
            EnsureLayout();
            List<string> urls = ResolveDownloadUrls();
            int downloaded = 0;
            int total = urls.Count;
            for (int i = 0; i < urls.Count; i++)
            {
                if (token.IsCancellationRequested) break;
                Report(progress, "Descargando IOCs (" + (i + 1) + "/" + total + ")...", (int)((double)i / Math.Max(1, total) * 100), true);
                string url = urls[i];
                string part = null;
                try
                {
                    string fileName = LocalFileName(url);
                    string dest = Path.Combine(IocDir, fileName);
                    byte[] data = HttpGetLimited(url, MaxIocFileBytes, token);
                    string text = Encoding.UTF8.GetString(data);
                    if (!LooksLikeStix(text))
                    {
                        Emit(log, LogLevel.Warn, "Se descarta " + url + ": el contenido no parece STIX2.");
                        continue;
                    }

                    // Se escribe aparte y se sustituye al final: si algo falla se
                    // conserva la versión anterior.
                    part = dest + ".part";
                    File.WriteAllBytes(part, data);
                    if (File.Exists(dest)) File.Replace(part, dest, null);
                    else File.Move(part, dest);
                    part = null;

                    // Versiones anteriores guardaban el archivo solo con su nombre.
                    string legacy = Path.Combine(IocDir, Path.GetFileName(new Uri(url).AbsolutePath));
                    if (!string.Equals(legacy, dest, StringComparison.OrdinalIgnoreCase) && File.Exists(legacy))
                    {
                        try { File.Delete(legacy); } catch { }
                    }

                    downloaded++;
                    Emit(log, LogLevel.Ok, "IOC descargado: " + fileName);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Emit(log, LogLevel.Warn, "No se pudo descargar " + url + ": " + ex.Message);
                }
                finally
                {
                    if (part != null) { try { File.Delete(part); } catch { } }
                }
            }
            InvalidateCache();
            Report(progress, "Descarga de IOCs completada.", 100, false);
            return downloaded;
        }

        /// <summary>
        /// Descarga por https con tiempo máximo y tamaño máximo.
        /// </summary>
        private static byte[] HttpGetLimited(string url, long maxBytes, CancellationToken token)
        {
            Uri uri = new Uri(url);
            if (uri.Scheme != Uri.UriSchemeHttps) throw new InvalidOperationException("Solo se permiten descargas https.");
            HttpWebRequest request = (HttpWebRequest)WebRequest.Create(uri);
            request.UserAgent = "ClamGuard/" + AppPaths.ProductVersion;
            request.Timeout = 30000;
            request.ReadWriteTimeout = 60000;
            request.AllowAutoRedirect = true;
            request.MaximumAutomaticRedirections = 3;
            using (WebResponse response = request.GetResponse())
            {
                if (response.ResponseUri == null || response.ResponseUri.Scheme != Uri.UriSchemeHttps)
                    throw new InvalidOperationException("La descarga se redirigió fuera de https.");
                if (response.ContentLength > maxBytes)
                    throw new InvalidDataException("El archivo supera el tamaño máximo permitido.");
                using (Stream input = response.GetResponseStream())
                using (MemoryStream output = new MemoryStream())
                {
                    byte[] buffer = new byte[65536];
                    int read;
                    while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        token.ThrowIfCancellationRequested();
                        if (output.Length + read > maxBytes)
                            throw new InvalidDataException("El archivo supera el tamaño máximo permitido.");
                        output.Write(buffer, 0, read);
                    }
                    return output.ToArray();
                }
            }
        }

        public static List<IocMatch> Search(
            IProgress<IocProgress> progress,
            CancellationToken token,
            Action<LogLevel, string> log,
            IEnumerable<string> scanPaths)
        {
            List<IocMatch> matches = new List<IocMatch>();
            List<IocIndicator> indicators = LoadAll();
            if (indicators.Count == 0)
            {
                Emit(log, LogLevel.Warn, "No hay IOCs descargados. Actualiza primero la base.");
                return matches;
            }

            Dictionary<string, List<string>> byType = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, HashSet<string>> seen = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < indicators.Count; i++)
            {
                IocIndicator ind = indicators[i];
                string key = ind.Type.ToLowerInvariant();
                if (!byType.ContainsKey(key))
                {
                    byType[key] = new List<string>();
                    seen[key] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                }
                if (seen[key].Add(ind.Value)) byType[key].Add(ind.Value);
            }
            bool needSha256 = byType.ContainsKey("file:hashes.sha256");
            bool needSha1 = byType.ContainsKey("file:hashes.sha1");
            bool needMd5 = byType.ContainsKey("file:hashes.md5");

            int step = 0;

            step++;
            Report(progress, "Analizando procesos en ejecución...", step * 25, true);
            try
            {
                Process[] procs = Process.GetProcesses();
                for (int i = 0; i < procs.Length; i++)
                {
                    if (token.IsCancellationRequested) break;
                    Process p = procs[i];
                    try
                    {
                        string name = p.ProcessName;
                        Report(progress, "Analizando procesos en ejecución...", 25, true, name + " (PID " + p.Id + ")");
                        CheckIndicator(matches, byType, "process:name", name, "Proceso: " + name + " (PID " + p.Id + ")", indicators);
                        try
                        {
                            string path = p.MainModule.FileName;
                            CheckIndicator(matches, byType, "file:path", path, "Proceso: " + name + " -> " + path, indicators);
                            if ((needSha256 || needSha1 || needMd5) && File.Exists(path))
                            {
                                Dictionary<string, string> hashes = ComputeHashes(path, needSha256, needSha1, needMd5);
                                foreach (KeyValuePair<string, string> h in hashes)
                                    CheckIndicator(matches, byType, "file:hashes." + h.Key, h.Value, "Proceso: " + name + " -> " + path, indicators);
                            }
                        }
                        catch { }
                    }
                    catch { }
                    finally { try { p.Dispose(); } catch { } }
                }
            }
            catch (Exception ex) { Emit(log, LogLevel.Warn, "Error analizando procesos: " + ex.Message); }

            step++;
            Report(progress, "Analizando archivos...", step * 25, true);
            List<string> paths = new List<string>();
            if (scanPaths != null)
            {
                foreach (string p in scanPaths)
                    if (!string.IsNullOrEmpty(p)) paths.Add(p);
            }
            if (paths.Count == 0)
            {
                paths.Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
                paths.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
                paths.Add(Path.GetTempPath());
                string startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
                if (!string.IsNullOrEmpty(startup)) paths.Add(startup);
            }

            foreach (string root in paths)
            {
                if (token.IsCancellationRequested) break;
                if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) continue;
                try
                {
                    IEnumerable<string> files = SafeEnumerateFiles(root);
                    foreach (string file in files)
                    {
                        if (token.IsCancellationRequested) break;
                        try
                        {
                            Report(progress, "Analizando archivos...", 50, true, file);
                            string name = Path.GetFileName(file);
                            CheckIndicator(matches, byType, "file:name", name, file, indicators);
                            CheckIndicator(matches, byType, "file:path", file, file, indicators);

                            if (needSha256 || needSha1 || needMd5)
                            {
                                try
                                {
                                    FileInfo fi = new FileInfo(file);
                                    if (fi.Length <= MaxHashedFileBytes)
                                    {
                                        Dictionary<string, string> hashes = ComputeHashes(file, needSha256, needSha1, needMd5);
                                        foreach (KeyValuePair<string, string> h in hashes)
                                            CheckIndicator(matches, byType, "file:hashes." + h.Key, h.Value, file, indicators);
                                    }
                                }
                                catch { }
                            }
                        }
                        catch { }
                    }
                }
                catch (Exception ex) { Emit(log, LogLevel.Warn, "Error analizando " + root + ": " + ex.Message); }
            }

            step++;
            Report(progress, "Analizando dominios y DNS...", step * 25, true);
            try
            {
                string hosts = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
                if (File.Exists(hosts) && new FileInfo(hosts).Length < 10L * 1024 * 1024)
                    MatchText(matches, byType, File.ReadAllText(hosts), hosts, DomainTypes, indicators);
            }
            catch { }

            try
            {
                ProcessResult r = Proc.Run("ipconfig.exe", "/displaydns", null, 30000, token);
                if (!string.IsNullOrEmpty(r.Output))
                    MatchText(matches, byType, r.Output, "Caché DNS", DomainTypes, indicators);
            }
            catch { }

            step++;
            Report(progress, "Analizando el registro de Windows...", step * 25, true);
            try
            {
                string[] regPaths = new string[]
                {
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                    @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
                };
                Microsoft.Win32.RegistryKey[] hives = new Microsoft.Win32.RegistryKey[]
                {
                    Microsoft.Win32.Registry.LocalMachine,
                    Microsoft.Win32.Registry.CurrentUser
                };
                for (int h = 0; h < hives.Length; h++)
                {
                    for (int r = 0; r < regPaths.Length; r++)
                    {
                        try
                        {
                            using (Microsoft.Win32.RegistryKey key = hives[h].OpenSubKey(regPaths[r]))
                            {
                                if (key == null) continue;
                                string[] names = key.GetValueNames();
                                for (int n = 0; n < names.Length; n++)
                                {
                                    string val = key.GetValue(names[n]) as string;
                                    if (string.IsNullOrEmpty(val)) continue;
                                    string location = "Registro: " + hives[h].Name + "\\" + regPaths[r] + " -> " + names[n];
                                    MatchText(matches, byType, names[n] + " " + val, location, RegistryTypes, indicators);
                                }
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }

            Report(progress, "Búsqueda de IOCs completada.", 100, false);
            Emit(log, LogLevel.Info, "Búsqueda de IOCs finalizada: " + matches.Count + " coincidencia(s).");
            return matches;
        }

        private static readonly string[] DomainTypes = new string[] { "domain-name:value", "url:value" };
        private static readonly string[] RegistryTypes = new string[]
        {
            "domain-name:value", "url:value", "file:name", "file:path", "process:name"
        };

        /// <summary>
        /// Indica si un indicador es lo bastante largo para buscarlo como
        /// subcadena dentro de otro texto sin provocar falsos positivos masivos.
        /// </summary>
        public static bool IsUsableForSubstring(string indicator)
        {
            return !string.IsNullOrEmpty(indicator) && indicator.Trim().Length >= MinSubstringLength;
        }

        /// <summary>
        /// Regla de coincidencia por tipo:
        /// - hashes: igualdad exacta;
        /// - nombres de archivo y de proceso: igualdad (sin distinguir mayúsculas);
        /// - rutas, dominios y URL: subcadena, solo si el indicador es lo bastante largo.
        /// </summary>
        public static bool Matches(string type, string indicator, string value)
        {
            if (string.IsNullOrEmpty(indicator) || string.IsNullOrEmpty(value)) return false;
            if (type.IndexOf(":hashes.", StringComparison.OrdinalIgnoreCase) >= 0 ||
                type == "file:name" || type == "process:name")
            {
                return string.Equals(indicator, value, StringComparison.OrdinalIgnoreCase);
            }
            if (string.Equals(indicator, value, StringComparison.OrdinalIgnoreCase)) return true;
            return IsUsableForSubstring(indicator) && value.IndexOf(indicator, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static void CheckIndicator(List<IocMatch> matches, Dictionary<string, List<string>> byType, string type, string value, string location, List<IocIndicator> indicators)
        {
            if (string.IsNullOrEmpty(value)) return;
            List<string> list;
            if (!byType.TryGetValue(type, out list)) return;
            for (int i = 0; i < list.Count; i++)
            {
                if (!Matches(type, list[i], value)) continue;
                AddMatch(matches, type, list[i], location, indicators);
            }
        }

        /// <summary>
        /// Busca indicadores dentro de un texto libre (archivo hosts, caché DNS,
        /// valores del registro). Los nombres de archivo y proceso se buscan como
        /// palabra completa dentro de una ruta.
        /// </summary>
        private static void MatchText(List<IocMatch> matches, Dictionary<string, List<string>> byType, string text,
            string location, string[] types, List<IocIndicator> indicators)
        {
            if (string.IsNullOrEmpty(text)) return;
            for (int t = 0; t < types.Length; t++)
            {
                List<string> list;
                if (!byType.TryGetValue(types[t], out list)) continue;
                for (int i = 0; i < list.Count; i++)
                {
                    string ind = list[i];
                    bool hit;
                    if (types[t] == "file:name" || types[t] == "process:name")
                        hit = ContainsFileName(text, ind);
                    else
                        hit = IsUsableForSubstring(ind) && text.IndexOf(ind, StringComparison.OrdinalIgnoreCase) >= 0;
                    if (hit) AddMatch(matches, types[t], ind, location, indicators);
                }
            }
        }

        /// <summary>
        /// Comprueba si el texto contiene el nombre de archivo como componente
        /// completo (precedido de inicio, espacio, comilla o barra).
        /// </summary>
        public static bool ContainsFileName(string text, string name)
        {
            if (string.IsNullOrEmpty(name) || name.Length < 3 || string.IsNullOrEmpty(text)) return false;
            int index = 0;
            while ((index = text.IndexOf(name, index, StringComparison.OrdinalIgnoreCase)) >= 0)
            {
                bool startOk = index == 0 || "\\/\" '".IndexOf(text[index - 1]) >= 0;
                int end = index + name.Length;
                bool endOk = end == text.Length || "\" ,;".IndexOf(text[end]) >= 0;
                if (startOk && endOk) return true;
                index = end;
            }
            return false;
        }

        private static void AddMatch(List<IocMatch> matches, string type, string indicator, string location, List<IocIndicator> indicators)
        {
            for (int i = 0; i < matches.Count; i++)
            {
                if (matches[i].Type == type && matches[i].Indicator == indicator && matches[i].Location == location) return;
            }
            IocMatch m = new IocMatch();
            m.Type = type;
            m.Indicator = indicator;
            m.Location = location;
            m.Source = FindSource(indicators, type, indicator);
            matches.Add(m);
        }

        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<List<IocIndicator>, Dictionary<string, string>> SourceMaps =
            new System.Runtime.CompilerServices.ConditionalWeakTable<List<IocIndicator>, Dictionary<string, string>>();

        private static string FindSource(List<IocIndicator> indicators, string type, string value)
        {
            Dictionary<string, string> map = SourceMaps.GetValue(indicators, delegate(List<IocIndicator> list)
            {
                Dictionary<string, string> d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < list.Count; i++)
                {
                    string key = list[i].Type + "|" + list[i].Value;
                    if (!d.ContainsKey(key)) d[key] = list[i].Source;
                }
                return d;
            });
            string source;
            return map.TryGetValue(type + "|" + value, out source) ? source : string.Empty;
        }

        private static IEnumerable<string> SafeEnumerateFiles(string root)
        {
            List<string> result = new List<string>();
            try
            {
                Stack<string> dirs = new Stack<string>();
                dirs.Push(root);
                while (dirs.Count > 0)
                {
                    string current = dirs.Pop();
                    try
                    {
                        string[] files = Directory.GetFiles(current);
                        for (int i = 0; i < files.Length; i++) result.Add(files[i]);
                    }
                    catch { }
                    try
                    {
                        string[] sub = Directory.GetDirectories(current);
                        for (int i = 0; i < sub.Length; i++)
                        {
                            try
                            {
                                FileAttributes attrs = File.GetAttributes(sub[i]);
                                if ((attrs & FileAttributes.ReparsePoint) == 0)
                                    dirs.Push(sub[i]);
                            }
                            catch { }
                        }
                    }
                    catch { }
                }
            }
            catch { }
            return result;
        }

        /// <summary>
        /// Calcula solo los hashes que se necesitan, leyendo el archivo una vez.
        /// Claves: sha256, sha1, md5.
        /// </summary>
        private static Dictionary<string, string> ComputeHashes(string path, bool sha256, bool sha1, bool md5)
        {
            Dictionary<string, string> result = new Dictionary<string, string>();
            List<KeyValuePair<string, HashAlgorithm>> algos = new List<KeyValuePair<string, HashAlgorithm>>();
            try
            {
                if (sha256) algos.Add(new KeyValuePair<string, HashAlgorithm>("sha256", SHA256.Create()));
                if (sha1) algos.Add(new KeyValuePair<string, HashAlgorithm>("sha1", SHA1.Create()));
                if (md5) algos.Add(new KeyValuePair<string, HashAlgorithm>("md5", MD5.Create()));
                if (algos.Count == 0) return result;

                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    byte[] buffer = new byte[65536];
                    int read;
                    while ((read = fs.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        for (int i = 0; i < algos.Count; i++) algos[i].Value.TransformBlock(buffer, 0, read, null, 0);
                    }
                }
                for (int i = 0; i < algos.Count; i++)
                {
                    algos[i].Value.TransformFinalBlock(new byte[0], 0, 0);
                    byte[] hash = algos[i].Value.Hash;
                    StringBuilder sb = new StringBuilder(hash.Length * 2);
                    for (int j = 0; j < hash.Length; j++) sb.Append(hash[j].ToString("x2"));
                    result[algos[i].Key] = sb.ToString();
                }
            }
            catch
            {
                result.Clear();
            }
            finally
            {
                for (int i = 0; i < algos.Count; i++) algos[i].Value.Dispose();
            }
            return result;
        }

        private static void Report(IProgress<IocProgress> progress, string stage, int percent, bool indeterminate)
        {
            Report(progress, stage, percent, indeterminate, string.Empty);
        }

        private static void Report(IProgress<IocProgress> progress, string stage, int percent, bool indeterminate, string currentItem)
        {
            if (progress == null) return;
            IocProgress p = new IocProgress();
            p.Stage = stage;
            p.Percent = percent;
            p.Indeterminate = indeterminate;
            p.CurrentItem = currentItem ?? string.Empty;
            try { progress.Report(p); } catch { }
        }

        private static void Emit(Action<LogLevel, string> log, LogLevel level, string message)
        {
            try
            {
                if (log != null) log(level, message);
                else AppLog.Write(level, message);
            }
            catch { }
        }
    }
}
