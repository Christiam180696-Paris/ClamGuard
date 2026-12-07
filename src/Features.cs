using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace ClamGuard
{
    // ----------------------------------------------------------------------
    // Historial de amenazas e informes
    // ----------------------------------------------------------------------

    public sealed class ThreatRecord
    {
        public DateTime Utc;
        public string Path = string.Empty;
        public string Threat = string.Empty;
        public string Action = string.Empty;
        public string Sha256 = string.Empty;

        public string LocalText
        {
            get { return Utc == DateTime.MinValue ? "-" : Utc.ToLocalTime().ToString("dd/MM/yyyy HH:mm:ss"); }
        }
    }

    /// <summary>
    /// Registro histórico de amenazas en CSV (separado por punto y coma) que se
    /// puede exportar a CSV o HTML.
    /// </summary>
    public static class ThreatHistory
    {
        private const string Header = "FechaUTC;Ruta;Amenaza;Accion;SHA256";
        private const long MaxBytes = 5L * 1024 * 1024;

        public static void Add(string path, string threat, string action, string sha256)
        {
            DataLock historyLock = null;
            try
            {
                Directory.CreateDirectory(AppPaths.HistoryDir);
                historyLock = DataLock.Acquire("history", TimeSpan.FromSeconds(5));

                string file = AppPaths.ThreatHistoryFile;
                FileInfo fi = new FileInfo(file);
                if (fi.Exists && fi.Length > MaxBytes)
                {
                    string old = file + ".1";
                    if (File.Exists(old)) File.Delete(old);
                    File.Move(file, old);
                }
                StringBuilder line = new StringBuilder();
                if (!File.Exists(file)) line.Append(Header).Append("\r\n");
                line.Append(DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)).Append(';');
                line.Append(Csv(path)).Append(';');
                line.Append(Csv(threat)).Append(';');
                line.Append(Csv(action)).Append(';');
                line.Append(Csv(sha256)).Append("\r\n");
                File.AppendAllText(file, line.ToString(), new UTF8Encoding(false));
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo guardar el historial de amenazas: " + ex.Message);
            }
            finally
            {
                if (historyLock != null) historyLock.Dispose();
            }
        }

        public static List<ThreatRecord> Load()
        {
            List<ThreatRecord> result = new List<ThreatRecord>();
            try
            {
                string file = AppPaths.ThreatHistoryFile;
                if (!File.Exists(file)) return result;
                string[] lines = File.ReadAllLines(file, Encoding.UTF8);
                for (int i = 1; i < lines.Length; i++)
                {
                    List<string> cells = ParseCsv(lines[i]);
                    if (cells.Count < 4) continue;
                    ThreatRecord r = new ThreatRecord();
                    DateTime utc;
                    if (DateTime.TryParse(cells[0], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out utc))
                        r.Utc = utc.ToUniversalTime();
                    r.Path = cells[1];
                    r.Threat = cells[2];
                    r.Action = cells[3];
                    if (cells.Count > 4) r.Sha256 = cells[4];
                    result.Add(r);
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo leer el historial: " + ex.Message);
            }
            result.Reverse();
            return result;
        }

        public static void ExportCsv(List<ThreatRecord> records, string target)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append(Header).Append("\r\n");
            for (int i = 0; i < records.Count; i++)
            {
                ThreatRecord r = records[i];
                sb.Append(r.Utc.ToString("o", CultureInfo.InvariantCulture)).Append(';')
                  .Append(Csv(r.Path)).Append(';').Append(Csv(r.Threat)).Append(';')
                  .Append(Csv(r.Action)).Append(';').Append(Csv(r.Sha256)).Append("\r\n");
            }
            // BOM para que Excel reconozca los acentos.
            File.WriteAllText(target, sb.ToString(), new UTF8Encoding(true));
        }

        public static void ExportHtml(List<ThreatRecord> records, string target)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append("<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\">");
            sb.Append("<title>Informe de ClamGuard</title><style>");
            sb.Append("body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#0f172a}");
            sb.Append("table{border-collapse:collapse;width:100%}th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;font-size:13px}");
            sb.Append("th{background:#f1f5f9}td.p{word-break:break-all}</style></head><body>");
            sb.Append("<h1>Informe de amenazas de ClamGuard</h1>");
            sb.Append("<p>Equipo: ").Append(Html(Environment.MachineName)).Append(" · Generado: ")
              .Append(Html(DateTime.Now.ToString("dd/MM/yyyy HH:mm"))).Append(" · Versión ")
              .Append(Html(AppPaths.ProductVersion)).Append(" · Registros: ").Append(records.Count).Append("</p>");
            sb.Append("<table><thead><tr><th>Fecha</th><th>Ruta</th><th>Amenaza</th><th>Acción</th><th>SHA-256</th></tr></thead><tbody>");
            for (int i = 0; i < records.Count; i++)
            {
                ThreatRecord r = records[i];
                sb.Append("<tr><td>").Append(Html(r.LocalText)).Append("</td><td class=\"p\">").Append(Html(r.Path))
                  .Append("</td><td>").Append(Html(r.Threat)).Append("</td><td>").Append(Html(r.Action))
                  .Append("</td><td class=\"p\">").Append(Html(r.Sha256)).Append("</td></tr>");
            }
            sb.Append("</tbody></table></body></html>");
            File.WriteAllText(target, sb.ToString(), new UTF8Encoding(false));
        }

        private static string Csv(string value)
        {
            value = (value ?? string.Empty).Replace("\r", " ").Replace("\n", " ");
            // Evita la inyección de fórmulas al abrir el CSV en Excel.
            if (value.Length > 0 && "=+-@".IndexOf(value[0]) >= 0) value = "'" + value;
            if (value.IndexOfAny(new char[] { ';', '"' }) >= 0) value = "\"" + value.Replace("\"", "\"\"") + "\"";
            return value;
        }

        private static List<string> ParseCsv(string line)
        {
            List<string> cells = new List<string>();
            StringBuilder cur = new StringBuilder();
            bool quoted = false;
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (quoted)
                {
                    if (c == '"' && i + 1 < line.Length && line[i + 1] == '"') { cur.Append('"'); i++; }
                    else if (c == '"') quoted = false;
                    else cur.Append(c);
                }
                else if (c == '"') quoted = true;
                else if (c == ';') { cells.Add(Unescape(cur.ToString())); cur.Length = 0; }
                else cur.Append(c);
            }
            cells.Add(Unescape(cur.ToString()));
            return cells;
        }

        private static string Unescape(string value)
        {
            if (value.Length > 1 && value[0] == '\'' && "=+-@".IndexOf(value[1]) >= 0) return value.Substring(1);
            return value;
        }

        public static string Html(string value)
        {
            if (string.IsNullOrEmpty(value)) return string.Empty;
            return value.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;").Replace("'", "&#39;");
        }

        /// <summary>
        /// Enlace a VirusTotal para consultar un hash. Solo se abre si el usuario
        /// lo pide; ClamGuard no envía nada por su cuenta.
        /// </summary>
        public static string VirusTotalUrl(string sha256)
        {
            if (string.IsNullOrEmpty(sha256) || sha256.Length != 64) return null;
            for (int i = 0; i < sha256.Length; i++)
            {
                if (Uri.IsHexDigit(sha256[i]) == false) return null;
            }
            return "https://www.virustotal.com/gui/file/" + sha256.ToLowerInvariant();
        }
    }

    // ----------------------------------------------------------------------
    // Análisis programados (los ejecuta el servicio residente)
    // ----------------------------------------------------------------------

    public sealed class ScheduledScanLoop
    {
        private readonly Func<AppSettings> _settings;
        private readonly CancellationToken _token;
        private Thread _thread;
        private volatile bool _running;

        public ScheduledScanLoop(Func<AppSettings> settings, CancellationToken token)
        {
            _settings = settings;
            _token = token;
        }

        public void Start()
        {
            if (_running) return;
            _running = true;
            _thread = new Thread(Work);
            _thread.IsBackground = true;
            _thread.Name = "ClamGuard scheduled scan";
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

        public static int TodayIndex(DateTime local)
        {
            return local.DayOfWeek == DayOfWeek.Sunday ? 7 : (int)local.DayOfWeek;
        }

        /// <summary>
        /// Indica si toca el análisis programado: el día y la hora coinciden (o
        /// ya pasaron hoy) y no se ha hecho todavía en esta franja.
        /// </summary>
        public static bool IsDue(AppSettings settings, DateTime nowLocal, DateTime? lastUtc)
        {
            if (settings == null || !settings.ScheduledScanEnabled) return false;
            if (settings.ScheduledScanDay != 0 && settings.ScheduledScanDay != TodayIndex(nowLocal)) return false;
            DateTime slot = nowLocal.Date.AddHours(settings.ScheduledScanHour);
            if (nowLocal < slot) return false;
            if (nowLocal - slot > TimeSpan.FromHours(6)) return false;
            if (lastUtc.HasValue && lastUtc.Value.ToLocalTime() >= slot) return false;
            return true;
        }

        private void Work()
        {
            if (_token.WaitHandle.WaitOne(TimeSpan.FromSeconds(120))) return;
            while (_running && !_token.IsCancellationRequested)
            {
                try
                {
                    AppSettings settings = _settings();
                    DateTime? last = AppState.ParseUtc(StateStore.Load().LastScheduledScanUtc);
                    if (IsDue(settings, DateTime.Now, last))
                    {
                        StateStore.Mutate(delegate(AppState s) { s.LastScheduledScanUtc = AppState.ToUtc(DateTime.UtcNow); });
                        RunScan(settings);
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Análisis programado: " + ex.Message);
                }
                if (_token.WaitHandle.WaitOne(TimeSpan.FromSeconds(60))) break;
            }
        }

        private void RunScan(AppSettings settings)
        {
            List<string> targets = Scanner.ExistingQuickTargets(settings);
            if (targets.Count == 0)
            {
                AppLog.Warn("Análisis programado: no hay carpetas válidas configuradas.");
                return;
            }
            AppLog.Info("Análisis programado iniciado (" + targets.Count + " carpeta(s)).");
            ScanResult result = Scanner.Scan(settings, targets, _token, null,
                delegate(LogLevel level, string message)
                {
                    if (level == LogLevel.Warn || level == LogLevel.Error || level == LogLevel.Threat)
                        AppLog.Write(level, message);
                });
            if (result.Canceled) { AppLog.Warn("Análisis programado cancelado."); return; }
            if (result.Failed) { AppLog.Error("Análisis programado falló: " + result.Error); return; }

            StateStore.Mutate(delegate(AppState s)
            {
                s.LastScanUtc = AppState.ToUtc(DateTime.UtcNow);
                s.LastScanFiles = result.FilesScanned;
                s.LastScanThreats = result.Threats.Count;
            });
            if (result.Threats.Count == 0)
            {
                AppLog.Ok("Análisis programado completado: " + result.FilesScanned + " archivo(s), sin amenazas.");
                return;
            }
            AppLog.Threat("Análisis programado: " + result.Threats.Count + " amenaza(s).");
            for (int i = 0; i < result.Threats.Count; i++)
            {
                ScanThreat threat = result.Threats[i];
                AppLog.Threat("AMENAZA: " + threat.Path + "  [" + threat.Signature + "]");
                StateStore.RecordThreat(threat.Path, threat.Signature);
                ThreatActions.Apply(settings, threat.Path, threat.Signature, AppLog.Write);
            }
        }
    }

    // ----------------------------------------------------------------------
    // Menú contextual del Explorador: «Analizar con ClamGuard»
    // ----------------------------------------------------------------------

    public static class ExplorerMenu
    {
        private const string KeyName = "ClamGuardScan";
        private static readonly string[] Roots = new string[]
        {
            @"SOFTWARE\Classes\*\shell\" + KeyName,
            @"SOFTWARE\Classes\Directory\shell\" + KeyName,
            @"SOFTWARE\Classes\Drive\shell\" + KeyName
        };

        public static bool IsRegistered()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(Roots[0]))
                    return key != null;
            }
            catch
            {
                return false;
            }
        }

        public static bool Apply(bool enable, out string error)
        {
            error = string.Empty;
            if (!Elevation.IsElevated) { error = "Se necesitan permisos de administrador."; return false; }
            try
            {
                if (!enable)
                {
                    for (int i = 0; i < Roots.Length; i++)
                        Registry.LocalMachine.DeleteSubKeyTree(Roots[i], false);
                    return true;
                }
                string exe = Deployment.PreferredExe;
                if (string.IsNullOrEmpty(exe) || !File.Exists(exe)) { error = "No se encontró ClamGuard.exe."; return false; }
                for (int i = 0; i < Roots.Length; i++)
                {
                    using (RegistryKey key = Registry.LocalMachine.CreateSubKey(Roots[i]))
                    {
                        key.SetValue(string.Empty, "Analizar con ClamGuard");
                        key.SetValue("Icon", "\"" + exe + "\",0");
                        using (RegistryKey command = key.CreateSubKey("command"))
                            command.SetValue(string.Empty, "\"" + exe + "\" --scan \"%1\"");
                    }
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        /// <summary>
        /// Actualiza la ruta del ejecutable en el menú contextual si se movió.
        /// </summary>
        public static void Refresh(AppSettings settings)
        {
            if (settings == null || !Elevation.IsElevated) return;
            string error;
            if (settings.ContextMenuEnabled) Apply(true, out error);
            else if (IsRegistered()) Apply(false, out error);
        }
    }

    // ----------------------------------------------------------------------
    // Canal entre instancias: una segunda ejecución con --scan entrega la ruta
    // a la ventana ya abierta.
    // ----------------------------------------------------------------------

    public static class GuiChannel
    {
        private static string PipeName
        {
            get
            {
                int session = 0;
                try { session = System.Diagnostics.Process.GetCurrentProcess().SessionId; } catch { }
                return "ClamGuardGui-" + session.ToString(CultureInfo.InvariantCulture);
            }
        }

        public static bool Send(string path)
        {
            try
            {
                using (NamedPipeClientStream client = new NamedPipeClientStream(".", PipeName, PipeDirection.Out))
                {
                    client.Connect(3000);
                    // Cualquier programa podría crear un canal con este nombre antes
                    // que ClamGuard: se comprueba que el servidor es ClamGuard.
                    if (!IsGenuineServer(client)) return false;
                    byte[] data = Encoding.UTF8.GetBytes(path ?? string.Empty);
                    client.Write(data, 0, data.Length);
                    client.Flush();
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out int processId);

        private static bool IsGenuineServer(NamedPipeClientStream client)
        {
            try
            {
                int pid;
                if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out pid)) return false;
                using (System.Diagnostics.Process p = System.Diagnostics.Process.GetProcessById(pid))
                {
                    string image = p.MainModule.FileName;
                    return Deployment.SamePath(image, AppPaths.ExePath) || Deployment.SamePath(image, Deployment.InstalledExe);
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Inicia el servidor en segundo plano. Solo Administradores y SYSTEM
        /// pueden conectarse (ClamGuard siempre se ejecuta elevado).
        /// </summary>
        public static void StartServer(Action<string> onPath, CancellationToken token)
        {
            Thread thread = new Thread(delegate()
            {
                while (!token.IsCancellationRequested)
                {
                    try
                    {
                        PipeSecurity security = new PipeSecurity();
                        security.AddAccessRule(new PipeAccessRule(
                            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                            PipeAccessRights.ReadWrite, AccessControlType.Allow));
                        security.AddAccessRule(new PipeAccessRule(
                            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                            PipeAccessRights.FullControl, AccessControlType.Allow));
                        using (NamedPipeServerStream server = new NamedPipeServerStream(PipeName, PipeDirection.In, 1,
                            PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, security))
                        {
                            IAsyncResult ar = server.BeginWaitForConnection(null, null);
                            WaitHandle.WaitAny(new WaitHandle[] { ar.AsyncWaitHandle, token.WaitHandle });
                            if (token.IsCancellationRequested) return;
                            server.EndWaitForConnection(ar);
                            MemoryStream ms = new MemoryStream();
                            byte[] buffer = new byte[4096];
                            int read;
                            while ((read = server.Read(buffer, 0, buffer.Length)) > 0 && ms.Length < 65536)
                                ms.Write(buffer, 0, read);
                            string path = Encoding.UTF8.GetString(ms.ToArray()).Trim();
                            if (path.Length > 0 && (File.Exists(path) || Directory.Exists(path)) && onPath != null)
                                onPath(path);
                        }
                    }
                    catch (Exception ex)
                    {
                        AppLog.Warn("Canal de la interfaz: " + ex.Message);
                        if (token.WaitHandle.WaitOne(2000)) return;
                    }
                }
            });
            thread.IsBackground = true;
            thread.Name = "ClamGuard GUI channel";
            thread.Start();
        }
    }

    // ----------------------------------------------------------------------
    // Firmas adicionales importadas por el usuario (.ndb, .hdb, .yar…)
    // ----------------------------------------------------------------------

    public static class CustomSignatures
    {
        public static bool Import(string source, out string error)
        {
            error = string.Empty;
            try
            {
                string name = Path.GetFileName(source);
                if (!AppSettings.IsSignatureFileName(name))
                {
                    error = "Extensión no admitida. Usa .ndb, .hdb, .ldb, .yar, .yara, .ign2, .fp u otra base de firmas de ClamAV.";
                    return false;
                }
                string lower = name.ToLowerInvariant();
                if (lower.StartsWith("main.") || lower.StartsWith("daily.") || lower.StartsWith("bytecode."))
                {
                    error = "Ese nombre está reservado para las firmas oficiales.";
                    return false;
                }
                FileInfo fi = new FileInfo(source);
                if (!fi.Exists || fi.Length == 0 || fi.Length > 100L * 1024 * 1024)
                {
                    error = "El archivo no existe, está vacío o supera 100 MB.";
                    return false;
                }
                AppPaths.EnsureLayout();
                string target = Path.Combine(AppPaths.DatabaseDir, "custom-" + name);
                File.Copy(source, target, true);
                AppLog.Ok("Firmas personalizadas importadas: " + target);
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public static List<string> List()
        {
            List<string> result = new List<string>();
            try
            {
                string[] files = Directory.GetFiles(AppPaths.DatabaseDir, "custom-*");
                for (int i = 0; i < files.Length; i++) result.Add(Path.GetFileName(files[i]));
            }
            catch
            {
            }
            return result;
        }

        public static bool Remove(string fileName, out string error)
        {
            error = string.Empty;
            try
            {
                if (string.IsNullOrEmpty(fileName) || !fileName.StartsWith("custom-") ||
                    fileName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                {
                    error = "Nombre no válido.";
                    return false;
                }
                string path = Path.Combine(AppPaths.DatabaseDir, fileName);
                if (File.Exists(path)) File.Delete(path);
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }
    }

    // ----------------------------------------------------------------------
    // Autodiagnóstico
    // ----------------------------------------------------------------------

    public static class SelfTest
    {
        public static string Run(AppSettings settings, bool includeEicar)
        {
            StringBuilder sb = new StringBuilder();
            int problems = 0;
            sb.AppendLine("Autodiagnóstico de ClamGuard " + AppPaths.ProductVersion + " — " + DateTime.Now.ToString("dd/MM/yyyy HH:mm"));
            sb.AppendLine(new string('-', 70));

            Line(sb, Elevation.IsElevated, "Permisos de administrador", ref problems);

            string dataReason = DataDirStatus();
            Line(sb, dataReason == null, "Carpeta de datos protegida (" + AppPaths.DataDir + ")" +
                (dataReason == null ? string.Empty : ": " + dataReason), ref problems);

            string dir = AppPaths.FindClamAvDirectory(settings.ClamAvDirectory);
            Line(sb, dir != null, "Instalación de ClamAV de confianza" + (dir == null ? ": no encontrada" : ": " + dir), ref problems);

            bool db = ClamAv.HasDatabase(AppPaths.DatabaseDir);
            SignatureInfo sig = ClamAv.GetSignatureInfo(AppPaths.DatabaseDir);
            bool fresh = sig.Date.HasValue && DateTime.Now - sig.Date.Value < TimeSpan.FromDays(3);
            Line(sb, db && fresh, "Firmas de virus" + (db ? " (" + sig.DateText + ", " + ClamAv.FormatBytes(sig.TotalBytes) + ")" : ": no hay") +
                (db && !fresh ? " — tienen más de 3 días" : string.Empty), ref problems);

            List<string> custom = CustomSignatures.List();
            sb.AppendLine("  [i] Firmas personalizadas: " + custom.Count + "; URL adicionales: " + settings.ExtraSignatureUrls.Count);

            ResidentState state = ResidentService.GetState();
            Line(sb, state == ResidentState.Running, "Servicio residente: " + ResidentService.DescribeState(state), ref problems);

            bool ping = ClamAv.Ping(settings.ClamdPort, 1500);
            if (ping)
            {
                ClamdTrust.Invalidate();
                bool trusted = ClamdTrust.IsTrusted(settings.ClamdPort);
                Line(sb, trusted, "Motor clamd en el puerto " + settings.ClamdPort +
                    (trusted ? " (proceso verificado)" : ": " + ClamdTrust.LastProblem), ref problems);

                if (trusted && includeEicar)
                {
                    ClamdScanResult eicar = ScanEicar(settings.ClamdPort);
                    Line(sb, eicar.Infected, "Prueba EICAR: " + (eicar.Infected ? "detectada (" + eicar.Signature + ")" :
                        "NO detectada " + eicar.Error + eicar.Raw), ref problems);
                }
            }
            else
            {
                sb.AppendLine("  [i] Motor clamd no está en marcha (se usará clamscan en los análisis).");
            }

            try
            {
                DefenderStatus defender = Defender.Query();
                if (defender.Available && defender.Present)
                    Line(sb, defender.RealTimeEnabled, "Windows Defender en tiempo real " +
                        (defender.RealTimeEnabled ? "activo" : "DESACTIVADO"), ref problems);
            }
            catch
            {
            }

            string fw;
            string err;
            bool fwOn = false;
            if (Firewall.RunNetsh("advfirewall show allprofiles state", out fw, out err))
            {
                string lower = (fw ?? string.Empty).ToLowerInvariant();
                int on = CountOccurrences(lower, "on") + CountOccurrences(lower, "activado");
                int off = CountOccurrences(lower, "off") + CountOccurrences(lower, "desactivado");
                fwOn = off == 0 && on > 0;
                Line(sb, fwOn, "Cortafuegos de Windows activo en todos los perfiles", ref problems);
            }

            Line(sb, !settings.PauseDefender, "La pausa automática de Defender está desactivada", ref problems);
            sb.AppendLine(new string('-', 70));
            sb.AppendLine(problems == 0 ? "Todo correcto." : problems + " aspecto(s) que revisar.");
            return sb.ToString();
        }

        private static int CountOccurrences(string text, string word)
        {
            int count = 0;
            string[] tokens = text.Split(new char[] { ' ', '\t', '\r', '\n', ':' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < tokens.Length; i++) if (tokens[i] == word) count++;
            return count;
        }

        private static void Line(StringBuilder sb, bool ok, string text, ref int problems)
        {
            if (!ok) problems++;
            sb.AppendLine((ok ? "  [OK] " : "  [!!] ") + text);
        }

        private static string DataDirStatus()
        {
            try
            {
                DirectorySecurity sec = Directory.GetAccessControl(AppPaths.DataDir, AccessControlSections.Access);
                AuthorizationRuleCollection rules = sec.GetAccessRules(true, true, typeof(SecurityIdentifier));
                foreach (FileSystemAccessRule rule in rules)
                {
                    if (rule.AccessControlType != AccessControlType.Allow) continue;
                    SecurityIdentifier sid = rule.IdentityReference as SecurityIdentifier;
                    if (sid == null) continue;
                    if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) continue;
                    int rights = (int)rule.FileSystemRights;
                    int write = (int)(FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete | FileSystemRights.ChangePermissions);
                    if ((rights & write) != 0) return "permite escribir a " + sid.Value;
                }
                return null;
            }
            catch (Exception ex)
            {
                return ex.Message;
            }
        }

        /// <summary>
        /// Envía el archivo de prueba estándar EICAR a clamd desde memoria. La
        /// cadena se monta en tiempo de ejecución para que el ejecutable no la
        /// contenga literal.
        /// </summary>
        private static ClamdScanResult ScanEicar(int port)
        {
            string eicar = string.Concat(new string[]
            {
                "X5O!P%@AP[4", "\\", "PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-", "FILE!$H+H*"
            });
            return ClamAv.ScanBytes(Encoding.ASCII.GetBytes(eicar), port, 30000);
        }
    }
}
