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
    /// <summary>
    /// Registro histórico de amenazas en CSV (separado por punto y coma) que se
    /// puede exportar a CSV o HTML.
    /// </summary>
    public static class ThreatHistory
    {
        private const string Header = "FechaUTC;Ruta;Amenaza;Accion;SHA256";
        private const long MaxBytes = 5L * 1024 * 1024;

        /// <summary>Separador entre la acción y las notas (por ejemplo, el corte de procesos).</summary>
        public const string NoteSeparator = ". ";

        /// <summary>La acción con la nota detrás («cuarentena. Proceso detenido (PID 12)»).</summary>
        public static string WithNote(string action, string note)
        {
            if (string.IsNullOrEmpty(note)) return action ?? string.Empty;
            if (string.IsNullOrEmpty(action)) return note;
            return action + NoteSeparator + note;
        }

        /// <summary>
        /// Traduce una acción del historial frase a frase: la acción y cada nota del corte
        /// se traducen por separado (los PID y los motivos se conservan).
        /// </summary>
        public static string TranslateAction(string action)
        {
            if (string.IsNullOrEmpty(action)) return action;
            string[] parts = action.Split(new string[] { NoteSeparator }, StringSplitOptions.None);
            for (int i = 0; i < parts.Length; i++) parts[i] = L10n.Tr(parts[i]);
            return string.Join(NoteSeparator, parts);
        }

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
}
