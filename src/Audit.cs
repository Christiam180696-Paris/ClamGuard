using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace ClamGuard
{
    public static class Audit
    {
        private const string SubcategoryGuid = "{0CCE921D-69AE-11D9-BED3-505054503030}";

        public static bool IsElevated { get { return Elevation.IsElevated; } }

        public static bool IsPolicyEnabled()
        {
            string o, e;
            if (!RunAuditpol("/get /subcategory:" + SubcategoryGuid, out o, out e)) return false;
            string lower = (o ?? string.Empty).ToLowerInvariant();
            if (lower.Contains("sin auditor") || lower.Contains("no auditing") || lower.Contains("none")) return false;
            return lower.Contains("acierto") || lower.Contains("success") || lower.Contains("error") || lower.Contains("failure");
        }

        public static bool EnablePolicy(out string error)
        {
            error = string.Empty;
            string o, e;
            if (!RunAuditpol("/set /subcategory:" + SubcategoryGuid + " /success:enable /failure:enable", out o, out e))
            {
                error = string.IsNullOrEmpty(e) ? o : e;
                return false;
            }
            return true;
        }

        public static bool DisablePolicy(out string error)
        {
            error = string.Empty;
            string o, e;
            if (!RunAuditpol("/set /subcategory:" + SubcategoryGuid + " /success:disable /failure:disable", out o, out e))
            {
                error = string.IsNullOrEmpty(e) ? o : e;
                return false;
            }
            return true;
        }

        private static readonly string[] AllowedRights = new string[]
        {
            "FullControl", "Modify", "Write", "Read", "ReadAndExecute", "Delete", "ExecuteFile",
            "ReadData", "WriteData", "AppendData", "CreateFiles", "Traverse", "ListDirectory",
            "DeleteSubdirectoriesAndFiles", "ChangePermissions", "TakeOwnership"
        };

        private static bool IsAllowedRights(string rights)
        {
            if (string.IsNullOrEmpty(rights)) return false;
            string[] parts = rights.Split(',');
            for (int i = 0; i < parts.Length; i++)
            {
                string part = parts[i].Trim();
                if (Array.IndexOf(AllowedRights, part) < 0) return false;
            }
            return true;
        }

        public static bool SetSacl(string path, string account, string rights, bool enable, out string error)
        {
            error = string.Empty;
            if (string.IsNullOrEmpty(path)) { error = "Ruta vacía."; return false; }
            if (!Directory.Exists(path) && !File.Exists(path)) { error = "La ruta no existe."; return false; }
            if (enable && !IsAllowedRights(rights)) { error = "Permisos de auditoría no válidos."; return false; }

            try
            {
                // Los datos van en variables de entorno: el script es fijo y no
                // se puede alterar con una ruta que contenga comillas.
                Dictionary<string, string> env = new Dictionary<string, string>();
                env["CG_AUDIT_PATH"] = path;
                env["CG_AUDIT_RIGHTS"] = rights ?? string.Empty;

                StringBuilder sb = new StringBuilder();
                sb.AppendLine("$ErrorActionPreference = 'Stop'");
                sb.AppendLine("$path = $env:CG_AUDIT_PATH");
                if (enable)
                {
                    sb.AppendLine("$rights = [System.Security.AccessControl.FileSystemRights]$env:CG_AUDIT_RIGHTS");
                    sb.AppendLine("$sid = New-Object System.Security.Principal.SecurityIdentifier 'S-1-1-0'");
                    sb.AppendLine("$acl = Get-Acl -LiteralPath $path -Audit");
                    sb.AppendLine("$rule = New-Object System.Security.AccessControl.FileSystemAuditRule($sid, $rights, 'ContainerInherit,ObjectInherit', 'None', 'Success,Failure')");
                    sb.AppendLine("$acl.AddAuditRule($rule)");
                    sb.AppendLine("Set-Acl -LiteralPath $path -AclObject $acl");
                    sb.AppendLine("'SACL_OK'");
                }
                else
                {
                    sb.AppendLine("$acl = Get-Acl -LiteralPath $path -Audit");
                    sb.AppendLine("$acl.Audit | ForEach-Object { $acl.RemoveAuditRule($_) | Out-Null }");
                    sb.AppendLine("Set-Acl -LiteralPath $path -AclObject $acl");
                    sb.AppendLine("'SACL_REMOVED'");
                }

                ProcessResult r = PsScript.Run(sb.ToString(), env, 60000, System.Threading.CancellationToken.None, null);
                if (r.ExitCode != 0)
                {
                    error = string.IsNullOrEmpty(r.Error) ? r.Output : r.Error;
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public static List<string> ReadRecentEvents(int maxEvents, DateTime sinceUtc)
        {
            List<string> result = new List<string>();
            try
            {
                if (maxEvents < 1) maxEvents = 1;
                if (maxEvents > 5000) maxEvents = 5000;
                Dictionary<string, string> env = new Dictionary<string, string>();
                env["CG_AUDIT_SINCE"] = sinceUtc.ToUniversalTime().ToString("o", System.Globalization.CultureInfo.InvariantCulture);
                env["CG_AUDIT_MAX"] = maxEvents.ToString(System.Globalization.CultureInfo.InvariantCulture);

                StringBuilder sb = new StringBuilder();
                sb.AppendLine("$ErrorActionPreference = 'SilentlyContinue'");
                sb.AppendLine("$since = [DateTime]::Parse($env:CG_AUDIT_SINCE, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)");
                sb.AppendLine("$events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663; StartTime=$since} -MaxEvents ([int]$env:CG_AUDIT_MAX) 2>$null");
                sb.AppendLine("foreach ($e in $events) {");
                sb.AppendLine("  $msg = $e.Message -replace \"`r|`n\", ' '");
                sb.AppendLine("  $e.TimeCreated.ToString('o') + [char]0x00A7 + $msg");
                sb.AppendLine("}");

                List<string> lines = new List<string>();
                PsScript.Run(sb.ToString(), env, 120000, System.Threading.CancellationToken.None, lines);
                for (int i = 0; i < lines.Count; i++)
                {
                    if (string.IsNullOrEmpty(lines[i])) continue;
                    result.Add(ToReadable(lines[i]));
                }
            }
            catch { }
            return result;
        }

        private static string ToReadable(string raw)
        {
            if (string.IsNullOrEmpty(raw)) return raw;
            string[] parts = raw.Split(new string[] { "\u00A7" }, StringSplitOptions.None);
            string time = parts.Length > 0 ? parts[0] : "";
            string msg = parts.Length > 1 ? parts[1] : raw;

            string user = Extract(msg, @"(?:Nombre de cuenta|Account Name):\s*(.+)");
            string obj = Extract(msg, @"(?:Nombre del objeto|Object Name):\s*(.+)");
            string accesses = Extract(msg, @"(?:Accesos|Accesses):\s*(.+?)(?:M[aá]scara de acceso|Access Mask|Properties|$)");
            string process = Extract(msg, @"(?:Nombre de proceso|Process Name):\s*(.+)");

            accesses = accesses.Replace("\r", " ").Replace("\n", " ").Trim();
            if (accesses.Length > 80) accesses = accesses.Substring(0, 80);

            string friendly = FriendlyAccess(accesses);

            StringBuilder sb = new StringBuilder();
            sb.Append(time).Append(" - ");
            string action = string.IsNullOrEmpty(friendly) ? accesses : friendly;
            if (string.IsNullOrEmpty(user)) user = "?";
            if (string.IsNullOrEmpty(obj)) obj = "?";
            if (action == "Eliminado")
                sb.Append("El usuario ").Append(user.Trim()).Append(" eliminó ").Append(obj.Trim());
            else if (action == "Creado/Modificado")
                sb.Append("El usuario ").Append(user.Trim()).Append(" creó o modificó ").Append(obj.Trim());
            else if (action == "Leido")
                sb.Append("El usuario ").Append(user.Trim()).Append(" accedió (lectura) a ").Append(obj.Trim());
            else if (action == "Ejecutado")
                sb.Append("El usuario ").Append(user.Trim()).Append(" ejecutó ").Append(obj.Trim());
            else
                sb.Append("El usuario ").Append(user.Trim()).Append(" realizó '").Append(action).Append("' sobre ").Append(obj.Trim());
            if (!string.IsNullOrEmpty(process))
                sb.Append(" (proceso: ").Append(process.Trim()).Append(")");
            return sb.ToString();
        }

        private static string FriendlyAccess(string accesses)
        {
            if (string.IsNullOrEmpty(accesses)) return accesses;
            string a = accesses.ToUpperInvariant();
            if (a.Contains("DELETE")) return "Eliminado";
            if (a.Contains("ADD") || a.Contains("CREATE") || a.Contains("WRITE DATA") || a.Contains("WRITE_DAC") || a.Contains("WRITE_OWNER") || a.Contains("APPEND")) return "Creado/Modificado";
            if (a.Contains("READ") || a.Contains("LIST")) return "Leido";
            if (a.Contains("EXECUTE") || a.Contains("TRAVERSE")) return "Ejecutado";
            return accesses;
        }

        private static string Extract(string text, string pattern)
        {
            try
            {
                Match m = Regex.Match(text, pattern, RegexOptions.IgnoreCase | RegexOptions.Singleline);
                if (m.Success) return m.Groups[1].Value.Trim();
            }
            catch { }
            return string.Empty;
        }

        private static bool RunAuditpol(string arguments, out string output, out string error)
        {
            output = string.Empty;
            error = string.Empty;
            try
            {
                ProcessResult r = Proc.Run("auditpol.exe", arguments, null, 60000, System.Threading.CancellationToken.None);
                output = r.Output;
                error = r.Error;
                return r.ExitCode == 0;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }
    }
}
