using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace ClamGuard
{
    /// <summary>
    /// Auditoría de acceso a archivos de Windows.
    /// - La directiva se consulta y cambia con la API de Windows
    ///   (AuditQuerySystemPolicy/AuditSetSystemPolicy), sin interpretar el texto
    ///   de auditpol, que depende del idioma del sistema.
    /// - Los eventos 4663 se leen por campos (no por el mensaje traducido).
    /// - Al desactivar la auditoría de una carpeta solo se quitan las reglas que
    ///   añadió ClamGuard.
    /// </summary>
    public static class Audit
    {
        // Subcategoría «Sistema de archivos» (File System).
        private static readonly Guid FileSystemSubcategory = new Guid("0CCE921D-69AE-11D9-BED3-505054503030");
        private const uint POLICY_AUDIT_EVENT_SUCCESS = 0x1;
        private const uint POLICY_AUDIT_EVENT_FAILURE = 0x2;
        private const uint POLICY_AUDIT_EVENT_NONE = 0x4;

        [StructLayout(LayoutKind.Sequential)]
        private struct AUDIT_POLICY_INFORMATION
        {
            public Guid AuditSubCategoryGuid;
            public uint AuditingInformation;
            public Guid AuditCategoryGuid;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AuditQuerySystemPolicy(Guid[] subCategories, uint count, out IntPtr policy);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AuditSetSystemPolicy(AUDIT_POLICY_INFORMATION[] policy, uint count);

        [DllImport("advapi32.dll")]
        private static extern void AuditFree(IntPtr buffer);

        public static bool IsElevated { get { return Elevation.IsElevated; } }

        private static void EnablePrivileges()
        {
            Privileges.Enable("SeSecurityPrivilege");
        }

        public static bool IsPolicyEnabled()
        {
            try
            {
                EnablePrivileges();
                IntPtr buffer;
                if (!AuditQuerySystemPolicy(new Guid[] { FileSystemSubcategory }, 1, out buffer)) return false;
                try
                {
                    AUDIT_POLICY_INFORMATION info = (AUDIT_POLICY_INFORMATION)Marshal.PtrToStructure(buffer, typeof(AUDIT_POLICY_INFORMATION));
                    return (info.AuditingInformation & (POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE)) != 0;
                }
                finally
                {
                    AuditFree(buffer);
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool EnablePolicy(out string error)
        {
            return SetPolicy(POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE, out error);
        }

        public static bool DisablePolicy(out string error)
        {
            return SetPolicy(POLICY_AUDIT_EVENT_NONE, out error);
        }

        private static bool SetPolicy(uint flags, out string error)
        {
            error = string.Empty;
            try
            {
                EnablePrivileges();
                AUDIT_POLICY_INFORMATION info = new AUDIT_POLICY_INFORMATION();
                info.AuditSubCategoryGuid = FileSystemSubcategory;
                info.AuditingInformation = flags;
                if (AuditSetSystemPolicy(new AUDIT_POLICY_INFORMATION[] { info }, 1)) return true;
                error = new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()).Message;
                return false;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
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
                if (Array.IndexOf(AllowedRights, parts[i].Trim()) < 0) return false;
            }
            return true;
        }

        /// <summary>
        /// Añade (o quita) la regla de auditoría de ClamGuard en una carpeta o
        /// archivo. La cuenta puede ser un SID («S-1-1-0» = Todos) o un nombre.
        /// </summary>
        public static bool SetSacl(string path, string account, string rights, bool enable, out string error)
        {
            error = string.Empty;
            if (string.IsNullOrEmpty(path)) { error = "Ruta vacía."; return false; }
            if (!Directory.Exists(path) && !File.Exists(path)) { error = "La ruta no existe."; return false; }
            if (enable && !IsAllowedRights(rights)) { error = "Permisos de auditoría no válidos."; return false; }
            if (string.IsNullOrEmpty(account)) account = "S-1-1-0";

            try
            {
                // Los datos van en variables de entorno: el script es fijo y no
                // se puede alterar con una ruta que contenga comillas.
                Dictionary<string, string> env = new Dictionary<string, string>();
                env["CG_AUDIT_PATH"] = path;
                env["CG_AUDIT_RIGHTS"] = rights ?? string.Empty;
                env["CG_AUDIT_ACCOUNT"] = account;

                StringBuilder sb = new StringBuilder();
                sb.AppendLine("$ErrorActionPreference = 'Stop'");
                sb.AppendLine("$path = $env:CG_AUDIT_PATH");
                sb.AppendLine("if ($env:CG_AUDIT_ACCOUNT -like 'S-1-*') { $sid = New-Object System.Security.Principal.SecurityIdentifier $env:CG_AUDIT_ACCOUNT }");
                sb.AppendLine("else { $sid = (New-Object System.Security.Principal.NTAccount $env:CG_AUDIT_ACCOUNT).Translate([System.Security.Principal.SecurityIdentifier]) }");
                sb.AppendLine("$acl = Get-Acl -LiteralPath $path -Audit");
                if (enable)
                {
                    sb.AppendLine("$rights = [System.Security.AccessControl.FileSystemRights]$env:CG_AUDIT_RIGHTS");
                    sb.AppendLine("$rule = New-Object System.Security.AccessControl.FileSystemAuditRule($sid, $rights, 'ContainerInherit,ObjectInherit', 'None', 'Success,Failure')");
                    sb.AppendLine("$acl.AddAuditRule($rule)");
                    sb.AppendLine("Set-Acl -LiteralPath $path -AclObject $acl");
                    sb.AppendLine("'SACL_OK'");
                }
                else
                {
                    // Solo las reglas de ClamGuard: misma cuenta, éxito y error,
                    // heredadas a carpetas y archivos. Las demás se conservan.
                    sb.AppendLine("$ours = @($acl.Audit | Where-Object { -not $_.IsInherited -and $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid -and $_.AuditFlags -eq 'Success, Failure' -and $_.InheritanceFlags -eq 'ContainerInherit, ObjectInherit' })");
                    sb.AppendLine("foreach ($r in $ours) { $acl.RemoveAuditRuleSpecific($r) }");
                    sb.AppendLine("Set-Acl -LiteralPath $path -AclObject $acl");
                    sb.AppendLine("'SACL_REMOVED ' + $ours.Count");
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

        /// <summary>
        /// Lee los eventos 4663 (acceso a objetos) desde la fecha indicada, como
        /// frases legibles.
        /// </summary>
        public static List<string> ReadRecentEvents(int maxEvents, DateTime sinceUtc)
        {
            List<string> result = new List<string>();
            foreach (AuditEvent e in ReadRecentEventRecords(maxEvents, sinceUtc))
                result.Add(ToReadable(e));
            return result;
        }

        /// <summary>
        /// Lee los eventos 4663 (acceso a objetos) desde la fecha indicada, del mas
        /// reciente al mas antiguo. Se usan los campos del evento, que no dependen
        /// del idioma de Windows: 1 = usuario, 2 = dominio, 6 = objeto,
        /// 9 = máscara de acceso, 11 = proceso.
        /// </summary>
        public static List<AuditEvent> ReadRecentEventRecords(int maxEvents, DateTime sinceUtc)
        {
            List<AuditEvent> result = new List<AuditEvent>();
            try
            {
                if (maxEvents < 1) maxEvents = 1;
                if (maxEvents > 5000) maxEvents = 5000;
                Dictionary<string, string> env = new Dictionary<string, string>();
                env["CG_AUDIT_SINCE"] = sinceUtc.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture);
                env["CG_AUDIT_MAX"] = maxEvents.ToString(CultureInfo.InvariantCulture);

                StringBuilder sb = new StringBuilder();
                sb.AppendLine("$ErrorActionPreference = 'SilentlyContinue'");
                sb.AppendLine("$since = [DateTime]::Parse($env:CG_AUDIT_SINCE, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)");
                sb.AppendLine("$events = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663; StartTime=$since} -MaxEvents ([int]$env:CG_AUDIT_MAX) 2>$null");
                sb.AppendLine("foreach ($e in $events) {");
                sb.AppendLine("  $p = $e.Properties");
                sb.AppendLine("  $f = @($e.TimeCreated.ToString('o'), $p[1].Value, $p[2].Value, $p[6].Value, ('{0}' -f $p[9].Value), $p[11].Value)");
                sb.AppendLine("  ($f | ForEach-Object { ([string]$_) -replace \"[`t`r`n]\", ' ' }) -join \"`t\"");
                sb.AppendLine("}");

                List<string> lines = new List<string>();
                PsScript.Run(sb.ToString(), env, 120000, System.Threading.CancellationToken.None, lines);
                for (int i = 0; i < lines.Count; i++)
                {
                    if (string.IsNullOrEmpty(lines[i])) continue;
                    AuditEvent parsed = ParseEvent(lines[i]);
                    if (parsed != null) result.Add(parsed);
                }
            }
            catch { }
            return result;
        }

        /// <summary>
        /// Convierte una línea «fecha\tusuario\tdominio\tobjeto\tmáscara\tproceso»
        /// en un evento; null si la línea no tiene todos los campos.
        /// </summary>
        public static AuditEvent ParseEvent(string line)
        {
            if (string.IsNullOrEmpty(line)) return null;
            string[] f = line.Split('\t');
            if (f.Length < 6) return null;
            AuditEvent e = new AuditEvent();
            e.TimeText = f[0];
            DateTime parsed;
            if (DateTime.TryParse(f[0], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out parsed))
            {
                e.Time = parsed.ToLocalTime();
                e.TimeText = e.Time.ToString("dd/MM/yyyy HH:mm:ss");
            }
            string user = string.IsNullOrEmpty(f[2]) ? f[1] : f[2] + "\\" + f[1];
            if (string.IsNullOrEmpty(user.Trim('\\'))) user = "?";
            e.User = user;
            e.Object = string.IsNullOrEmpty(f[3]) ? "?" : f[3];
            e.Mask = ParseMask(f[4]);
            e.Process = f[5] ?? string.Empty;
            return e;
        }

        /// <summary>
        /// Convierte una línea «fecha\tusuario\tdominio\tobjeto\tmáscara\tproceso»
        /// en una frase legible.
        /// </summary>
        public static string ToReadable(string line)
        {
            return ToReadable(ParseEvent(line));
        }

        public static string ToReadable(AuditEvent e)
        {
            if (e == null) return null;
            // Plantillas completas para que la frase se pueda traducir entera.
            string text = L10n.T("{0} - El usuario {1} {2} {3}", e.TimeText, e.User, L10n.T(DescribeMask(e.Mask)), e.Object);
            if (!string.IsNullOrEmpty(e.Process)) text += L10n.T(" (proceso: {0})", e.Process);
            return text;
        }

        public static uint ParseMask(string value)
        {
            if (string.IsNullOrEmpty(value)) return 0;
            value = value.Trim();
            uint mask;
            if (value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                uint.TryParse(value.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out mask))
                return mask;
            if (uint.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out mask)) return mask;
            return 0;
        }

        /// <summary>Verbo según la máscara de acceso del evento.</summary>
        public static string DescribeMask(uint mask)
        {
            if ((mask & 0x10000) != 0) return "eliminó";                       // DELETE
            if ((mask & 0x40000) != 0 || (mask & 0x80000) != 0) return "cambió los permisos de"; // WRITE_DAC / WRITE_OWNER
            if ((mask & 0x2) != 0 || (mask & 0x4) != 0) return "creó o modificó"; // WriteData / AppendData
            if ((mask & 0x20) != 0) return "ejecutó";                          // Execute
            if ((mask & 0x1) != 0) return "accedió (lectura) a";                // ReadData
            return "accedió a";
        }

        /// <summary>Tipo de acceso según la máscara (para la columna Acción).</summary>
        public static string DescribeMaskShort(uint mask)
        {
            if ((mask & 0x10000) != 0) return "Eliminación";
            if ((mask & 0x40000) != 0 || (mask & 0x80000) != 0) return "Cambio de permisos";
            if ((mask & 0x2) != 0 || (mask & 0x4) != 0) return "Creación o modificación";
            if ((mask & 0x20) != 0) return "Ejecución";
            if ((mask & 0x1) != 0) return "Lectura";
            return "Acceso";
        }
    }

    /// <summary>Un acceso a archivo registrado por Windows (evento 4663).</summary>
    public sealed class AuditEvent
    {
        /// <summary>Hora local del evento (MinValue si no se pudo leer).</summary>
        public DateTime Time { get; set; }

        /// <summary>Hora como texto «dd/MM/yyyy HH:mm:ss» (o el texto original).</summary>
        public string TimeText { get; set; }

        /// <summary>DOMINIO\usuario.</summary>
        public string User { get; set; }

        /// <summary>Archivo o carpeta.</summary>
        public string Object { get; set; }

        /// <summary>Máscara de acceso del evento.</summary>
        public uint Mask { get; set; }

        /// <summary>Ruta del proceso que hizo el acceso (puede estar vacía).</summary>
        public string Process { get; set; }

        /// <summary>Tipo de acceso, traducido.</summary>
        public string ActionText { get { return L10n.T(Audit.DescribeMaskShort(Mask)); } }
    }
}
