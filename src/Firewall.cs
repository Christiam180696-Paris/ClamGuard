using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace ClamGuard
{
    /// <summary>
    /// Regla del cortafuegos tal como la devuelve Get-NetFirewallRule. Los
    /// valores de Enabled, Direction y Action no dependen del idioma de Windows.
    /// </summary>
    public sealed class FirewallRule
    {
        public string Id = string.Empty;
        public string DisplayName = string.Empty;
        public bool Enabled;
        public string Direction = string.Empty;
        public string Action = string.Empty;
        public string Program = string.Empty;
        public string Protocol = string.Empty;
        public string LocalPort = string.Empty;
        public string Group = string.Empty;

        public bool IsAllow { get { return string.Equals(Action, "Allow", StringComparison.OrdinalIgnoreCase); } }
        public bool IsInbound { get { return string.Equals(Direction, "Inbound", StringComparison.OrdinalIgnoreCase); } }
        public bool HasProgram
        {
            get { return Program.Length > 0 && !string.Equals(Program, "Any", StringComparison.OrdinalIgnoreCase); }
        }
        public bool HasLocalPort
        {
            get { return LocalPort.Length > 0 && !string.Equals(LocalPort, "Any", StringComparison.OrdinalIgnoreCase); }
        }
    }

    /// <summary>
    /// Administración del cortafuegos de Windows con los cmdlets de NetSecurity.
    /// - Las reglas se identifican por su identificador único (Name), no por su
    ///   nombre visible: «netsh set rule name=X» cambiaba todas las reglas con
    ///   ese nombre, aunque solo una estuviera activa.
    /// - Los datos se leen en campos fijos, no del texto traducido de netsh.
    /// - Los valores variables (nombres, rutas) se pasan por variables de entorno.
    /// </summary>
    public static class Firewall
    {
        public const string RuleGroup = "ClamGuard";
        private const string StateHeader = "#ClamGuard-firewall-v2";

        private static string StateFile
        {
            get { return Path.Combine(AppPaths.DataDir, "firewall-state.txt"); }
        }

        public static bool IsElevated { get { return Elevation.IsElevated; } }

        private static bool RunPs(string script, Dictionary<string, string> env, List<string> lines, out string error)
        {
            error = string.Empty;
            try
            {
                ProcessResult r = PsScript.Run("$ErrorActionPreference = 'Stop'\r\n" + script, env, 120000,
                    CancellationToken.None, lines);
                if (r.ExitCode != 0)
                {
                    error = string.IsNullOrEmpty(r.Error) ? "PowerShell devolvió el código " + r.ExitCode : r.Error;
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

        // ------------------------------------------------------------------
        // Consulta
        // ------------------------------------------------------------------

        /// <summary>Estado de los perfiles (dominio, privado y público).</summary>
        public static string GetStatus()
        {
            List<string> lines = new List<string>();
            string error;
            string script =
                "Get-NetFirewallProfile | ForEach-Object { '{0}: activo={1}, entrada={2}, salida={3}' -f $_.Name, $_.Enabled, $_.DefaultInboundAction, $_.DefaultOutboundAction }";
            if (!RunPs(script, null, lines, out error)) return "Error: " + error;
            return string.Join(Environment.NewLine, lines.ToArray());
        }

        /// <summary>
        /// Devuelve true si el cortafuegos está activo en todos los perfiles.
        /// </summary>
        public static bool AllProfilesEnabled(out string detail)
        {
            List<string> lines = new List<string>();
            string error;
            detail = string.Empty;
            if (!RunPs("Get-NetFirewallProfile | ForEach-Object { '{0}={1}' -f $_.Name, $_.Enabled }", null, lines, out error))
            {
                detail = error;
                return false;
            }
            bool all = lines.Count > 0;
            foreach (string line in lines)
            {
                detail += line + " ";
                if (!line.EndsWith("=True", StringComparison.OrdinalIgnoreCase)) all = false;
            }
            return all;
        }

        /// <summary>
        /// Lista todas las reglas con su programa y puertos (filtros obtenidos en
        /// bloque, no regla a regla, para que sea rápido).
        /// </summary>
        public static List<FirewallRule> ListRules(out string error)
        {
            List<FirewallRule> rules = new List<FirewallRule>();
            List<string> lines = new List<string>();
            string script =
                "$apps = @{}; Get-NetFirewallApplicationFilter -All | ForEach-Object { $apps[$_.InstanceID] = $_.Program }\r\n" +
                "$ports = @{}; Get-NetFirewallPortFilter -All | ForEach-Object { $ports[$_.InstanceID] = $_ }\r\n" +
                "Get-NetFirewallRule -All | ForEach-Object {\r\n" +
                "  $p = $ports[$_.Name]\r\n" +
                "  $f = @($_.Name, $_.DisplayName, $_.Enabled, $_.Direction, $_.Action, $apps[$_.Name], $(if ($p) { $p.Protocol } else { '' }), $(if ($p) { ($p.LocalPort -join ',') } else { '' }), $_.Group)\r\n" +
                "  ($f | ForEach-Object { ([string]$_) -replace \"[`t`r`n]\", ' ' }) -join \"`t\"\r\n" +
                "}";
            if (!RunPs(script, null, lines, out error)) return rules;
            foreach (string line in lines)
            {
                string[] f = line.Split('\t');
                if (f.Length < 9) continue;
                FirewallRule rule = new FirewallRule();
                rule.Id = f[0];
                rule.DisplayName = f[1];
                rule.Enabled = string.Equals(f[2], "True", StringComparison.OrdinalIgnoreCase);
                rule.Direction = f[3];
                rule.Action = f[4];
                rule.Program = f[5];
                rule.Protocol = f[6];
                rule.LocalPort = f[7];
                rule.Group = f[8];
                rules.Add(rule);
            }
            return rules;
        }

        // ------------------------------------------------------------------
        // Modos
        // ------------------------------------------------------------------

        public static bool SetMode(string mode, out string error)
        {
            error = string.Empty;
            if (!Elevation.IsElevated)
            {
                error = "Se necesitan permisos de administrador para cambiar el cortafuegos.";
                return false;
            }
            if (mode == "blockall")
            {
                // Primero se guarda qué reglas están activas; si no se puede
                // guardar, no se cambia nada (antes se bloqueaba a medias).
                if (!HasSavedRules() && !SaveEnabledRules(out error))
                {
                    error = "No se pudo guardar la lista de reglas activas; no se cambia el cortafuegos. " + error;
                    return false;
                }
                if (!SetProfiles("Block", "Block", out error)) return false;
                return DisableSavedRules(out error);
            }

            // «Normal» y «Permitir todo»: se reactivan exactamente las reglas que
            // estaban activas antes de «Bloquear todo» (nunca todas las de Windows).
            if (!RestoreEnabledRules(out error)) return false;
            if (mode == "allowall") return SetProfiles("Allow", "Allow", out error);
            return SetProfiles("Block", "Allow", out error);
        }

        private static bool SetProfiles(string inbound, string outbound, out string error)
        {
            Dictionary<string, string> env = new Dictionary<string, string>();
            env["CG_IN"] = inbound;
            env["CG_OUT"] = outbound;
            return RunPs("Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction $env:CG_IN -DefaultOutboundAction $env:CG_OUT",
                env, null, out error);
        }

        public static bool HasSavedRules()
        {
            try { return File.Exists(StateFile); }
            catch { return false; }
        }

        /// <summary>Guarda los identificadores únicos de las reglas activas.</summary>
        public static bool SaveEnabledRules(out string error)
        {
            AppPaths.EnsureLayout();
            List<string> lines = new List<string>();
            if (!RunPs("Get-NetFirewallRule -Enabled True | ForEach-Object { $_.Name }", null, lines, out error)) return false;
            if (lines.Count == 0) { error = "No se encontraron reglas activas."; return false; }
            List<string> content = new List<string>();
            content.Add(StateHeader);
            content.AddRange(lines);
            File.WriteAllLines(StateFile, content.ToArray(), new UTF8Encoding(false));
            return true;
        }

        private static bool DisableSavedRules(out string error)
        {
            Dictionary<string, string> env = new Dictionary<string, string>();
            env["CG_STATE"] = StateFile;
            return RunPs(
                "$ids = Get-Content -LiteralPath $env:CG_STATE | Where-Object { $_ -and -not $_.StartsWith('#') }\r\n" +
                "foreach ($id in $ids) { Disable-NetFirewallRule -Name $id -ErrorAction SilentlyContinue }",
                env, null, out error);
        }

        /// <summary>
        /// Reactiva las reglas guardadas por su identificador. Los archivos de
        /// versiones anteriores (sin cabecera) guardaban el nombre visible.
        /// </summary>
        public static bool RestoreEnabledRules(out string error)
        {
            error = string.Empty;
            if (!HasSavedRules()) return true;
            Dictionary<string, string> env = new Dictionary<string, string>();
            env["CG_STATE"] = StateFile;
            env["CG_HEADER"] = StateHeader;
            bool ok = RunPs(
                "$lines = @(Get-Content -LiteralPath $env:CG_STATE)\r\n" +
                "$v2 = $lines.Count -gt 0 -and $lines[0] -eq $env:CG_HEADER\r\n" +
                "foreach ($l in $lines) {\r\n" +
                "  if (-not $l -or $l.StartsWith('#')) { continue }\r\n" +
                "  if ($v2) { Enable-NetFirewallRule -Name $l -ErrorAction SilentlyContinue }\r\n" +
                "  else { Enable-NetFirewallRule -DisplayName $l -ErrorAction SilentlyContinue }\r\n" +
                "}",
                env, null, out error);
            if (ok)
            {
                try { File.Delete(StateFile); } catch { }
            }
            return ok;
        }

        /// <summary>Restablece la configuración predeterminada de Windows.</summary>
        public static bool ResetToDefaults(out string error)
        {
            error = string.Empty;
            if (!Elevation.IsElevated)
            {
                error = "Se necesitan permisos de administrador.";
                return false;
            }
            ProcessResult r = Proc.Run("netsh.exe", "advfirewall reset", null, 60000, CancellationToken.None);
            if (r.ExitCode != 0)
            {
                error = string.IsNullOrEmpty(r.Error) ? r.Output : r.Error;
                return false;
            }
            try { if (File.Exists(StateFile)) File.Delete(StateFile); } catch { }
            return true;
        }

        // ------------------------------------------------------------------
        // Reglas de ClamGuard (programas y puertos)
        // ------------------------------------------------------------------

        /// <summary>
        /// Elimina caracteres de control y limita la longitud del nombre visible.
        /// </summary>
        public static string SafeRuleName(string name)
        {
            if (name == null) return string.Empty;
            StringBuilder sb = new StringBuilder();
            foreach (char c in name)
            {
                if (c == '"' || c == '%' || c == '^' || c == '&' || c == '|' || c == '<' || c == '>' || c < 32) continue;
                sb.Append(c);
            }
            string result = sb.ToString().Trim();
            if (result.Length > 200) result = result.Substring(0, 200);
            return result;
        }

        public static bool AddProgram(string name, string path, bool allow, out string error)
        {
            error = string.Empty;
            name = SafeRuleName(name);
            if (name.Length == 0) { error = "Nombre de regla no válido."; return false; }
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) { error = "La ruta del programa no es válida."; return false; }
            Dictionary<string, string> env = new Dictionary<string, string>();
            env["CG_NAME"] = name;
            env["CG_PROGRAM"] = path;
            env["CG_ACTION"] = allow ? "Allow" : "Block";
            env["CG_GROUP"] = RuleGroup;
            return RunPs(
                "New-NetFirewallRule -DisplayName $env:CG_NAME -Group $env:CG_GROUP -Direction Inbound -Action $env:CG_ACTION -Program $env:CG_PROGRAM -Enabled True | Out-Null\r\n" +
                "New-NetFirewallRule -DisplayName ($env:CG_NAME + ' (salida)') -Group $env:CG_GROUP -Direction Outbound -Action $env:CG_ACTION -Program $env:CG_PROGRAM -Enabled True | Out-Null",
                env, null, out error);
        }

        public static bool RemoveProgram(string name, out string error)
        {
            return RemoveByDisplayName(name, out error);
        }

        public static bool AddPort(string name, int port, string protocol, bool allow, out string error)
        {
            error = string.Empty;
            name = SafeRuleName(name);
            if (name.Length == 0) { error = "Nombre de regla no válido."; return false; }
            if (port < 1 || port > 65535) { error = "Puerto fuera de rango (1-65535)."; return false; }
            string proto = (protocol ?? string.Empty).ToUpperInvariant();
            if (proto != "TCP" && proto != "UDP") { error = "Protocolo no válido."; return false; }
            Dictionary<string, string> env = new Dictionary<string, string>();
            env["CG_NAME"] = name;
            env["CG_PROTO"] = proto;
            env["CG_PORT"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            env["CG_ACTION"] = allow ? "Allow" : "Block";
            env["CG_GROUP"] = RuleGroup;
            // Solo regla de entrada: con la salida permitida no tiene sentido otra.
            return RunPs(
                "New-NetFirewallRule -DisplayName $env:CG_NAME -Group $env:CG_GROUP -Direction Inbound -Action $env:CG_ACTION -Protocol $env:CG_PROTO -LocalPort ([int]$env:CG_PORT) -Enabled True | Out-Null",
                env, null, out error);
        }

        public static bool RemovePort(string name, out string error)
        {
            return RemoveByDisplayName(name, out error);
        }

        /// <summary>
        /// Quita las reglas con ese nombre visible y su regla de salida asociada.
        /// </summary>
        private static bool RemoveByDisplayName(string name, out string error)
        {
            error = string.Empty;
            name = SafeRuleName(name);
            if (name.Length == 0) { error = "Nombre de regla no válido."; return false; }
            Dictionary<string, string> env = new Dictionary<string, string>();
            env["CG_NAME"] = name;
            return RunPs(
                "Remove-NetFirewallRule -DisplayName $env:CG_NAME -ErrorAction SilentlyContinue\r\n" +
                "Remove-NetFirewallRule -DisplayName ($env:CG_NAME + ' (salida)') -ErrorAction SilentlyContinue",
                env, null, out error);
        }
    }

    /// <summary>
    /// Compatibilidad con el nombre anterior de estas operaciones.
    /// </summary>
    public static class FirewallState
    {
        public static bool ResetToDefaults(out string error)
        {
            return Firewall.ResetToDefaults(out error);
        }
    }
}
