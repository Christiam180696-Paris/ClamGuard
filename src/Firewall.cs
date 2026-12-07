using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace ClamGuard
{
    public static class Firewall
    {
        private static string StateFile
        {
            get { return Path.Combine(AppPaths.DataDir, "firewall-state.txt"); }
        }
        public static bool IsElevated { get { return Elevation.IsElevated; } }
        public static bool RunNetsh(string arguments, out string output, out string error)
        {
            output = string.Empty;
            error = string.Empty;
            try
            {
                string cmdArgs = "/c chcp 65001 >nul & netsh " + arguments;
                ProcessResult r = Proc.Run("cmd.exe", cmdArgs, null, 60000, System.Threading.CancellationToken.None);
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

        public static string GetStatus()
        {
            string output, error;
            if (RunNetsh("advfirewall show allprofiles", out output, out error))
                return output;
            return "Error: " + error;
        }

        public static bool SetMode(string mode, out string error)
        {
            error = string.Empty;
            if (!Elevation.IsElevated)
            {
                error = "Se necesitan permisos de administrador para cambiar el cortafuegos.";
                return false;
            }
            string o, e;
            if (mode == "allowall")
            {
                // Permite todo el tráfico sin apagar el cortafuegos ni tocar las
                // reglas: se puede volver al modo activo sin perder nada.
                FirewallState.RestoreEnabledRules();
                if (!RunNetsh("advfirewall set allprofiles state on", out o, out e)) { error = e; return false; }
                if (!RunNetsh("advfirewall set allprofiles firewallpolicy allowinbound,allowoutbound", out o, out e)) { error = e; return false; }
                return true;
            }
            if (mode == "blockall")
            {
                if (!RunNetsh("advfirewall set allprofiles state on", out o, out e)) { error = e; return false; }
                if (!RunNetsh("advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound", out o, out e)) { error = e; return false; }
                // Solo se guarda la lista de reglas activas la primera vez: si se
                // aplicara dos veces, la segunda guardaría una lista vacía.
                if (!FirewallState.HasSavedRules())
                {
                    if (!FirewallState.SaveEnabledRules())
                    {
                        error = "No se pudo guardar la lista de reglas activas; no se deshabilitan las reglas.";
                        return false;
                    }
                    // Deshabilitar reglas existentes para que el bloqueo sea efectivo (estilo TinyWall)
                    RunNetsh("advfirewall firewall set rule all new enable=no", out o, out e);
                }
                return true;
            }
            // active (por defecto): bloquear entrada, permitir salida.
            // Solo se reactivan las reglas que estaban activas antes del modo
            // "bloquear todo"; nunca se activan todas las reglas de Windows
            // (eso abriría Escritorio remoto, SMB, WinRM, etc.).
            FirewallState.RestoreEnabledRules();
            if (!RunNetsh("advfirewall set allprofiles state on", out o, out e)) { error = e; return false; }
            if (!RunNetsh("advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound", out o, out e)) { error = e; return false; }
            return true;
        }

        /// <summary>
        /// Elimina caracteres que romperían la orden de netsh o de cmd.exe.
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

        private static bool IsSafeProgramPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            if (path.IndexOfAny(new char[] { '"', '%', '^', '|', '<', '>', '\r', '\n' }) >= 0) return false;
            try { return File.Exists(path); }
            catch { return false; }
        }

        public static bool AddProgram(string name, string path, bool allow, out string error)
        {
            error = string.Empty;
            name = SafeRuleName(name);
            if (name.Length == 0) { error = "Nombre de regla no válido."; return false; }
            if (!IsSafeProgramPath(path)) { error = "La ruta del programa no es válida o contiene caracteres no permitidos."; return false; }
            string action = allow ? "allow" : "block";
            string args = "advfirewall firewall add rule name=\"" + name + "\" dir=in action=" + action + " program=\"" + path + "\" enable=yes";
            string o, e;
            if (!RunNetsh(args, out o, out e)) { error = e; return false; }
            string argsOut = "advfirewall firewall add rule name=\"" + name + " (salida)\" dir=out action=" + action + " program=\"" + path + "\" enable=yes";
            RunNetsh(argsOut, out o, out e);
            return true;
        }

        public static bool RemoveProgram(string name, out string error)
        {
            error = string.Empty;
            name = SafeRuleName(name);
            if (name.Length == 0) { error = "Nombre de regla no válido."; return false; }
            string o, e;
            RunNetsh("advfirewall firewall delete rule name=\"" + name + "\"", out o, out e);
            RunNetsh("advfirewall firewall delete rule name=\"" + name + " (salida)\"", out o, out e);
            return true;
        }

        public static bool AddPort(string name, int port, string protocol, bool allow, out string error)
        {
            error = string.Empty;
            name = SafeRuleName(name);
            if (name.Length == 0) { error = "Nombre de regla no válido."; return false; }
            if (port < 1 || port > 65535) { error = "Puerto fuera de rango (1-65535)."; return false; }
            string proto = (protocol ?? string.Empty).ToUpperInvariant();
            if (proto != "TCP" && proto != "UDP") { error = "Protocolo no válido."; return false; }
            string action = allow ? "allow" : "block";
            // Solo se crea la regla de entrada: abrir un puerto local de salida
            // no tiene sentido con la política de salida permitida.
            string args = "advfirewall firewall add rule name=\"" + name + "\" dir=in action=" + action + " protocol=" + proto + " localport=" + port + " enable=yes";
            string o, e;
            if (!RunNetsh(args, out o, out e)) { error = e; return false; }
            return true;
        }

        public static bool RemovePort(string name, out string error)
        {
            error = string.Empty;
            name = SafeRuleName(name);
            if (name.Length == 0) { error = "Nombre de regla no válido."; return false; }
            string o, e;
            RunNetsh("advfirewall firewall delete rule name=\"" + name + "\"", out o, out e);
            RunNetsh("advfirewall firewall delete rule name=\"" + name + " (salida)\"", out o, out e);
            return true;
        }

        public static List<string> ListRules()
        {
            List<string> result = new List<string>();
            string o, e;
            if (RunNetsh("advfirewall firewall show rule name=all", out o, out e))
            {
                string[] lines = o.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 0; i < lines.Length; i++)
                {
                    string line = lines[i].Trim();
                    if (line.IndexOf("Nombre de regla", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        line.IndexOf("Rule Name", StringComparison.OrdinalIgnoreCase) >= 0)
                        result.Add(line);
                }
            }
            return result;
        }
    }
}
