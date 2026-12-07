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

            // Se consulta con Get-NetFirewallProfile: no depende del idioma de Windows.
            string fwDetail;
            bool fwOn = Firewall.AllProfilesEnabled(out fwDetail);
            Line(sb, fwOn, "Cortafuegos de Windows activo en todos los perfiles" + (fwOn ? string.Empty : " (" + fwDetail.Trim() + ")"), ref problems);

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
