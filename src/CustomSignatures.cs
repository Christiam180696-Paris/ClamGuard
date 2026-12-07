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
}
