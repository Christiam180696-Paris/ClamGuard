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
                if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
                {
                    string deployError;
                    if (!Deployment.Deploy(out exe, out deployError)) { error = deployError; return false; }
                }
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
}
