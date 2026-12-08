using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace ClamGuard
{
    /// <summary>
    /// Permisos que necesita clamd cuando se ejecuta con la cuenta LocalService:
    /// leer las firmas y su configuración, y escribir en su carpeta de trabajo
    /// (registro y temporales). No tiene acceso al resto de la carpeta de datos
    /// (cuarentena, historial, configuración de ClamGuard…).
    /// </summary>
    public static class EngineAccess
    {
        private static readonly object Sync = new object();
        private static bool _granted;

        public static SecurityIdentifier LocalServiceSid
        {
            get { return new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null); }
        }

        public static void Grant()
        {
            lock (Sync)
            {
                if (_granted) return;
                _granted = true;
            }
            if (!Elevation.IsElevated || !SecureFs.IsOwnDataDirectory(AppPaths.DataDir)) return;
            try
            {
                InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                AddDirectoryRule(AppPaths.DatabaseDir, FileSystemRights.ReadAndExecute, inherit);
                AddDirectoryRule(AppPaths.EngineDir, FileSystemRights.Modify, inherit);
                if (File.Exists(AppPaths.ClamdConf))
                {
                    FileSecurity fs = File.GetAccessControl(AppPaths.ClamdConf);
                    fs.AddAccessRule(new FileSystemAccessRule(LocalServiceSid, FileSystemRights.Read, AccessControlType.Allow));
                    File.SetAccessControl(AppPaths.ClamdConf, fs);
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudieron dar permisos al motor: " + ex.Message);
            }
        }

        /// <summary>Se vuelve a llamar tras reescribir clamd.conf.</summary>
        public static void Regrant()
        {
            lock (Sync) { _granted = false; }
            Grant();
        }

        private static void AddDirectoryRule(string dir, FileSystemRights rights, InheritanceFlags inherit)
        {
            Directory.CreateDirectory(dir);
            DirectorySecurity ds = Directory.GetAccessControl(dir);
            ds.AddAccessRule(new FileSystemAccessRule(LocalServiceSid, rights, inherit, PropagationFlags.None,
                AccessControlType.Allow));
            Directory.SetAccessControl(dir, ds);
        }
    }

    /// <summary>
    /// Estado del motor del residente, guardado en state.json para que la
    /// interfaz y la bandeja muestren si la protección funciona de verdad.
    /// </summary>
    public static class EngineHealth
    {
        public const string Ok = "ok";
        public const string Starting = "iniciando";
        public const string Stopped = "detenido";
        public const string Failed = "error";
        public const string PortBusy = "puerto-ocupado";
        public const string NotInstalled = "sin-motor";

        private static readonly object Sync = new object();
        private static string _last;

        public static void Report(string status, string detail)
        {
            string key = status + "|" + (detail ?? string.Empty);
            lock (Sync)
            {
                if (string.Equals(key, _last, StringComparison.Ordinal)) return;
                _last = key;
            }
            StateStore.Mutate(delegate(AppState s)
            {
                s.EngineStatus = status;
                s.EngineDetail = detail ?? string.Empty;
                s.EngineStatusUtc = AppState.ToUtc(DateTime.UtcNow);
            });
        }

        /// <summary>Texto para la interfaz, o null si el motor funciona.</summary>
        public static string Describe(AppState state)
        {
            if (state == null || string.IsNullOrEmpty(state.EngineStatus) || state.EngineStatus == Ok) return null;
            switch (state.EngineStatus)
            {
                case Starting: return "El motor se está iniciando y cargando las firmas.";
                case PortBusy: return "Otro programa ocupa el puerto del motor: " + state.EngineDetail;
                case NotInstalled: return "ClamAV no está instalado; la protección residente no puede analizar.";
                case Stopped: return "El motor está detenido.";
                default: return "El motor no funciona. " + state.EngineDetail;
            }
        }
    }

    /// <summary>
    /// Inicia un proceso con la cuenta NT AUTHORITY\LocalService. Solo funciona
    /// desde un servicio que se ejecuta como SYSTEM.
    ///
    /// clamd analiza contenido que puede ser malicioso; si uno de sus analizadores
    /// de formatos tuviera un fallo, con LocalService el atacante no obtendría
    /// privilegios de sistema. El residente le envía el contenido por la red
    /// local (INSTREAM), así que clamd no necesita leer los archivos de usuarios.
    /// </summary>
    public static class LowPrivilegeLauncher
    {
        private const int LOGON32_LOGON_SERVICE = 5;
        private const int LOGON32_PROVIDER_DEFAULT = 0;
        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        // El motor nace con prioridad baja: cede la CPU al trabajo del usuario.
        private const uint BELOW_NORMAL_PRIORITY_CLASS = 0x00004000;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LogonUserW(string user, string domain, string password, int logonType,
            int provider, out IntPtr token);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessAsUserW(IntPtr token, string application, StringBuilder commandLine,
            IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint flags, IntPtr environment,
            string currentDirectory, ref STARTUPINFO startup, out PROCESS_INFORMATION info);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        public static Process Start(string exe, string arguments, string workingDirectory, IDictionary<string, string> extraEnvironment)
        {
            Privileges.Enable("SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege", "SeTcbPrivilege");

            IntPtr token;
            if (!LogonUserW("LocalService", "NT AUTHORITY", null, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, out token))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "No se pudo obtener la cuenta LocalService");

            IntPtr env = IntPtr.Zero;
            try
            {
                env = BuildEnvironment(extraEnvironment);
                STARTUPINFO si = new STARTUPINFO();
                si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
                si.lpDesktop = string.Empty;
                StringBuilder cmd = new StringBuilder(Cmd.Quote(exe) + " " + arguments);
                PROCESS_INFORMATION pi;
                if (!CreateProcessAsUserW(token, exe, cmd, IntPtr.Zero, IntPtr.Zero, false,
                    CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS, env, workingDirectory, ref si, out pi))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "No se pudo iniciar el motor con LocalService");
                }
                try
                {
                    return Process.GetProcessById(pi.dwProcessId);
                }
                finally
                {
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
            }
            finally
            {
                if (env != IntPtr.Zero) Marshal.FreeHGlobal(env);
                CloseHandle(token);
            }
        }

        /// <summary>
        /// Bloque de entorno Unicode («NOMBRE=valor\0…\0\0») ordenado, con las
        /// variables básicas del sistema y las adicionales indicadas.
        /// </summary>
        private static IntPtr BuildEnvironment(IDictionary<string, string> extra)
        {
            SortedDictionary<string, string> vars = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string[] keep = new string[] { "SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "NUMBER_OF_PROCESSORS",
                "PROCESSOR_ARCHITECTURE", "OS" };
            IDictionary current = Environment.GetEnvironmentVariables();
            foreach (string name in keep)
            {
                object value = current[name];
                if (value != null) vars[name] = value.ToString();
            }
            vars["PATH"] = SystemTools.System32 + ";" + Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (extra != null)
            {
                foreach (KeyValuePair<string, string> pair in extra) vars[pair.Key] = pair.Value;
            }
            StringBuilder sb = new StringBuilder();
            foreach (KeyValuePair<string, string> pair in vars) sb.Append(pair.Key).Append('=').Append(pair.Value).Append('\0');
            sb.Append('\0');
            return Marshal.StringToHGlobalUni(sb.ToString());
        }

        /// <summary>Indica si el proceso actual se ejecuta como SYSTEM.</summary>
        public static bool IsRunningAsSystem
        {
            get
            {
                try
                {
                    using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                        return id.User != null && id.User.IsWellKnown(WellKnownSidType.LocalSystemSid);
                }
                catch
                {
                    return false;
                }
            }
        }
    }
}
