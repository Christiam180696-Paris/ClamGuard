using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace ClamGuard
{
    /// <summary>
    /// Identifica qué proceso ha tocado una trampa (Restart Manager o mayor
    /// escritor a disco) y decide si ese proceso es de confianza.
    /// Nada de esto lanza excepciones: sin datos, se devuelve vacío o null.
    /// </summary>
    public static class CulpritFinder
    {
        private const int ERROR_SUCCESS = 0;
        private const int ERROR_MORE_DATA = 234;
        private const int CCH_RM_SESSION_KEY = 32;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const double MinBytesPerSecond = 2.0 * 1024 * 1024;
        private const double DominanceFactor = 3.0;

        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME
        {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct RM_UNIQUE_PROCESS
        {
            public int dwProcessId;
            public FILETIME ProcessStartTime;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct RM_PROCESS_INFO
        {
            public RM_UNIQUE_PROCESS Process;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string strAppName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
            public string strServiceShortName;
            public int ApplicationType;
            public uint AppStatus;
            public uint TSSessionId;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bRestartable;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, StringBuilder strSessionKey);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        private static extern int RmRegisterResources(uint pSessionHandle, uint nFiles, string[] rgsFilenames,
            uint nApplications, IntPtr rgApplications, uint nServices, string[] rgsServiceNames);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        private static extern int RmGetList(uint dwSessionHandle, out uint pnProcInfoNeeded, ref uint pnProcInfo,
            [In, Out] RM_PROCESS_INFO[] rgAffectedApps, ref uint lpdwRebootReasons);

        [DllImport("rstrtmgr.dll")]
        private static extern int RmEndSession(uint pSessionHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessIoCounters(IntPtr hProcess, out IO_COUNTERS lpIoCounters);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageName(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        /// <summary>
        /// PIDs de los procesos que tienen el archivo abierto (Restart Manager).
        /// Devuelve un array vacío si falla.
        /// </summary>
        public static int[] ProcessesUsing(string path)
        {
            uint session = 0;
            bool started = false;
            try
            {
                if (string.IsNullOrEmpty(path)) return new int[0];
                StringBuilder key = new StringBuilder(CCH_RM_SESSION_KEY + 1);
                if (RmStartSession(out session, 0, key) != ERROR_SUCCESS) return new int[0];
                started = true;
                if (RmRegisterResources(session, 1, new string[] { path }, 0, IntPtr.Zero, 0, null) != ERROR_SUCCESS)
                    return new int[0];

                uint needed = 0;
                uint count = 0;
                uint reasons = 0;
                RM_PROCESS_INFO[] info = new RM_PROCESS_INFO[0];
                int rc = RmGetList(session, out needed, ref count, info, ref reasons);
                // Reintento: entre llamadas puede aparecer otro proceso.
                for (int attempt = 0; rc == ERROR_MORE_DATA && attempt < 5; attempt++)
                {
                    info = new RM_PROCESS_INFO[needed + 4];
                    count = (uint)info.Length;
                    rc = RmGetList(session, out needed, ref count, info, ref reasons);
                }
                if (rc != ERROR_SUCCESS) return new int[0];

                List<int> pids = new List<int>();
                for (int i = 0; i < count && i < info.Length; i++)
                {
                    int pid = info[i].Process.dwProcessId;
                    if (pid > 0 && !pids.Contains(pid)) pids.Add(pid);
                }
                return pids.ToArray();
            }
            catch
            {
                return new int[0];
            }
            finally
            {
                if (started)
                {
                    try { RmEndSession(session); } catch { }
                }
            }
        }

        /// <summary>
        /// WriteTransferCount de cada proceso que se pueda abrir.
        /// </summary>
        public static Dictionary<int, ulong> SampleWrites()
        {
            Dictionary<int, ulong> result = new Dictionary<int, ulong>();
            Process[] all;
            try { all = Process.GetProcesses(); }
            catch { return result; }
            foreach (Process p in all)
            {
                try
                {
                    int pid = p.Id;
                    if (pid <= 4) continue;
                    IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                    if (h == IntPtr.Zero) continue;
                    try
                    {
                        IO_COUNTERS io;
                        if (GetProcessIoCounters(h, out io)) result[pid] = io.WriteTransferCount;
                    }
                    finally
                    {
                        CloseHandle(h);
                    }
                }
                catch
                {
                }
                finally
                {
                    try { p.Dispose(); } catch { }
                }
            }
            return result;
        }

        /// <summary>
        /// PID del mayor escritor entre dos muestras, o 0 si no hay un culpable claro:
        /// debe escribir al menos 2 MB/s, al menos 3 veces más que el segundo y ser elegible.
        /// Los no elegibles cuentan como "segundo" (no hay deducción clara).
        /// </summary>
        public static int PickTopWriter(Dictionary<int, ulong> before, Dictionary<int, ulong> after, double seconds, Func<int, bool> eligible)
        {
            try
            {
                if (before == null || after == null || seconds <= 0) return 0;
                int topPid = 0;
                double top = 0;
                double second = 0;
                foreach (KeyValuePair<int, ulong> kv in after)
                {
                    ulong prev;
                    if (!before.TryGetValue(kv.Key, out prev)) continue;
                    if (kv.Value <= prev) continue;
                    double rate = (double)(kv.Value - prev) / seconds;
                    if (rate > top)
                    {
                        second = top;
                        top = rate;
                        topPid = kv.Key;
                    }
                    else if (rate > second)
                    {
                        second = rate;
                    }
                }
                if (topPid == 0) return 0;
                if (top < MinBytesPerSecond) return 0;
                if (top < DominanceFactor * second) return 0;
                if (eligible != null && !eligible(topPid)) return 0;
                return topPid;
            }
            catch
            {
                return 0;
            }
        }

        /// <summary>
        /// Ruta completa del ejecutable del proceso, o null si no se puede obtener.
        /// </summary>
        public static string ImagePath(int pid)
        {
            try
            {
                IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (h == IntPtr.Zero) return null;
                try
                {
                    StringBuilder sb = new StringBuilder(1024);
                    uint size = (uint)sb.Capacity;
                    if (!QueryFullProcessImageName(h, 0, sb, ref size)) return null;
                    return sb.ToString();
                }
                finally
                {
                    CloseHandle(h);
                }
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// True si el proceso nunca se debe cortar: sistema, Program Files, firma válida
        /// de cualquier editor, ClamGuard, ClamAV, Explorer, OneDrive o lista de permitidos.
        /// Sin ruta no hay datos y no se corta.
        /// </summary>
        public static bool IsTrustedImage(string imagePath, string clamAvDir)
        {
            if (string.IsNullOrEmpty(imagePath)) return true;
            try
            {
                string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
                string pf64 = Environment.GetEnvironmentVariable("ProgramW6432");
                // Windows es de confianza salvo sus subcarpetas donde un usuario sin
                // privilegios puede escribir y ejecutar (Temp, Tasks, spool...).
                if (AppPaths.IsUnder(imagePath, windows) && !IsUserWritableUnderWindows(imagePath, windows))
                    return true;
                if (AppPaths.IsUnder(imagePath, pf)
                    || AppPaths.IsUnder(imagePath, pf86)
                    || AppPaths.IsUnder(imagePath, pf64))
                    return true;
                if (AppPaths.IsUnder(imagePath, Deployment.InstallDir)) return true;
                if (!string.IsNullOrEmpty(clamAvDir) && AppPaths.IsUnder(imagePath, clamAvDir)) return true;
                if (IsQuietTrusted(imagePath)) return true;
                if (Authenticode.Verify(imagePath) == 0) return true;
                string sha;
                if (AllowList.IsAllowed(imagePath, out sha)) return true;
                return false;
            }
            catch
            {
                // Ante un fallo inesperado, sin datos fiables no se corta.
                return true;
            }
        }

        // Subcarpetas de %WINDIR% escribibles por usuarios estandar.
        private static readonly string[][] WritableUnderWindows = new string[][]
        {
            new string[] { "Temp" },
            new string[] { "Tasks" },
            new string[] { "Tracing" },
            new string[] { "Registration", "CRMLog" },
            new string[] { "System32", "Tasks" },
            new string[] { "System32", "Tasks_Migrated" },
            new string[] { "SysWOW64", "Tasks" },
            new string[] { "System32", "spool", "drivers", "color" },
            new string[] { "System32", "spool", "PRINTERS" },
            new string[] { "System32", "spool", "SERVERS" },
            new string[] { "System32", "Microsoft", "Crypto", "RSA", "MachineKeys" },
            new string[] { "System32", "com", "dmp" },
            new string[] { "System32", "FxsTmp" },
            new string[] { "SysWOW64", "com", "dmp" },
            new string[] { "SysWOW64", "FxsTmp" },
            new string[] { "debug" },
            new string[] { "PLA", "Reports" },
            new string[] { "PLA", "Rules" },
            new string[] { "PLA", "Templates" }
        };

        private static bool IsUserWritableUnderWindows(string imagePath, string windows)
        {
            foreach (string[] parts in WritableUnderWindows)
            {
                string dir = windows;
                foreach (string part in parts) dir = Path.Combine(dir, part);
                if (AppPaths.IsUnder(imagePath, dir)) return true;
            }
            return false;
        }

        /// <summary>
        /// Explorer y OneDrive: de confianza y solo se registran como información, sin aviso.
        /// </summary>
        public static bool IsQuietTrusted(string imagePath)
        {
            if (string.IsNullOrEmpty(imagePath)) return false;
            try
            {
                string name = Path.GetFileName(imagePath);
                string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (string.Equals(name, "explorer.exe", StringComparison.OrdinalIgnoreCase))
                    return string.Equals(Path.GetFullPath(imagePath),
                        Path.GetFullPath(Path.Combine(windows, "explorer.exe")), StringComparison.OrdinalIgnoreCase);
                if (string.Equals(name, "OneDrive.exe", StringComparison.OrdinalIgnoreCase))
                {
                    string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                    string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                    string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
                    if (AppPaths.IsUnder(imagePath, Path.Combine(Path.Combine(local, "Microsoft"), "OneDrive"))
                        || AppPaths.IsUnder(imagePath, Path.Combine(pf, "Microsoft OneDrive"))
                        || AppPaths.IsUnder(imagePath, Path.Combine(pf86, "Microsoft OneDrive")))
                        return true;
                    // Desde el servicio (LocalSystem) LocalApplicationData no es el del usuario:
                    // se miran los perfiles de todas las cuentas.
                    foreach (string profile in AppPaths.UserProfileDirectories())
                    {
                        string od = Path.Combine(Path.Combine(Path.Combine(Path.Combine(profile, "AppData"), "Local"), "Microsoft"), "OneDrive");
                        if (AppPaths.IsUnder(imagePath, od)) return true;
                    }
                    return false;
                }
                return false;
            }
            catch
            {
                return false;
            }
        }
    }
}
