using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace ClamGuard
{
    /// <summary>Proceso concreto: PID, hora de creación (FILETIME UTC) y ejecutable.</summary>
    public sealed class ProcessIdentity
    {
        public int Pid;
        public long StartTime;
        public string Image;
    }

    /// <summary>Muestra de E/S de un proceso: bytes escritos y hora de creación.</summary>
    public sealed class IoSample
    {
        public ulong Bytes;
        public long StartTime;

        public static IoSample Create(ulong bytes, long startTime)
        {
            IoSample s = new IoSample();
            s.Bytes = bytes;
            s.StartTime = startTime;
            return s;
        }
    }

    /// <summary>Resultado de cortar un proceso.</summary>
    public enum KillOutcome
    {
        // Terminado y confirmado (la espera sobre su handle se señalizó).
        Exited,
        // No se cortó: no se pudo abrir o ya no es el mismo proceso o es de confianza.
        NotVerified,
        // Se pidió terminarlo pero sigue vivo tras la espera.
        StillRunning
    }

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
        private const uint PROCESS_TERMINATE = 0x0001;
        private const uint SYNCHRONIZE = 0x00100000;
        private const uint WAIT_OBJECT_0 = 0;
        private const uint KillWaitMs = 2000;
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

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, StringBuilder strSessionKey);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int RmRegisterResources(uint pSessionHandle, uint nFiles, string[] rgsFilenames,
            uint nApplications, IntPtr rgApplications, uint nServices, string[] rgsServiceNames);

        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern int RmGetList(uint dwSessionHandle, out uint pnProcInfoNeeded, ref uint pnProcInfo,
            [In, Out] RM_PROCESS_INFO[] rgAffectedApps, ref uint lpdwRebootReasons);

        [DllImport("rstrtmgr.dll", SetLastError = true)]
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

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessTimes(IntPtr hProcess, out long lpCreationTime, out long lpExitTime,
            out long lpKernelTime, out long lpUserTime);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        /// <summary>
        /// PIDs de los procesos que tienen el archivo abierto (Restart Manager).
        /// Devuelve un array vacío si falla.
        /// </summary>
        public static int[] ProcessesUsing(string path)
        {
            ProcessIdentity[] found = ProcessesUsingDetailed(path);
            int[] pids = new int[found.Length];
            for (int i = 0; i < found.Length; i++) pids[i] = found[i].Pid;
            return pids;
        }

        /// <summary>
        /// Procesos que tienen el archivo abierto (Restart Manager), con su hora de
        /// creación (RM_UNIQUE_PROCESS.ProcessStartTime); Image queda a null.
        /// Devuelve un array vacío si falla.
        /// </summary>
        public static ProcessIdentity[] ProcessesUsingDetailed(string path)
        {
            uint session = 0;
            bool started = false;
            try
            {
                if (string.IsNullOrEmpty(path)) return new ProcessIdentity[0];
                StringBuilder key = new StringBuilder(CCH_RM_SESSION_KEY + 1);
                if (RmStartSession(out session, 0, key) != ERROR_SUCCESS) return new ProcessIdentity[0];
                started = true;
                if (RmRegisterResources(session, 1, new string[] { path }, 0, IntPtr.Zero, 0, null) != ERROR_SUCCESS)
                    return new ProcessIdentity[0];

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
                if (rc != ERROR_SUCCESS) return new ProcessIdentity[0];

                List<ProcessIdentity> result = new List<ProcessIdentity>();
                HashSet<int> seen = new HashSet<int>();
                for (int i = 0; i < count && i < info.Length; i++)
                {
                    int pid = info[i].Process.dwProcessId;
                    if (pid <= 0 || !seen.Add(pid)) continue;
                    ProcessIdentity p = new ProcessIdentity();
                    p.Pid = pid;
                    p.StartTime = ((long)info[i].Process.ProcessStartTime.dwHighDateTime << 32) |
                        info[i].Process.ProcessStartTime.dwLowDateTime;
                    result.Add(p);
                }
                return result.ToArray();
            }
            catch
            {
                return new ProcessIdentity[0];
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
            foreach (KeyValuePair<int, IoSample> kv in SampleWritesTimed()) result[kv.Key] = kv.Value.Bytes;
            return result;
        }

        /// <summary>
        /// WriteTransferCount y hora de creación de cada proceso que se pueda abrir,
        /// leídos con el mismo handle (así un PID reutilizado se distingue).
        /// </summary>
        public static Dictionary<int, IoSample> SampleWritesTimed()
        {
            Dictionary<int, IoSample> result = new Dictionary<int, IoSample>();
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
                        long created, exited, kernel, user;
                        if (GetProcessIoCounters(h, out io) && GetProcessTimes(h, out created, out exited, out kernel, out user))
                            result[pid] = IoSample.Create(io.WriteTransferCount, created);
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
        /// Como PickTopWriter, pero solo con los procesos cuya hora de creación es la
        /// misma en las dos muestras (un PID reutilizado entre medias no cuenta).
        /// </summary>
        public static int PickTopWriterTimed(Dictionary<int, IoSample> before, Dictionary<int, IoSample> after, double seconds, Func<int, bool> eligible)
        {
            return PickTopWriterTimed(before, after, seconds, eligible, null);
        }

        /// <summary>
        /// Como el anterior, pero los PIDs para los que <paramref name="excluded"/> devuelve
        /// true (procesos de ClamGuard y ClamAV, p. ej. clamd copiando lo que analiza) no
        /// cuentan ni como mayor escritor ni como "segundo".
        /// </summary>
        public static int PickTopWriterTimed(Dictionary<int, IoSample> before, Dictionary<int, IoSample> after, double seconds, Func<int, bool> eligible, Func<int, bool> excluded)
        {
            try
            {
                if (before == null || after == null) return 0;
                Dictionary<int, ulong> b = new Dictionary<int, ulong>();
                Dictionary<int, ulong> a = new Dictionary<int, ulong>();
                foreach (KeyValuePair<int, IoSample> kv in after)
                {
                    IoSample prev;
                    if (kv.Value == null || !before.TryGetValue(kv.Key, out prev) || prev == null) continue;
                    if (kv.Value.StartTime == 0 || prev.StartTime != kv.Value.StartTime) continue;
                    b[kv.Key] = prev.Bytes;
                    a[kv.Key] = kv.Value.Bytes;
                }
                return PickTopWriter(b, a, seconds, eligible, excluded);
            }
            catch
            {
                return 0;
            }
        }

        /// <summary>
        /// PID del mayor escritor entre dos muestras, o 0 si no hay un culpable claro:
        /// debe escribir al menos 2 MB/s, al menos 3 veces más que el segundo y ser elegible.
        /// Los no elegibles cuentan como "segundo" (no hay deducción clara).
        /// </summary>
        public static int PickTopWriter(Dictionary<int, ulong> before, Dictionary<int, ulong> after, double seconds, Func<int, bool> eligible)
        {
            return PickTopWriter(before, after, seconds, eligible, null);
        }

        /// <summary>
        /// Como el anterior; los PIDs excluidos no entran en la clasificación.
        /// </summary>
        public static int PickTopWriter(Dictionary<int, ulong> before, Dictionary<int, ulong> after, double seconds, Func<int, bool> eligible, Func<int, bool> excluded)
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
                    if (excluded != null && excluded(kv.Key)) continue;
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
            ProcessIdentity id = Identify(pid);
            return id == null ? null : id.Image;
        }

        /// <summary>
        /// Ejecutable y hora de creación del proceso, leídos con un mismo handle; null si
        /// no se puede abrir o falta alguno de los dos.
        /// </summary>
        public static ProcessIdentity Identify(int pid)
        {
            if (pid <= 0) return null;
            IntPtr h = IntPtr.Zero;
            try
            {
                h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (h == IntPtr.Zero) return null;
                string image = QueryImage(h);
                long start = QueryStartTime(h);
                if (image == null || start == 0) return null;
                ProcessIdentity id = new ProcessIdentity();
                id.Pid = pid;
                id.StartTime = start;
                id.Image = image;
                return id;
            }
            catch
            {
                return null;
            }
            finally
            {
                if (h != IntPtr.Zero) CloseHandle(h);
            }
        }

        /// <summary>
        /// Corta el proceso solo si sigue siendo el que se detectó. Abre el proceso una
        /// vez (el handle fija el PID) y, con ese handle, comprueba que el ejecutable sea
        /// el mismo, que la hora de creación sea la misma y que no sea de confianza; solo
        /// entonces lo termina y espera hasta 2 s a que salga. Nunca lanza.
        /// </summary>
        public static KillOutcome TerminateVerified(int pid, string expectedImage, long expectedStartTime, string clamAvDir, out string detail)
        {
            return TerminateVerified(pid, expectedImage, expectedStartTime,
                delegate (string image) { return IsTrustedImage(image, clamAvDir); }, "el ejecutable es de confianza", out detail);
        }

        /// <summary>
        /// Corte por detección del motor: como el anterior (mismo handle, imagen y hora de
        /// inicio verificadas), pero la confianza la decide <paramref name="isProtected"/>
        /// (la lista de «nunca se corta» de <see cref="ProcessKillPolicy"/>) en lugar de
        /// <see cref="IsTrustedImage"/>. Sin criterio (null) no se corta. Nunca lanza.
        /// </summary>
        public static KillOutcome TerminateVerified(ProcessIdentity target, Func<string, bool> isProtected, out string detail)
        {
            if (target == null)
            {
                detail = "faltan datos del proceso detectado";
                return KillOutcome.NotVerified;
            }
            if (isProtected == null)
            {
                detail = "sin criterio de protección";
                return KillOutcome.NotVerified;
            }
            return TerminateVerified(target.Pid, target.Image, target.StartTime, isProtected, "el proceso está protegido", out detail);
        }

        private static KillOutcome TerminateVerified(int pid, string expectedImage, long expectedStartTime,
            Func<string, bool> isTrusted, string trustedDetail, out string detail)
        {
            detail = null;
            if (pid <= 4 || string.IsNullOrEmpty(expectedImage) || expectedStartTime == 0)
            {
                detail = "faltan datos del proceso detectado";
                return KillOutcome.NotVerified;
            }
            IntPtr h = IntPtr.Zero;
            try
            {
                h = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, pid);
                if (h == IntPtr.Zero)
                {
                    detail = "no se pudo abrir el proceso (error " + Marshal.GetLastWin32Error() + ")";
                    return KillOutcome.NotVerified;
                }
                string image = QueryImage(h);
                if (image == null || !string.Equals(image, expectedImage, StringComparison.OrdinalIgnoreCase))
                {
                    detail = "el ejecutable ya no es el detectado (" + (image ?? "desconocido") + ")";
                    return KillOutcome.NotVerified;
                }
                long start = QueryStartTime(h);
                if (start == 0 || start != expectedStartTime)
                {
                    detail = "el PID corresponde ya a otro proceso (hora de inicio distinta)";
                    return KillOutcome.NotVerified;
                }
                if (isTrusted(image))
                {
                    detail = trustedDetail;
                    return KillOutcome.NotVerified;
                }
                if (!TerminateProcess(h, 1))
                {
                    int error = Marshal.GetLastWin32Error();
                    // Si ya había salido, el handle está señalizado: cuenta como terminado.
                    if (WaitForSingleObject(h, 0) == WAIT_OBJECT_0) return KillOutcome.Exited;
                    detail = "TerminateProcess falló (error " + error + ")";
                    return KillOutcome.StillRunning;
                }
                if (WaitForSingleObject(h, KillWaitMs) == WAIT_OBJECT_0) return KillOutcome.Exited;
                detail = "el proceso sigue en marcha tras " + (KillWaitMs / 1000) + " s";
                return KillOutcome.StillRunning;
            }
            catch (Exception ex)
            {
                detail = ex.Message;
                return KillOutcome.NotVerified;
            }
            finally
            {
                if (h != IntPtr.Zero) CloseHandle(h);
            }
        }

        private static string QueryImage(IntPtr h)
        {
            StringBuilder sb = new StringBuilder(1024);
            uint size = (uint)sb.Capacity;
            if (!QueryFullProcessImageName(h, 0, sb, ref size)) return null;
            return sb.ToString();
        }

        private static long QueryStartTime(IntPtr h)
        {
            long created, exited, kernel, user;
            if (!GetProcessTimes(h, out created, out exited, out kernel, out user)) return 0;
            return created;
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
                // Windows Defender, también desde ProgramData\...\Platform: nunca se corta.
                if (DefenderPaths.IsDefenderImage(imagePath)) return true;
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
