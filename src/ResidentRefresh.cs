using System;
using System.IO;
using System.Runtime.InteropServices;

namespace ClamGuard
{
    /// <summary>Reinicio del servicio residente (ResidentService.RestartWithRetry o un sustituto en las pruebas).</summary>
    public delegate bool ServiceRestarter(out string error);

    /// <summary>
    /// Que el servicio residente ejecute el ClamGuard.exe instalado y no una
    /// versión anterior.
    ///
    /// Al sustituir ClamGuard.exe en Archivos de programa con el servicio en
    /// marcha, Windows no deja borrar el ejecutable en uso: se renombra a
    /// «ClamGuard.exe.old-…» y el servicio sigue con el código antiguo hasta
    /// que se reinicia. AfterDeploy reinicia el servicio justo después de la
    /// sustitución; SelfHealIfStale corrige los equipos que ya se quedaron así
    /// (versiones anteriores sin este reinicio, o un reinicio que falló).
    ///
    /// Los accesos al servicio y al disco son ganchos estáticos: las pruebas los
    /// sustituyen y nunca tocan un servicio real ni Archivos de programa.
    /// Nada de esto toma el candado de ResidentService (RestartWithRetry no lo usa).
    /// </summary>
    public static class ResidentRefresh
    {
        public static Func<bool> IsServiceRunning = ResidentService.IsRunning;
        public static Func<bool> ServiceUsesInstalledExe = DefaultServiceUsesInstalledExe;
        public static ServiceRestarter Restart = ResidentService.RestartWithRetry;
        public static Action<LogLevel, string> Log = AppLog.Write;
        public static Func<DateTime?> ServiceStartUtc = DefaultServiceStartUtc;
        public static Func<DateTime?> InstalledWriteUtc = DefaultInstalledWriteUtc;
        public static Func<string> InstallDirSource = DefaultInstallDir;

        /// <summary>La autocorrección se intenta como máximo una vez por proceso.</summary>
        public static volatile bool SelfHealAttempted;

        private static readonly object Sync = new object();

        /// <summary>
        /// Tras instalar ClamGuard.exe en Archivos de programa. Con replaced
        /// (había otra copia y se ha sustituido) y el servicio en marcha desde esa
        /// ruta, se reinicia para que cargue la versión nueva. Nunca lanza: un
        /// fallo solo se anota, la instalación ya está hecha.
        /// </summary>
        public static void AfterDeploy(bool replaced)
        {
            try
            {
                if (!replaced || ResidentService.Suppressed) return;
                if (!IsServiceRunning()) return;
                // Si el servicio apunta a otra ruta (versiones antiguas), lo corrige
                // y reinicia Deployment.SecureExistingService.
                if (!ServiceUsesInstalledExe()) return;
                string error;
                if (TryRestart(out error))
                    Emit(LogLevel.Ok, "Servicio residente reiniciado con la nueva versión de ClamGuard.");
                else
                    Emit(LogLevel.Warn, "Reinicia el equipo o el servicio residente para usar la nueva versión de ClamGuard (no se pudo reiniciar solo): " + error);
            }
            catch (Exception ex)
            {
                Emit(LogLevel.Warn, "Reinicia el equipo o el servicio residente para usar la nueva versión de ClamGuard (no se pudo reiniciar solo): " + ex.Message);
            }
        }

        /// <summary>
        /// Al abrir ClamGuard con permisos de administrador: si el servicio sigue
        /// ejecutando una versión anterior del ClamGuard.exe instalado, se
        /// reinicia una vez. Devuelve null si no hizo nada, o el mensaje de lo
        /// que hizo; ok es false si el reinicio falló.
        /// </summary>
        public static string SelfHealIfStale(out bool ok)
        {
            ok = true;
            try
            {
                lock (Sync)
                {
                    if (SelfHealAttempted || ResidentService.Suppressed) return null;
                    if (!IsServiceRunning() || !ServiceUsesInstalledExe()) return null;
                    bool oldInUse = OldCopyInUse(InstallDirSource());
                    if (!IsStale(ServiceStartUtc(), InstalledWriteUtc(), DateTime.UtcNow, oldInUse)) return null;
                    SelfHealAttempted = true;
                }
                string error;
                ok = TryRestart(out error);
                return ok
                    ? "El servicio residente seguía con la versión anterior de ClamGuard: se ha reiniciado."
                    : "El servicio residente sigue con la versión anterior de ClamGuard. Reinicia el equipo o el servicio residente: " + error;
            }
            catch (Exception ex)
            {
                ok = false;
                return "El servicio residente sigue con la versión anterior de ClamGuard. Reinicia el equipo o el servicio residente: " + ex.Message;
            }
        }

        /// <summary>
        /// El servicio ejecuta una versión anterior si hay una copia
        /// «ClamGuard.exe.old-…» que no se puede borrar (alguien la está
        /// ejecutando) y el proceso del servicio arrancó antes de escribirse el
        /// ClamGuard.exe actual. La copia en uso sola no basta: la puede tener
        /// abierta el icono de la bandeja de otro usuario. Sin las horas (no se
        /// pudieron leer) decide solo la copia en uso, salvo si falta el ejecutable instalado. Una hora del ejecutable en
        /// el futuro (reloj cambiado) no se tiene en cuenta.
        /// </summary>
        public static bool IsStale(DateTime? serviceStartUtc, DateTime? installedWriteUtc, DateTime nowUtc, bool oldCopyInUse)
        {
            if (!oldCopyInUse) return false;
            // Sin ClamGuard.exe instalado no se reinicia: el servicio no podria volver a arrancar.
            if (!installedWriteUtc.HasValue) return false;
            if (!serviceStartUtc.HasValue) return true;
            if (installedWriteUtc.Value > nowUtc.AddMinutes(5)) return false;
            return serviceStartUtc.Value < installedWriteUtc.Value;
        }

        /// <summary>
        /// Intenta borrar las copias «ClamGuard.exe.old-…» de la carpeta; true si
        /// queda alguna (Windows no deja borrar un ejecutable en uso).
        /// </summary>
        public static bool OldCopyInUse(string dir)
        {
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return false;
            string[] files;
            try { files = Directory.GetFiles(dir, Deployment.ExeName + ".old-*"); }
            catch { return false; }
            bool inUse = false;
            for (int i = 0; i < files.Length; i++)
            {
                try { File.Delete(files[i]); }
                catch (IOException) { inUse = true; }
                catch (UnauthorizedAccessException) { inUse = true; }
                catch { }
            }
            return inUse;
        }

        private static bool TryRestart(out string error)
        {
            try
            {
                return Restart(out error);
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static void Emit(LogLevel level, string message)
        {
            try { Log(level, message); } catch { }
        }

        private static string DefaultInstallDir()
        {
            return Deployment.InstallDir;
        }

        private static bool DefaultServiceUsesInstalledExe()
        {
            string current = Deployment.ExeFromImagePath(Deployment.ServiceImagePath());
            return Deployment.SamePath(current, Deployment.InstalledExe);
        }

        private static DateTime? DefaultInstalledWriteUtc()
        {
            try
            {
                string exe = Deployment.InstalledExe;
                return File.Exists(exe) ? (DateTime?)File.GetLastWriteTimeUtc(exe) : null;
            }
            catch
            {
                return null;
            }
        }

        // ------------------------------------------------------------------
        // Hora de inicio del proceso del servicio
        // ------------------------------------------------------------------

        private const uint SC_MANAGER_CONNECT = 0x0001;
        private const uint SERVICE_QUERY_STATUS = 0x0004;
        private const int SC_STATUS_PROCESS_INFO = 0;
        private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManager(string machineName, string databaseName, uint access);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenService(IntPtr scManager, string serviceName, uint access);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryServiceStatusEx(IntPtr service, int infoLevel, byte[] buffer, int bufferSize, out int bytesNeeded);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseServiceHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessTimes(IntPtr process, out long creation, out long exit, out long kernel, out long user);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        /// <summary>PID del servicio (SERVICE_STATUS_PROCESS.dwProcessId), o 0.</summary>
        private static int ServiceProcessId()
        {
            IntPtr scm = IntPtr.Zero;
            IntPtr service = IntPtr.Zero;
            try
            {
                scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
                if (scm == IntPtr.Zero) return 0;
                service = OpenService(scm, AppPaths.ServiceName, SERVICE_QUERY_STATUS);
                if (service == IntPtr.Zero) return 0;
                // SERVICE_STATUS_PROCESS: 9 DWORD; dwProcessId es el octavo.
                byte[] buffer = new byte[36];
                int needed;
                if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, buffer, buffer.Length, out needed)) return 0;
                return BitConverter.ToInt32(buffer, 28);
            }
            catch
            {
                return 0;
            }
            finally
            {
                if (service != IntPtr.Zero) CloseServiceHandle(service);
                if (scm != IntPtr.Zero) CloseServiceHandle(scm);
            }
        }

        private static DateTime? DefaultServiceStartUtc()
        {
            int pid = ServiceProcessId();
            if (pid <= 4) return null;
            IntPtr process = IntPtr.Zero;
            try
            {
                process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (process == IntPtr.Zero) return null;
                long created, exited, kernel, user;
                if (!GetProcessTimes(process, out created, out exited, out kernel, out user) || created <= 0) return null;
                return DateTime.FromFileTimeUtc(created);
            }
            catch
            {
                return null;
            }
            finally
            {
                if (process != IntPtr.Zero) CloseHandle(process);
            }
        }
    }
}
