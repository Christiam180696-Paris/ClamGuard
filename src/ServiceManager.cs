using System;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Threading;
using Microsoft.Win32;

namespace ClamGuard
{
    public enum ResidentState
    {
        NotInstalled,
        Stopped,
        StartPending,
        StopPending,
        Running,
        Paused,
        Unknown
    }

    public static class ResidentService
    {
        private static string ScExe
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "sc.exe"); }
        }

        public static bool IsInstalled()
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\" + AppPaths.ServiceName))
                {
                    return key != null;
                }
            }
            catch
            {
                return false;
            }
        }

        public static ResidentState GetState()
        {
            if (!IsInstalled()) return ResidentState.NotInstalled;
            ServiceController controller = null;
            try
            {
                controller = new ServiceController(AppPaths.ServiceName);
                ServiceControllerStatus status = controller.Status;
                switch (status)
                {
                    case ServiceControllerStatus.Running: return ResidentState.Running;
                    case ServiceControllerStatus.Stopped: return ResidentState.Stopped;
                    case ServiceControllerStatus.StartPending: return ResidentState.StartPending;
                    case ServiceControllerStatus.StopPending: return ResidentState.StopPending;
                    case ServiceControllerStatus.Paused: return ResidentState.Paused;
                    default: return ResidentState.Unknown;
                }
            }
            catch
            {
                return ResidentState.Unknown;
            }
            finally
            {
                if (controller != null) controller.Dispose();
            }
        }

        public static bool IsRunning()
        {
            return GetState() == ResidentState.Running;
        }

        public static string DescribeState(ResidentState state)
        {
            switch (state)
            {
                case ResidentState.Running: return L10n.T("activa");
                case ResidentState.Stopped: return L10n.T("detenida");
                case ResidentState.StartPending: return L10n.T("iniciando");
                case ResidentState.StopPending: return L10n.T("deteniendo");
                case ResidentState.Paused: return L10n.T("en pausa");
                case ResidentState.NotInstalled: return L10n.T("no instalada");
                default: return L10n.T("estado desconocido");
            }
        }

        public static bool Install(out string error)
        {
            // Un solo alta a la vez (el arranque automático y el botón pueden coincidir).
            lock (EnsureSync)
            {
                if (Suppressed)
                {
                    error = "Se está desinstalando ClamGuard.";
                    return false;
                }
                return InstallCore(out error);
            }
        }

        private static bool InstallCore(out string error)
        {
            error = string.Empty;
            try
            {
                if (!IsAdministrator())
                {
                    error = "Se necesitan permisos de administrador para instalar el servicio.";
                    return false;
                }
                if (!AppPaths.IsValidClamAvDir(AppPaths.FindClamAvDirectory(AppSettings.Load().ClamAvDirectory), true))
                {
                    error = "ClamAV no está instalado o falta clamd.exe.";
                    return false;
                }
                if (IsInstalled())
                {
                    Deployment.SecureExistingService(null);
                    return Start(out error);
                }

                // El servicio se ejecuta como LocalSystem: su ejecutable debe estar
                // en una carpeta que solo puedan modificar los administradores.
                string exe;
                string deployError;
                if (!Deployment.Deploy(out exe, out deployError))
                {
                    error = deployError;
                    return false;
                }
                if (!File.Exists(exe))
                {
                    error = "No se encontró el ejecutable de ClamGuard.";
                    return false;
                }

                string binPath = Deployment.ServiceBinPathArgument(exe);
                string arguments = "create " + AppPaths.ServiceName +
                    " binPath= " + binPath +
                    " start= auto DisplayName= \"" + AppPaths.ServiceDisplayName + "\" obj= LocalSystem";
                int code = RunSc(arguments, out error);
                if (code != 0)
                {
                    error = "No se pudo crear el servicio (sc=" + code + "). " + error;
                    return false;
                }

                RunSc("description " + AppPaths.ServiceName +
                    " \"Proteccion residente de ClamAV (analisis al crear o modificar archivos)\"", out error);
                RunSc("failure " + AppPaths.ServiceName +
                    " reset= 86400 actions= restart/60000/restart/60000/restart/60000", out error);
                RunSc("config " + AppPaths.ServiceName + " start= auto", out error);

                AppLog.Ok("Servicio residente creado.");
                return Start(out error);
            }
            catch (Exception ex)
            {
                error = "Error al instalar el residente: " + ex.Message;
                AppLog.Error(error);
                return false;
            }
        }

        public static bool Start(out string error)
        {
            if (Suppressed)
            {
                error = "Se está desinstalando ClamGuard.";
                return false;
            }
            bool retryable;
            return StartCore(out error, out retryable);
        }

        /// <param name="retryable">true si Windows se rindió esperando a que el
        /// proceso del servicio respondiera (error 1053): merece otro intento.</param>
        private static bool StartCore(out string error, out bool retryable)
        {
            error = string.Empty;
            retryable = false;
            ServiceController controller = null;
            try
            {
                if (!IsInstalled())
                {
                    error = "El servicio residente no está instalado.";
                    return false;
                }
                controller = new ServiceController(AppPaths.ServiceName);
                if (controller.Status == ServiceControllerStatus.Running) return true;
                if (controller.Status != ServiceControllerStatus.StartPending) controller.Start();
                // Al iniciar sesión el servicio puede tardar más de 30 s en arrancar.
                // Se sondea en lugar de WaitForStatus para salir en cuanto se detenga.
                DateTime deadline = DateTime.UtcNow.AddSeconds(120);
                while (true)
                {
                    controller.Refresh();
                    ServiceControllerStatus status = controller.Status;
                    if (status == ServiceControllerStatus.Running)
                    {
                        AppLog.Ok("Servicio residente iniciado.");
                        return true;
                    }
                    if (status == ServiceControllerStatus.Stopped)
                    {
                        error = "El servicio residente se detuvo nada más arrancar. Revisa resident.log.";
                        AppLog.Error(error);
                        return false;
                    }
                    if (DateTime.UtcNow > deadline) break;
                    System.Threading.Thread.Sleep(250);
                }
                // Sigue arrancando: no es un fallo, terminará por su cuenta.
                AppLog.Info("El servicio residente sigue arrancando.");
                return true;
            }
            catch (InvalidOperationException ex)
            {
                System.ComponentModel.Win32Exception win32 = ex.InnerException as System.ComponentModel.Win32Exception;
                retryable = win32 != null && win32.NativeErrorCode == 1053;
                error = "No se pudo iniciar el residente: " + ex.Message;
                if (retryable) AppLog.Warn(error); else AppLog.Error(error);
                return false;
            }
            catch (Exception ex)
            {
                error = "No se pudo iniciar el residente: " + ex.Message;
                AppLog.Error(error);
                return false;
            }
            finally
            {
                if (controller != null) controller.Dispose();
            }
        }

        public static bool Stop(out string error)
        {
            error = string.Empty;
            ServiceController controller = null;
            try
            {
                if (!IsInstalled())
                {
                    Defender.Restore(null);
                    return true;
                }
                controller = new ServiceController(AppPaths.ServiceName);
                if (controller.Status == ServiceControllerStatus.Stopped)
                {
                    Defender.Restore(null);
                    return true;
                }
                if (controller.Status != ServiceControllerStatus.StopPending)
                    controller.Stop();
                controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(45));
                AppLog.Ok("Servicio residente detenido.");
                Defender.Restore(null);
                return true;
            }
            catch (Exception ex)
            {
                error = "No se pudo detener el residente: " + ex.Message;
                AppLog.Error(error);
                return false;
            }
            finally
            {
                if (controller != null) controller.Dispose();
            }
        }

        public static bool Uninstall(out string error)
        {
            error = string.Empty;
            try
            {
                if (!IsInstalled()) return true;
                if (!Stop(out error)) return false;
                int code = RunSc("delete " + AppPaths.ServiceName, out error);
                if (code != 0)
                {
                    error = "No se pudo eliminar el servicio (sc=" + code + "). " + error;
                    return false;
                }
                for (int i = 0; i < 20 && IsInstalled(); i++) Thread.Sleep(250);
                AppLog.Ok("Servicio residente desinstalado.");
                return true;
            }
            catch (Exception ex)
            {
                error = "Error al desinstalar el residente: " + ex.Message;
                AppLog.Error(error);
                return false;
            }
        }

        public static bool Restart(out string error)
        {
            if (!Stop(out error)) return false;
            return Start(out error);
        }

        /// <summary>Reinicio tras sustituir ClamGuard.exe: el arranque se reintenta si falla con 1053.</summary>
        public static bool RestartWithRetry(out string error)
        {
            if (!Stop(out error)) return false;
            return StartWithRetry(out error);
        }

        private static int RunSc(string arguments, out string error)
        {
            string output;
            string err;
            int code = Proc.RunHidden(ScExe, arguments, 30000, out output, out err);
            error = (err + " " + output).Trim();
            return code;
        }

        /// <summary>
        /// La desinstalación lo activa para que nada vuelva a instalar o arrancar
        /// el residente mientras se está quitando.
        /// </summary>
        public static volatile bool Suppressed;

        private static readonly object EnsureSync = new object();

        /// <summary>
        /// Se toma el mismo candado que EnsureActive: si estaba instalando o
        /// arrancando el residente, la desinstalación espera a que termine.
        /// </summary>
        public static void BeginUninstall()
        {
            lock (EnsureSync) { Suppressed = true; }
        }

        public static void EndUninstall()
        {
            lock (EnsureSync) { Suppressed = false; }
        }

        /// <summary>
        /// La protección residente se activa sola: al abrir ClamGuard se instala
        /// el servicio si falta y se arranca si está detenido. Solo cuando ClamAV
        /// ya está instalado (instalarlo es una descarga grande que se ofrece aparte).
        /// Devuelve null si no hizo nada, o el mensaje de lo que hizo o del error.
        /// </summary>
        public static string EnsureActive(out bool ok)
        {
            ok = true;
            if (Suppressed || !IsAdministrator() || Deployment.IsTestBuild) return null;
            if (!AppPaths.IsValidClamAvDir(AppPaths.FindClamAvDirectory(AppSettings.Load().ClamAvDirectory), true))
                return null;
            lock (EnsureSync)
            {
                if (Suppressed) return null;
                ResidentState state = GetState();
                string error;
                if (state == ResidentState.NotInstalled)
                {
                    ok = Install(out error);
                    // El servicio puede haberse creado sin llegar a arrancar (ver abajo).
                    if (!ok && !Suppressed && GetState() == ResidentState.Stopped) ok = StartWithRetry(out error);
                    return ok ? "Protección residente instalada y activada." : "No se pudo activar la protección residente: " + error;
                }
                if (state == ResidentState.Stopped)
                {
                    ok = StartWithRetry(out error);
                    return ok ? "Protección residente activada." : "No se pudo activar la protección residente: " + error;
                }
                if (state == ResidentState.Running)
                {
                    // Equipos que sustituyeron ClamGuard.exe sin reiniciar el servicio:
                    // sigue con la versión anterior hasta que se reinicia (una vez).
                    return ResidentRefresh.SelfHealIfStale(out ok);
                }
                return null;
            }
        }

        /// <summary>
        /// Justo después de copiar un ClamGuard.exe nuevo, el antivirus lo analiza
        /// antes de dejarlo arrancar y Windows puede rendirse a los 30 s (error
        /// 1053, eventos 7009/7000). Solo en ese caso se reintenta una vez.
        /// </summary>
        public static bool StartWithRetry(out string error)
        {
            bool retryable;
            if (StartCore(out error, out retryable)) return true;
            if (!retryable || Suppressed) return false;
            System.Threading.Thread.Sleep(5000);
            if (Suppressed) return false;
            AppLog.Info("Reintentando arrancar el servicio residente...");
            return StartCore(out error, out retryable);
        }

        public static bool IsAdministrator()
        {
            try
            {
                System.Security.Principal.WindowsPrincipal principal =
                    new System.Security.Principal.WindowsPrincipal(
                        System.Security.Principal.WindowsIdentity.GetCurrent());
                return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }
    }
}
