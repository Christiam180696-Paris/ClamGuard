using System;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;

namespace ClamGuard
{
    internal static class Program
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetDefaultDllDirectories(uint flags);

        private const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800;

        [STAThread]
        private static void Main(string[] args)
        {
            // Las DLL del sistema solo se cargan desde System32, nunca desde la
            // carpeta de ClamGuard.exe (por ejemplo, Descargas).
            try { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32); } catch { }
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            }
            catch
            {
            }

            bool serviceMode = false;
            bool uninstallMode = false;
            bool trayMode = false;
            bool afterUpdate = false;
            string scanPath = null;
            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    if (string.Equals(args[i], "--service", StringComparison.OrdinalIgnoreCase))
                        serviceMode = true;
                    if (string.Equals(args[i], "--uninstall", StringComparison.OrdinalIgnoreCase))
                        uninstallMode = true;
                    if (string.Equals(args[i], "--tray", StringComparison.OrdinalIgnoreCase))
                        trayMode = true;
                    if (string.Equals(args[i], "--after-update", StringComparison.OrdinalIgnoreCase))
                        afterUpdate = true;
                    if (string.Equals(args[i], "--scan", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                        scanPath = NormalizeScanArgument(args[i + 1]);
                }
            }

            if (serviceMode)
            {
                AppLog.Init("resident");
                ServiceBase.Run(new ServiceBase[] { new ClamGuardService() });
                return;
            }

            // El idioma se carga antes de mostrar cualquier mensaje.
            try { L10n.Load(AppSettings.Load().Language); } catch { }

            // Instalar ClamAV, escribir en ProgramData y registrar el servicio
            // residente requieren privilegios. El manifiesto ya lo solicita,
            // pero se comprueba también en tiempo de ejecución para que el
            // aviso de UAC aparezca en cualquier compilación o al reiniciar.
            if (!Elevation.IsElevated && !Elevation.IsDisabled(args))
            {
                if (!Elevation.IsRetry(args))
                {
                    bool canceled;
                    if (Elevation.RelaunchElevated(args, out canceled)) return;
                    if (canceled)
                    {
                        Msg.Show(
                            "ClamGuard no puede continuar sin permisos de administrador.\n\n" +
                            "Para instalar ClamAV y activar la protección residente, vuelve a abrir " +
                            "ClamGuard y acepta el aviso de Control de cuentas de usuario (UAC).",
                            "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return;
                    }
                }

                Msg.Show(
                    "ClamGuard necesita permisos de administrador para instalar ClamAV y " +
                    "proteger el equipo.\n\nCierra esta ventana y ejecuta ClamGuard de nuevo " +
                    "aceptando el aviso de Control de cuentas de usuario (UAC).",
                    "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            L10n.HookApplication();
            Application.ThreadException += delegate(object sender, ThreadExceptionEventArgs e)
            {
                HandleFatal(e.Exception);
            };
            AppDomain.CurrentDomain.UnhandledException += delegate(object sender, UnhandledExceptionEventArgs e)
            {
                Exception ex = e.ExceptionObject as Exception;
                AppLog.Error("Excepción no controlada: " + (ex == null ? "desconocida" : ex.ToString()));
            };

            bool created;
            using (Mutex mutex = new Mutex(true, @"Local\ClamGuardGui", out created))
            {
                if (!created && afterUpdate)
                {
                    // La versión anterior se está cerrando tras actualizarse: se espera
                    // a que suelte el candado en lugar de salir sin hacer nada.
                    try { created = mutex.WaitOne(TimeSpan.FromSeconds(20)); }
                    catch (AbandonedMutexException) { created = true; }
                }
                if (!created)
                {
                    // «Analizar con ClamGuard» con la ventana ya abierta: se le
                    // entrega la ruta en lugar de abrir otra instancia.
                    if (!string.IsNullOrEmpty(scanPath) && GuiChannel.Send(scanPath)) return;
                    // El candado lo puede crear cualquier programa del usuario para
                    // impedir que ClamGuard se abra: solo se respeta si de verdad hay
                    // otra ventana de ClamGuard abierta.
                    if (AnotherInstanceRunning())
                    {
                        if (trayMode) return;
                        // Lo normal es que la otra ventana esté oculta en la bandeja:
                        // se le pide que se muestre en lugar de no hacer nada.
                        if (!uninstallMode && GuiChannel.Send(GuiChannel.ShowCommand)) return;
                        Msg.Show(
                            uninstallMode
                                ? "ClamGuard ya está abierto.\n\nUsa el enlace «Desinstalar» de la ventana abierta " +
                                  "o el menú del icono de la bandeja para desinstalarlo por completo."
                                : "Ya hay otro ClamGuard abierto, quizá oculto en el área de notificación " +
                                  "(los iconos junto al reloj).\n\nPara abrir esta versión, haz clic derecho en el " +
                                  "icono de ClamGuard, elige «Salir de ClamGuard» y vuelve a abrirla.",
                            "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        return;
                    }
                }

                try
                {
                    AppPaths.EnsureLayout();
                    AppLog.Init("clamguard");
                    Application.Run(new MainForm(uninstallMode, scanPath, trayMode));
                }
                catch (Exception ex)
                {
                    HandleFatal(ex);
                }
                finally
                {
                    if (created) { try { mutex.ReleaseMutex(); } catch { } }
                }
            }
        }

        /// <summary>
        /// El Explorador pasa "C:\" como "C:\"" y Windows lo convierte en C:": se
        /// quita la comilla sobrante y se añade la barra de la unidad.
        /// </summary>
        internal static string NormalizeScanArgument(string value)
        {
            if (string.IsNullOrEmpty(value)) return value;
            value = value.Trim().Trim('"');
            if (value.Length == 2 && value[1] == ':') value += "\\";
            return value;
        }

        private static bool AnotherInstanceRunning()
        {
            try
            {
                Process current = Process.GetCurrentProcess();
                string[] names = new string[] { "ClamGuard", "ClamGuard.Test" };
                foreach (string name in names)
                {
                    foreach (Process p in Process.GetProcessesByName(name))
                    {
                        try
                        {
                            if (p.Id == current.Id || p.SessionId != current.SessionId || p.HasExited) continue;
                            // Solo cuenta si es de verdad ClamGuard (por su ruta, no por el nombre).
                            string image = p.MainModule.FileName;
                            if (Deployment.SamePath(image, AppPaths.ExePath) || Deployment.SamePath(image, Deployment.InstalledExe))
                                return true;
                        }
                        catch
                        {
                        }
                        finally
                        {
                            p.Dispose();
                        }
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        private static void HandleFatal(Exception ex)
        {
            try { AppLog.Error("Error fatal: " + ex); } catch { }
            try
            {
                Msg.Show(
                    "ClamGuard encontró un error inesperado:\n\n" + (ex == null ? "Error desconocido" : ex.Message) +
                    "\n\nSe guardaron detalles en el registro de ClamGuard.",
                    "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch
            {
            }
        }
    }
}
