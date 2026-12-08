using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace ClamGuard
{
    /// <summary>
    /// Controla el proceso clamd.exe propiedad del servicio.
    /// </summary>
    public sealed class ClamdHost
    {
        private readonly Func<AppSettings> _settings;
        private readonly CancellationToken _token;
        private readonly object _sync = new object();
        private Process _process;
        private bool _owned;
        private DateTime _lastFailure = DateTime.MinValue;
        private bool _reportedExternal;
        private bool _lowPrivilegeFailed;
        private int _unresponsiveChecks;

        public ClamdHost(Func<AppSettings> settings, CancellationToken token)
        {
            _settings = settings;
            _token = token;
        }

        public bool EnsureRunning()
        {
            lock (_sync)
            {
                int port = _settings().ClamdPort;
                if (ClamAv.Ping(port, 800))
                {
                    _unresponsiveChecks = 0;
                    ClamdTrust.Invalidate();
                    if (!ClamdTrust.IsTrusted(port))
                    {
                        // Otro programa ocupa el puerto y responde como clamd. No se
                        // le envían archivos: podría leerlos o marcarlos siempre limpios.
                        if (!_reportedExternal)
                        {
                            AppLog.Error("Se ignora el programa que ocupa el puerto " + port + ": " +
                                ClamdTrust.LastProblem + ". Cambia el puerto en Configuración o cierra ese programa.");
                            _reportedExternal = true;
                        }
                        EngineHealth.Report(EngineHealth.PortBusy, ClamdTrust.LastProblem);
                        _lastFailure = DateTime.UtcNow;
                        return false;
                    }
                    if (!_owned && !_reportedExternal)
                    {
                        AppLog.Info("Se usará la instancia de clamd de confianza que ya está en el puerto " + port + ".");
                        _reportedExternal = true;
                    }
                    EngineHealth.Report(EngineHealth.Ok, CurrentModeText());
                    return true;
                }

                if (_process != null)
                {
                    bool exited;
                    try { exited = _process.HasExited; }
                    catch { exited = true; }
                    if (exited)
                    {
                        try { AppLog.Warn("clamd terminó (código " + _process.ExitCode + ")."); } catch { }
                        DisposeProcess();
                    }
                    else
                    {
                        // El proceso sigue vivo pero no responde (por ejemplo, saturado
                        // o recargando firmas). No se lanza otro clamd encima: se espera
                        // y solo se reinicia tras varios fallos seguidos.
                        _unresponsiveChecks++;
                        // Con prioridad baja una recarga puede tardar más: margen de ~2 min.
                        if (_unresponsiveChecks < 6) return false;
                        AppLog.Warn("clamd no responde desde hace rato; se reinicia.");
                        KillProcess();
                    }
                }

                if (DateTime.UtcNow - _lastFailure < TimeSpan.FromSeconds(30)) return false;

                AppSettings settings = _settings();
                string dir = AppPaths.FindClamAvDirectory(settings.ClamAvDirectory);
                string clamd = ClamAv.GetExe(dir, "clamd.exe");
                if (clamd == null)
                {
                    AppLog.Warn("No se encontró clamd.exe; el residente esperará a que ClamAV esté instalado.");
                    EngineHealth.Report(EngineHealth.NotInstalled, string.Empty);
                    _lastFailure = DateTime.UtcNow;
                    return false;
                }

                for (int attempt = 0; attempt < 2; attempt++)
                {
                    if (StartAndWait(settings, dir, clamd, port)) return true;
                    if (_token.IsCancellationRequested) return false;

                    // Si clamd rechazó la opción EnableShutdownCommand (ClamAV
                    // antiguo), se quita y se reintenta una vez.
                    if (!ClamAv.ShutdownToggleRejected && LogMentions("EnableShutdownCommand"))
                    {
                        AppLog.Warn("Esta versión de clamd no admite EnableShutdownCommand; se quita la opción.");
                        ClamAv.ShutdownToggleRejected = true;
                        continue;
                    }
                    break;
                }
                _lastFailure = DateTime.UtcNow;
                return false;
            }
        }

        private bool StartAndWait(AppSettings settings, string dir, string clamd, int port)
        {
            AppPaths.EnsureLayout();
            ClamAv.WriteConfigs(settings);
            Dictionary<string, string> env = new Dictionary<string, string>();
            env["TMP"] = AppPaths.EngineTempDir;
            env["TEMP"] = AppPaths.EngineTempDir;
            string arguments = "--config-file=" + Cmd.Quote(AppPaths.ClamdConf);

            bool lowPrivilege = settings.ClamdLowPrivilege && !_lowPrivilegeFailed && LowPrivilegeLauncher.IsRunningAsSystem;
            try
            {
                Process process = null;
                if (lowPrivilege)
                {
                    try
                    {
                        process = LowPrivilegeLauncher.Start(clamd, arguments, dir, env);
                    }
                    catch (Exception ex)
                    {
                        AppLog.Error("No se pudo iniciar clamd con la cuenta LocalService (" + ex.Message +
                            "); se usará la cuenta del sistema.");
                        _lowPrivilegeFailed = true;
                        lowPrivilege = false;
                    }
                }
                if (process == null)
                {
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = clamd;
                    psi.Arguments = arguments;
                    psi.WorkingDirectory = dir;
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;
                    psi.WindowStyle = ProcessWindowStyle.Hidden;
                    foreach (KeyValuePair<string, string> pair in env) psi.EnvironmentVariables[pair.Key] = pair.Value;
                    process = Process.Start(psi);
                    if (process == null)
                    {
                        AppLog.Error("No se pudo iniciar clamd.exe.");
                        return false;
                    }
                    Proc.LowerPriority(process);
                }
                _process = process;
                _owned = true;
                _unresponsiveChecks = 0;
                AppLog.Info("clamd iniciado (PID " + SafePid(process) + ", cuenta " +
                    (lowPrivilege ? "LocalService" : "SYSTEM") + "); cargando firmas...");
            }
            catch (Exception ex)
            {
                AppLog.Error("No se pudo iniciar clamd: " + ex.Message);
                EngineHealth.Report(EngineHealth.Failed, ex.Message);
                return false;
            }

            EngineHealth.Report(EngineHealth.Starting, string.Empty);
            AppLog.Info("Esperando a que clamd cargue la base de firmas...");
            if (ClamAv.WaitForClamd(port, 300000, _token) && ClamdTrust.IsTrusted(port))
            {
                AppLog.Ok("clamd listo en el puerto " + port + ".");
                _reportedExternal = false;
                EngineHealth.Report(EngineHealth.Ok, CurrentModeText());
                return true;
            }

            string hint = LastLogHint();
            AppLog.Error("clamd no respondió en el tiempo esperado. " + hint);
            bool exitedEarly;
            try { exitedEarly = _process == null || _process.HasExited; }
            catch { exitedEarly = true; }
            KillProcess();
            if (lowPrivilege && exitedEarly && !LogMentions("EnableShutdownCommand"))
            {
                // Con LocalService no arrancó (por ejemplo, permisos de la
                // instalación de ClamAV): la próxima vez se usará SYSTEM.
                AppLog.Error("clamd no pudo arrancar con la cuenta LocalService; se probará con la cuenta del sistema.");
                _lowPrivilegeFailed = true;
            }
            EngineHealth.Report(EngineHealth.Failed, hint);
            return false;
        }

        private string CurrentModeText()
        {
            return _owned && !_lowPrivilegeFailed && _settings().ClamdLowPrivilege && LowPrivilegeLauncher.IsRunningAsSystem
                ? "LocalService" : "SYSTEM";
        }

        public void Restart()
        {
            Stop();
            _lastFailure = DateTime.MinValue;
            EnsureRunning();
        }

        /// <summary>
        /// Detiene clamd terminando su proceso. No se usa la orden SHUTDOWN, que
        /// se desactiva en clamd.conf para que otros programas no puedan usarla.
        /// </summary>
        public void Stop()
        {
            lock (_sync)
            {
                if (_process != null) AppLog.Info("Deteniendo clamd...");
                KillProcess();
                EngineHealth.Report(EngineHealth.Stopped, string.Empty);
            }
        }

        private void KillProcess()
        {
            if (_process != null)
            {
                try
                {
                    if (!_process.HasExited)
                    {
                        _process.Kill();
                        _process.WaitForExit(10000);
                    }
                }
                catch
                {
                }
            }
            DisposeProcess();
        }

        private void DisposeProcess()
        {
            try { if (_process != null) _process.Dispose(); } catch { }
            _process = null;
            _owned = false;
        }

        private static int SafePid(Process process)
        {
            try { return process.Id; } catch { return 0; }
        }

        private static bool LogMentions(string text)
        {
            try
            {
                if (!File.Exists(AppPaths.ClamdLog)) return false;
                string[] lines = File.ReadAllLines(AppPaths.ClamdLog);
                int start = Math.Max(0, lines.Length - 20);
                for (int i = start; i < lines.Length; i++)
                    if (lines[i].IndexOf(text, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            catch
            {
            }
            return false;
        }

        private static string LastLogHint()
        {
            try
            {
                if (!File.Exists(AppPaths.ClamdLog)) return string.Empty;
                string[] lines = File.ReadAllLines(AppPaths.ClamdLog);
                StringBuilder sb = new StringBuilder("Últimas líneas de clamd.log: ");
                int start = Math.Max(0, lines.Length - 4);
                for (int i = start; i < lines.Length; i++)
                {
                    if (i > start) sb.Append(" | ");
                    sb.Append(lines[i].Trim());
                }
                return sb.ToString();
            }
            catch
            {
                return string.Empty;
            }
        }
    }
}
