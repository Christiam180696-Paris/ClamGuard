using System;
using System.Globalization;
using System.Threading;

namespace ClamGuard
{
    public sealed class DailyUpdateResult
    {
        /// <summary>Se instaló una versión nueva de ClamGuard: hay que reiniciar la interfaz.</summary>
        public bool RestartRequired;
        /// <summary>Algún paso falló o quedó pendiente: se reintentará más tarde.</summary>
        public bool Pending;
    }

    /// <summary>
    /// Actualización diaria silenciosa, en este orden: ClamGuard, el motor ClamAV
    /// y las firmas de virus. Se hace una vez al día, al abrir ClamGuard (también
    /// al iniciar sesión, en la bandeja) y, si el equipo no se apaga, cuando
    /// cambia el día. Cada paso recuerda su fecha: un fallo se reintenta sin
    /// repetir lo que ya salió bien. No muestra ventanas: solo escribe en el
    /// registro. El enlace «Actualizaciones» sigue siendo manual e interactivo.
    /// </summary>
    public static class DailyUpdate
    {
        /// <summary>Máximo de intentos de instalar la misma versión de ClamGuard.</summary>
        public const int MaxSelfUpdateTries = 2;

        private static int _running;

        public static string Today(DateTime nowLocal)
        {
            return nowLocal.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// Toca si el paso no se hizo hoy. Una fecha futura (reloj atrasado) o
        /// ilegible también cuenta como pendiente.
        /// </summary>
        public static bool IsDue(string lastLocalDate, DateTime nowLocal)
        {
            DateTime last;
            if (string.IsNullOrEmpty(lastLocalDate) ||
                !DateTime.TryParseExact(lastLocalDate, "yyyy-MM-dd", CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out last))
                return true;
            return last.Date != nowLocal.Date;
        }

        /// <summary>Espera antes de reintentar tras un fallo: 15 min, 1 h y luego cada 3 h.</summary>
        public static TimeSpan RetryDelay(int attempts)
        {
            if (attempts <= 1) return TimeSpan.FromMinutes(15);
            if (attempts == 2) return TimeSpan.FromHours(1);
            return TimeSpan.FromHours(3);
        }

        /// <summary>
        /// Evita un bucle de reinicios si una versión no llega a instalarse bien:
        /// cada versión se intenta como mucho MaxSelfUpdateTries veces.
        /// </summary>
        public static bool ShouldTrySelfUpdate(string version, string triedVersion, int triedCount)
        {
            if (string.IsNullOrEmpty(version)) return false;
            if (!string.Equals(version, triedVersion, StringComparison.OrdinalIgnoreCase)) return true;
            return triedCount < MaxSelfUpdateTries;
        }

        /// <summary>¿Queda algo por hacer hoy, y ya pasó la espera desde el último intento?</summary>
        public static bool ShouldRun(AppState state, DateTime nowLocal, DateTime nowUtc)
        {
            if (state == null) return true;
            bool due = IsDue(state.DailyAppDate, nowLocal) || IsDue(state.DailyEngineDate, nowLocal) ||
                IsDue(state.DailyDbDate, nowLocal);
            if (!due) return false;
            DateTime? last = AppState.ParseUtc(state.DailyLastAttemptUtc);
            if (last == null || state.DailyAttempts <= 0) return true;
            // Un intento de otro día no cuenta para la espera.
            if (last.Value.ToLocalTime().Date != nowLocal.Date) return true;
            return nowUtc - last.Value >= RetryDelay(state.DailyAttempts);
        }

        /// <summary>
        /// Ejecuta los pasos pendientes. Solo una ejecución a la vez en este
        /// proceso, y nunca en la compilación de prueba ni sin permisos.
        /// </summary>
        public static DailyUpdateResult Run(AppSettings settings, CancellationToken token,
            Action<LogLevel, string> log, Func<bool> isBusy)
        {
            DailyUpdateResult result = new DailyUpdateResult();
            if (!Elevation.IsElevated || Deployment.IsTestBuild) return result;
            if (Interlocked.CompareExchange(ref _running, 1, 0) != 0) return result;
            try
            {
                DateTime now = DateTime.Now;
                string today = Today(now);
                AppState state = StateStore.Load();
                if (!ShouldRun(state, now, DateTime.UtcNow)) return result;
                StateStore.Mutate(delegate(AppState s) { s.DailyLastAttemptUtc = AppState.ToUtc(DateTime.UtcNow); });

                bool ok = true;
                if (IsDue(state.DailyAppDate, now))
                {
                    bool restart;
                    bool done = UpdateClamGuard(log, isBusy, token, out restart);
                    if (done) StateStore.Mutate(delegate(AppState s) { s.DailyAppDate = today; });
                    else ok = false;
                    if (restart)
                    {
                        // La versión nueva se encarga del resto al arrancar.
                        result.RestartRequired = true;
                        return result;
                    }
                }
                if (token.IsCancellationRequested) return result;

                if (IsDue(state.DailyEngineDate, now))
                {
                    if (isBusy != null && isBusy())
                    {
                        ok = false;
                    }
                    else
                    {
                        bool upgraded;
                        string message;
                        bool done = ClamInstaller.UpgradeIfNewer(settings, token, log, out upgraded, out message);
                        Emit(log, done ? (upgraded ? LogLevel.Ok : LogLevel.Info) : LogLevel.Warn,
                            "Actualización diaria del motor: " + message);
                        if (done) StateStore.Mutate(delegate(AppState s) { s.DailyEngineDate = today; });
                        else ok = false;
                    }
                }
                if (token.IsCancellationRequested) return result;

                if (IsDue(state.DailyDbDate, now))
                {
                    if (UpdateSignatures(settings, token, log, now))
                        StateStore.Mutate(delegate(AppState s) { s.DailyDbDate = today; });
                    else ok = false;
                }

                StateStore.Mutate(delegate(AppState s)
                {
                    s.DailyAttempts = ok ? 0 : s.DailyAttempts + 1;
                });
                result.Pending = !ok;
                return result;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Actualización diaria: " + ex.Message);
                StateStore.Mutate(delegate(AppState s) { s.DailyAttempts = s.DailyAttempts + 1; });
                result.Pending = true;
                return result;
            }
            finally
            {
                Interlocked.Exchange(ref _running, 0);
            }
        }

        /// <summary>
        /// Paso 1. Devuelve true si el paso queda hecho por hoy (no hay versión,
        /// no está firmada o se instaló), false si hay que reintentar.
        /// </summary>
        private static bool UpdateClamGuard(Action<LogLevel, string> log, Func<bool> isBusy,
            CancellationToken token, out bool restart)
        {
            restart = false;
            string error;
            UpdateInfo info = UpdateChecker.CheckDetailed(out error);
            if (info == null)
            {
                if (!string.IsNullOrEmpty(error))
                {
                    Emit(log, LogLevel.Warn, "Actualización diaria: no se pudo consultar GitHub: " + error);
                    return false;
                }
                Emit(log, LogLevel.Info, "Actualización diaria: ClamGuard " + AppPaths.ProductVersion + " está al día.");
                return true;
            }
            // Si se ejecuta una copia antigua (por ejemplo desde Descargas) y la
            // instalada ya es igual o más nueva, no hay nada que hacer.
            Version installed = Deployment.InstalledVersion();
            if (installed != null && !UpdateChecker.IsNewer(info.Version, installed.ToString()))
                return true;
            if (!info.IsSigned)
            {
                Emit(log, LogLevel.Info, "Hay una versión nueva de ClamGuard (" + info.Version +
                    ") sin firma: no se instala sola. Puedes descargarla desde «Actualizaciones».");
                return true;
            }
            AppState state = StateStore.Load();
            if (!ShouldTrySelfUpdate(info.Version, state.SelfUpdateTriedVersion, state.SelfUpdateTriedCount))
                return true;
            if (isBusy != null && isBusy()) return false;

            string staged = UpdateChecker.StageSignedUpdate(info, token, out error);
            if (staged == null)
            {
                Emit(log, LogLevel.Warn, "Actualización diaria de ClamGuard: " + error);
                return false;
            }
            string version = info.Version;
            StateStore.Mutate(delegate(AppState s)
            {
                if (string.Equals(s.SelfUpdateTriedVersion, version, StringComparison.OrdinalIgnoreCase))
                    s.SelfUpdateTriedCount++;
                else
                {
                    s.SelfUpdateTriedVersion = version;
                    s.SelfUpdateTriedCount = 1;
                }
            });
            if (!Deployment.InstallUpdate(staged, out error))
            {
                Emit(log, LogLevel.Warn, "Actualización diaria de ClamGuard: " + error);
                return false;
            }
            Emit(log, LogLevel.Ok, "ClamGuard actualizado a la versión " + version + ".");
            if (ResidentService.IsRunning())
            {
                string restartError;
                if (!ResidentService.Restart(out restartError))
                    Emit(log, LogLevel.Warn, "Reinicia el residente para usar la nueva versión: " + restartError);
            }
            restart = true;
            return true;
        }

        /// <summary>
        /// Paso 3. Si el servicio está ejecutando freshclam en ese momento, se
        /// espera a que acabe (hasta 10 minutos) y se da por bueno su resultado.
        /// </summary>
        private static bool UpdateSignatures(AppSettings settings, CancellationToken token,
            Action<LogLevel, string> log, DateTime nowLocal)
        {
            if (AppPaths.FindClamAvDirectory(settings.ClamAvDirectory) == null) return true;
            DateTime deadline = DateTime.UtcNow.AddMinutes(10);
            while (true)
            {
                UpdateResult update = ClamAv.RunFreshclam(settings, token, null);
                if (!update.Busy)
                {
                    Emit(log, update.Success ? LogLevel.Ok : LogLevel.Warn,
                        "Actualización diaria de las firmas: " + update.Message);
                    return update.Success;
                }
                if (DateTime.UtcNow > deadline || token.WaitHandle.WaitOne(TimeSpan.FromSeconds(10)))
                    break;
            }
            AppState state = StateStore.Load();
            DateTime? last = AppState.ParseUtc(state.LastUpdateUtc);
            return state.LastUpdateOk && last != null && last.Value.ToLocalTime().Date == nowLocal.Date;
        }

        private static void Emit(Action<LogLevel, string> log, LogLevel level, string message)
        {
            if (log != null)
            {
                try { log(level, message); }
                catch { }
            }
            else
            {
                AppLog.Write(level, message);
            }
        }
    }
}
