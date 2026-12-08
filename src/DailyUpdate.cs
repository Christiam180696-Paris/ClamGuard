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
        /// <summary>
        /// Versión nueva que no se instala sola (sin firma, o tras fallar dos
        /// veces): se ofrece al usuario una vez por versión.
        /// </summary>
        public UpdateInfo Offer;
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
        /// <summary>Máximo de intentos de instalar la misma versión (de ClamGuard o de ClamAV).</summary>
        public const int MaxSelfUpdateTries = 2;

        private static int _running;

        /// <summary>Hay una actualización diaria en curso en este proceso.</summary>
        public static bool IsRunning
        {
            get { return Interlocked.CompareExchange(ref _running, 0, 0) != 0; }
        }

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
        /// Evita un bucle si una versión no llega a instalarse bien: cada versión
        /// se intenta como mucho MaxSelfUpdateTries veces.
        /// </summary>
        public static bool ShouldTrySelfUpdate(string version, string triedVersion, int triedCount)
        {
            if (string.IsNullOrEmpty(version)) return false;
            if (!string.Equals(version, triedVersion, StringComparison.OrdinalIgnoreCase)) return true;
            return triedCount < MaxSelfUpdateTries;
        }

        /// <summary>
        /// Intentos fallidos que cuentan para la espera: los de otro día no cuentan,
        /// así que el primer fallo de cada día se reintenta a los 15 minutos.
        /// </summary>
        public static int EffectiveAttempts(AppState state, DateTime nowLocal)
        {
            if (state == null || state.DailyAttempts <= 0) return 0;
            DateTime? last = AppState.ParseUtc(state.DailyLastAttemptUtc);
            if (last == null || last.Value.ToLocalTime().Date != nowLocal.Date) return 0;
            return state.DailyAttempts;
        }

        /// <summary>¿Queda algo por hacer hoy, y ya pasó la espera desde el último intento?</summary>
        public static bool ShouldRun(AppState state, DateTime nowLocal, DateTime nowUtc)
        {
            if (state == null) return true;
            bool due = IsDue(state.DailyAppDate, nowLocal) || IsDue(state.DailyEngineDate, nowLocal) ||
                IsDue(state.DailyDbDate, nowLocal);
            if (!due) return false;
            int attempts = EffectiveAttempts(state, nowLocal);
            if (attempts <= 0) return true;
            DateTime? last = AppState.ParseUtc(state.DailyLastAttemptUtc);
            return last == null || nowUtc - last.Value >= RetryDelay(attempts);
        }

        /// <summary>
        /// Ejecuta los pasos pendientes. Solo una ejecución a la vez (también entre
        /// sesiones), nunca durante una desinstalación, en la compilación de prueba
        /// ni sin permisos.
        /// </summary>
        public static DailyUpdateResult Run(AppSettings settings, CancellationToken token,
            Action<LogLevel, string> log, Func<bool> isBusy)
        {
            DailyUpdateResult result = new DailyUpdateResult();
            if (!Elevation.IsElevated || Deployment.IsTestBuild || ResidentService.Suppressed) return result;
            if (Interlocked.CompareExchange(ref _running, 1, 0) != 0) return result;
            DataLock sessionLock = null;
            try
            {
                DateTime now = DateTime.Now;
                string today = Today(now);
                AppState state = StateStore.Load();
                if (!ShouldRun(state, now, DateTime.UtcNow)) return result;
                // Otra sesión de Windows con ClamGuard abierto puede estar haciéndolo.
                sessionLock = DataLock.Acquire("daily-update", TimeSpan.Zero);
                if (sessionLock == null) return result;
                int previousAttempts = EffectiveAttempts(state, now);
                StateStore.Mutate(delegate(AppState s) { s.DailyLastAttemptUtc = AppState.ToUtc(DateTime.UtcNow); });

                bool failed = false;
                bool deferred = false;
                if (IsDue(state.DailyAppDate, now))
                {
                    bool restart;
                    StepOutcome outcome = UpdateClamGuard(log, isBusy, token, result, out restart);
                    if (outcome == StepOutcome.Done) StateStore.Mutate(delegate(AppState s) { s.DailyAppDate = today; });
                    else if (outcome == StepOutcome.Deferred) deferred = true;
                    else failed = true;
                    if (restart)
                    {
                        // La versión nueva se encarga del resto al arrancar.
                        result.RestartRequired = true;
                        return result;
                    }
                }
                if (token.IsCancellationRequested || ResidentService.Suppressed) return result;

                if (IsDue(state.DailyEngineDate, now))
                {
                    if (isBusy != null && isBusy())
                    {
                        deferred = true;
                    }
                    else
                    {
                        bool upgraded;
                        string message;
                        bool done = ClamInstaller.UpgradeIfNewer(settings, token, log,
                            delegate { return (isBusy == null || !isBusy()) && !ResidentService.Suppressed; },
                            out upgraded, out message);
                        Emit(log, done ? (upgraded ? LogLevel.Ok : LogLevel.Info) : LogLevel.Warn,
                            "Actualización diaria del motor: " + message);
                        if (done) StateStore.Mutate(delegate(AppState s) { s.DailyEngineDate = today; });
                        else failed = true;
                    }
                }
                if (token.IsCancellationRequested || ResidentService.Suppressed) return result;

                if (IsDue(state.DailyDbDate, now))
                {
                    if (UpdateSignatures(settings, token, log, now))
                        StateStore.Mutate(delegate(AppState s) { s.DailyDbDate = today; });
                    else failed = true;
                }

                // Un paso aplazado (hay un análisis) se reintenta en el siguiente
                // aviso del temporizador sin alargar la espera.
                int attempts = failed ? previousAttempts + 1 : 0;
                StateStore.Mutate(delegate(AppState s) { s.DailyAttempts = attempts; });
                result.Pending = failed || deferred;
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
                if (sessionLock != null) sessionLock.Dispose();
                Interlocked.Exchange(ref _running, 0);
            }
        }

        private enum StepOutcome { Done, Failed, Deferred }

        /// <summary>Paso 1: ClamGuard.</summary>
        private static StepOutcome UpdateClamGuard(Action<LogLevel, string> log, Func<bool> isBusy,
            CancellationToken token, DailyUpdateResult result, out bool restart)
        {
            restart = false;
            string error;
            UpdateInfo info = UpdateChecker.CheckDetailed(out error);
            if (info == null)
            {
                if (!string.IsNullOrEmpty(error))
                {
                    Emit(log, LogLevel.Warn, "Actualización diaria: no se pudo consultar GitHub: " + error);
                    return StepOutcome.Failed;
                }
                Emit(log, LogLevel.Info, "Actualización diaria: ClamGuard está al día.");
                return StepOutcome.Done;
            }
            // Si se ejecuta una copia antigua (por ejemplo desde Descargas) y la
            // instalada ya es igual o más nueva, no hay nada que hacer.
            Version installed = Deployment.InstalledVersion();
            if (installed != null && !UpdateChecker.IsNewer(info.Version, installed.ToString()))
                return StepOutcome.Done;
            if (!info.IsSigned)
            {
                Emit(log, LogLevel.Info, "Hay una versión nueva de ClamGuard sin firma: no se instala sola.");
                OfferOnce(info, result);
                return StepOutcome.Done;
            }
            AppState state = StateStore.Load();
            if (!ShouldTrySelfUpdate(info.Version, state.SelfUpdateTriedVersion, state.SelfUpdateTriedCount))
            {
                OfferOnce(info, result);
                return StepOutcome.Done;
            }
            if (isBusy != null && isBusy()) return StepOutcome.Deferred;

            // Cada intento cuenta, también si falla la descarga o la verificación:
            // una versión mal firmada no se descarga una y otra vez.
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
            string exeSha256;
            string staged = UpdateChecker.StageSignedUpdate(info, token, out exeSha256, out error);
            if (staged == null)
            {
                Emit(log, LogLevel.Warn, "Actualización diaria de ClamGuard: " + error);
                return StepOutcome.Failed;
            }
            if (ResidentService.Suppressed) return StepOutcome.Deferred;
            if (!Deployment.InstallUpdate(staged, exeSha256, version, out error))
            {
                Emit(log, LogLevel.Warn, "Actualización diaria de ClamGuard: " + error);
                return StepOutcome.Failed;
            }
            Emit(log, LogLevel.Ok, "ClamGuard actualizado a la versión " + version + ".");
            if (ResidentService.IsRunning())
            {
                string restartError;
                if (!ResidentService.RestartWithRetry(out restartError))
                    Emit(log, LogLevel.Warn, "Reinicia el residente para usar la nueva versión: " + restartError);
            }
            restart = true;
            return StepOutcome.Done;
        }

        /// <summary>Una versión que no se instala sola se ofrece una sola vez.</summary>
        private static void OfferOnce(UpdateInfo info, DailyUpdateResult result)
        {
            if (info == null || string.IsNullOrEmpty(info.Version)) return;
            AppState state = StateStore.Load();
            if (string.Equals(state.OfferedVersion, info.Version, StringComparison.OrdinalIgnoreCase)) return;
            string version = info.Version;
            StateStore.Mutate(delegate(AppState s) { s.OfferedVersion = version; });
            result.Offer = info;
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
