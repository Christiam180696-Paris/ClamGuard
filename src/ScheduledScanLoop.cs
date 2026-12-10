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
    public sealed class ScheduledScanLoop
    {
        private readonly Func<AppSettings> _settings;
        private readonly CancellationToken _token;
        private Thread _thread;
        private volatile bool _running;

        public ScheduledScanLoop(Func<AppSettings> settings, CancellationToken token)
        {
            _settings = settings;
            _token = token;
        }

        public void Start()
        {
            if (_running) return;
            _running = true;
            _thread = new Thread(Work);
            _thread.IsBackground = true;
            _thread.Name = "ClamGuard scheduled scan";
            _thread.Start();
        }

        public void Stop()
        {
            _running = false;
            if (_thread != null)
            {
                try { _thread.Join(TimeSpan.FromSeconds(3)); } catch { }
                _thread = null;
            }
        }

        public static int TodayIndex(DateTime local)
        {
            return local.DayOfWeek == DayOfWeek.Sunday ? 7 : (int)local.DayOfWeek;
        }

        /// <summary>
        /// Indica si toca el análisis programado: el día y la hora coinciden (o
        /// ya pasaron hoy) y no se ha hecho todavía en esta franja.
        /// </summary>
        public static bool IsDue(AppSettings settings, DateTime nowLocal, DateTime? lastUtc)
        {
            if (settings == null || !settings.ScheduledScanEnabled) return false;
            if (settings.ScheduledScanDay != 0 && settings.ScheduledScanDay != TodayIndex(nowLocal)) return false;
            DateTime slot = nowLocal.Date.AddHours(settings.ScheduledScanHour);
            if (nowLocal < slot) return false;
            if (nowLocal - slot > TimeSpan.FromHours(6)) return false;
            if (lastUtc.HasValue && lastUtc.Value.ToLocalTime() >= slot) return false;
            return true;
        }

        private void Work()
        {
            if (_token.WaitHandle.WaitOne(TimeSpan.FromSeconds(120))) return;
            while (_running && !_token.IsCancellationRequested)
            {
                try
                {
                    AppSettings settings = _settings();
                    DateTime? last = AppState.ParseUtc(StateStore.Load().LastScheduledScanUtc);
                    if (IsDue(settings, DateTime.Now, last))
                    {
                        StateStore.Mutate(delegate(AppState s) { s.LastScheduledScanUtc = AppState.ToUtc(DateTime.UtcNow); });
                        RunScan(settings);
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Análisis programado: " + ex.Message);
                }
                if (_token.WaitHandle.WaitOne(TimeSpan.FromSeconds(60))) break;
            }
        }

        private void RunScan(AppSettings settings)
        {
            List<string> targets = Scanner.ExistingQuickTargets(settings);
            if (targets.Count == 0)
            {
                AppLog.Warn("Análisis programado: no hay carpetas válidas configuradas.");
                return;
            }
            AppLog.Info("Análisis programado iniciado (" + targets.Count + " carpeta(s)).");
            ScanResult result = Scanner.Scan(settings, targets, _token, null,
                delegate(LogLevel level, string message)
                {
                    if (level == LogLevel.Warn || level == LogLevel.Error || level == LogLevel.Threat)
                        AppLog.Write(level, message);
                });
            if (result.Canceled) { AppLog.Warn("Análisis programado cancelado."); return; }
            if (result.Failed) { AppLog.Error("Análisis programado falló: " + result.Error); return; }

            StateStore.Mutate(delegate(AppState s)
            {
                s.LastScanUtc = AppState.ToUtc(DateTime.UtcNow);
                s.LastScanFiles = result.FilesScanned;
                s.LastScanThreats = result.Threats.Count;
            });
            if (result.Threats.Count == 0)
            {
                AppLog.Ok("Análisis programado completado: " + result.FilesScanned + " archivo(s), sin amenazas.");
                return;
            }
            AppLog.Threat("Análisis programado: " + result.Threats.Count + " amenaza(s).");
            for (int i = 0; i < result.Threats.Count; i++)
            {
                ScanThreat threat = result.Threats[i];
                AppLog.Threat("AMENAZA: " + threat.Path + "  [" + threat.Signature + "]");
                // Apply anota la amenaza (RecordThreat) al terminar, con el resultado.
                ThreatActions.Apply(settings, threat.Path, threat.Signature, AppLog.Write);
            }
        }
    }
}
