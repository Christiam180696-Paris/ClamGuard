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
    /// Actualiza las firmas según el intervalo configurado.
    /// </summary>
    public sealed class UpdaterLoop
    {
        private readonly Func<AppSettings> _settings;
        private readonly CancellationToken _token;
        private Thread _thread;
        private volatile bool _running;

        public UpdaterLoop(Func<AppSettings> settings, CancellationToken token)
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
            _thread.Name = "ClamGuard updater";
            _thread.Start();
        }

        public void Stop()
        {
            _running = false;
            if (_thread != null)
            {
                try { _thread.Join(TimeSpan.FromSeconds(5)); } catch { }
                _thread = null;
            }
        }

        private void Work()
        {
            // Primera comprobación poco después de arrancar.
            if (_token.WaitHandle.WaitOne(TimeSpan.FromSeconds(90))) return;

            while (_running && !_token.IsCancellationRequested)
            {
                bool success = true;
                try
                {
                    AppSettings settings = _settings();
                    DateTime? last = AppState.ParseUtc(StateStore.Load().LastUpdateUtc);
                    TimeSpan interval = TimeSpan.FromHours(Math.Max(1, settings.UpdateIntervalHours));
                    bool due = !last.HasValue || DateTime.UtcNow - last.Value >= interval;

                    if (due)
                    {
                        AppLog.Info("Comprobando actualizaciones de firmas...");
                        UpdateResult update = ClamAv.RunFreshclam(settings, _token, delegate(string line)
                        {
                            AppLog.Info("freshclam: " + line);
                        });
                        success = update.Success;
                        if (update.Success) AppLog.Ok("Actualización: " + update.Message);
                        else if (!update.Canceled) AppLog.Warn("Actualización: " + update.Message);
                    }
                }
                catch (Exception ex)
                {
                    success = false;
                    AppLog.Warn("Actualizador: " + ex.Message);
                }

                TimeSpan delay;
                if (!success) delay = TimeSpan.FromMinutes(30);
                else
                {
                    int hours = 4;
                    try { hours = Math.Max(1, _settings().UpdateIntervalHours); } catch { }
                    delay = TimeSpan.FromHours(1);
                    TimeSpan interval = TimeSpan.FromHours(hours);
                    if (interval < delay) delay = interval;
                }
                if (_token.WaitHandle.WaitOne(delay)) break;
            }
        }
    }
}
