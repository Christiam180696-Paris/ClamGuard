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
    /// Detecta unidades extraíbles nuevas y las analiza por completo.
    /// </summary>
    public sealed class RemovableDriveWatcher
    {
        private readonly Func<AppSettings> _settings;
        private readonly CancellationToken _token;
        private readonly HashSet<string> _known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly object _sync = new object();
        private Thread _thread;
        private volatile bool _running;

        public RemovableDriveWatcher(Func<AppSettings> settings, CancellationToken token)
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
            _thread.Name = "ClamGuard removable drives";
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

        private void Work()
        {
            while (_running && !_token.IsCancellationRequested)
            {
                try
                {
                    if (_settings().ScanRemovableDrives) CheckDrives();
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Unidades extraíbles: " + ex.Message);
                }
                if (_token.WaitHandle.WaitOne(TimeSpan.FromSeconds(15))) break;
            }
        }

        private void CheckDrives()
        {
            DriveInfo[] drives = DriveInfo.GetDrives();
            HashSet<string> present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < drives.Length; i++)
            {
                DriveInfo drive = drives[i];
                try
                {
                    if (drive.DriveType != DriveType.Removable || !drive.IsReady) continue;
                    // Se identifica por letra y número de serie del volumen: así un
                    // USB distinto (o el mismo reconectado) se vuelve a analizar.
                    string key = drive.RootDirectory.FullName + "|" + VolumeSerial(drive.RootDirectory.FullName);
                    present.Add(key);
                    bool isNew;
                    lock (_sync)
                    {
                        isNew = _known.Add(key);
                    }
                    if (isNew) ScanDrive(drive);
                }
                catch
                {
                }
            }
            lock (_sync)
            {
                // Las unidades retiradas se olvidan para analizarlas al volver.
                _known.RemoveWhere(delegate(string k) { return !present.Contains(k); });
            }
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeInformationW(string root, StringBuilder name, int nameSize, out uint serial,
            out uint maxComponent, out uint flags, StringBuilder fileSystem, int fileSystemSize);

        private static string VolumeSerial(string root)
        {
            uint serial, maxComponent, flags;
            if (GetVolumeInformationW(root, null, 0, out serial, out maxComponent, out flags, null, 0))
                return serial.ToString("X8");
            return "?";
        }

        private void ScanDrive(DriveInfo drive)
        {
            string root = drive.RootDirectory.FullName;
            string label = string.IsNullOrEmpty(drive.VolumeLabel) ? root : drive.VolumeLabel + " (" + root + ")";
            AppLog.Info("Unidad extraíble detectada: " + label + ". Iniciando análisis...");

            Thread worker = new Thread(delegate()
            {
                try
                {
                    AppSettings settings = _settings();
                    List<string> targets = new List<string>();
                    targets.Add(root);
                    ScanResult result = Scanner.Scan(settings, targets, _token, null,
                        delegate(LogLevel level, string message)
                        {
                            if (level == LogLevel.Warn || level == LogLevel.Error || level == LogLevel.Threat)
                                AppLog.Write(level, message);
                        });

                    if (result.Canceled)
                    {
                        AppLog.Warn("Análisis de " + label + " cancelado.");
                        return;
                    }
                    if (result.Failed)
                    {
                        AppLog.Error("Análisis de " + label + " falló: " + result.Error);
                        return;
                    }
                    if (result.Threats.Count == 0)
                    {
                        AppLog.Ok("Unidad " + label + " limpia (" + result.FilesScanned + " archivo(s)).");
                        return;
                    }

                    AppLog.Threat("Unidad " + label + ": " + result.Threats.Count + " amenaza(s).");
                    for (int i = 0; i < result.Threats.Count; i++)
                    {
                        ScanThreat threat = result.Threats[i];
                        AppLog.Threat("AMENAZA: " + threat.Path + "  [" + threat.Signature + "]");
                        StateStore.RecordThreat(threat.Path, threat.Signature);
                        ThreatActions.Apply(settings, threat.Path, threat.Signature, AppLog.Write);
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Error("Análisis de unidad extraíble: " + ex.Message);
                }
            });
            worker.IsBackground = true;
            worker.Name = "ClamGuard USB scan";
            worker.Start();
        }
    }
}
