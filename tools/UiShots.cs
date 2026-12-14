using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Reflection;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Arnes de capturas de la interfaz (tools\ui-shots.ps1). Crea la ventana
    /// principal sin su trabajo de arranque (no despliega, no instala, no activa
    /// servicios ni actualiza), la muestra sin barra de tareas ni bandeja y guarda
    /// PNG del Panel y de Ajustes en espanol e ingles, a escala 1.0 y 1.5.
    /// Solo debe ejecutarse con CLAMGUARD_DATA apuntando a una carpeta temporal.
    /// </summary>
    public static class UiShots
    {
        [STAThread]
        public static int Main(string[] args)
        {
            string outDir = Path.Combine("dist", "shots");
            bool dpiAware = false;
            foreach (string arg in args)
            {
                if (string.Equals(arg, "--dpi-aware", StringComparison.OrdinalIgnoreCase)) dpiAware = true;
                else outDir = arg;
            }
            if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CLAMGUARD_DATA")))
            {
                Console.Error.WriteLine("CLAMGUARD_DATA no esta definido: no se hacen capturas sobre datos reales.");
                return 2;
            }
            Directory.CreateDirectory(outDir);
            // Con --dpi-aware se usa el DPI real de la pantalla, como la aplicacion
            // (app.manifest la declara dpiAware): asi se ve el escalado de verdad.
            if (dpiAware) SetProcessDPIAware();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            int count = 0;
            try
            {
                foreach (string lang in new string[] { "es-ES", "en" })
                {
                    if (dpiAware)
                    {
                        count += Shoot(outDir, lang, 1.0f, true);
                        continue;
                    }
                    foreach (float scale in new float[] { 1.0f, 1.5f })
                    {
                        count += Shoot(outDir, lang, scale, false);
                    }
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.ToString());
                return 1;
            }
            Console.WriteLine("Capturas: " + count);
            return 0;
        }

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        // Tarjeta Protección DNS con un estado de adaptadores inventado (no toca la red real).
        private static int ShootDns(SettingsPage page, Form form, string outDir, string suffix)
        {
            Func<DnsStatus> oldSource = SettingsPage.DnsStatusSource;
            Func<string> oldEvent = SettingsPage.DnsLastEventSource;
            int count = 0;
            try
            {
                SettingsPage.DnsStatusSource = delegate
                {
                    DnsStatus status = new DnsStatus();
                    status.Enabled = true;
                    DnsAdapterStatus wifi = new DnsAdapterStatus();
                    wifi.Name = "Wi-Fi";
                    wifi.State = DnsAdapterState.Protected;
                    DnsAdapterStatus eth = new DnsAdapterStatus();
                    eth.Name = "Ethernet";
                    eth.State = DnsAdapterState.Modified;
                    status.Adapters.Add(wifi);
                    status.Adapters.Add(eth);
                    return status;
                };
                page.Discard();
                page.DnsToggle.Checked = true;
                page.DnsProviderCombo.SelectedIndex = 1;
                page.ShowSection(SettingsSection.Dns);
                Pump(400);
                Save(form, outDir, "ajustes-dns-" + suffix); count++;

                page.DnsProviderCombo.SelectedIndex = 2;
                page.DnsV4Box.Text = "abc";
                page.ShowSection(SettingsSection.Dns);
                Pump(400);
                Save(form, outDir, "ajustes-dns-personalizado-" + suffix); count++;

                // El servicio apagó la opción porque el DNS no respondía: la tarjeta lo dice.
                SettingsPage.DnsStatusSource = delegate { return new DnsStatus(); };
                SettingsPage.DnsLastEventSource = delegate { return DnsProtection.HealthFailedEvent; };
                page.Discard();
                page.ShowSection(SettingsSection.Dns);
                Pump(400);
                Save(form, outDir, "ajustes-dns-aviso-" + suffix); count++;
            }
            finally
            {
                SettingsPage.DnsStatusSource = oldSource;
                SettingsPage.DnsLastEventSource = oldEvent;
                page.Discard();
                page.ShowSection(SettingsSection.General);
                Pump(200);
            }
            return count;
        }

        private static int Shoot(string outDir, string lang, float scale, bool systemDpi)
        {
            // MainForm carga el idioma de la configuracion.
            AppSettings settings = AppSettings.Load();
            settings.Language = lang;
            settings.Save();
            L10n.Load(lang);

            int saved = 0;
            MainForm form = new MainForm(false, null, true);
            try
            {
                string suffix = (lang == "en" ? "en" : "es") + "-" +
                    (systemDpi ? "dpi" + (int)Math.Round(96 * Theme.DpiScale) : (scale == 1.0f ? "100" : "150"));
                MakeInert(form);
                form.Opacity = 1;
                form.ShowInTaskbar = false;
                form.StartPosition = FormStartPosition.Manual;
                form.Location = new Point(20, 20);
                // Sin limite de Windows al tamano de pantalla: a escala 1.5 la ventana
                // completa (1980x1200) no cabe en muchas pantallas.
                form.MaximumSize = new Size(6000, 4000);
                L10n.Apply(form);
                form.Show();
                Pump(1000);
                if (scale != 1.0f)
                {
                    form.Scale(new SizeF(scale, scale));
                    Pump(600);
                }

                Save(form, outDir, "panel-" + suffix); saved++;
                saved += ShootSignatureAge(form, outDir, suffix);

                form.NavigateTo("settings", false);
                Pump(600);
                SettingsPage page = form.Pages.Current as SettingsPage;
                if (page == null) throw new InvalidOperationException("No se abrio la pagina Ajustes.");
                Save(form, outDir, "ajustes-arriba-" + suffix); saved++;

                KeyValuePair<SettingsSection, string>[] sections = new KeyValuePair<SettingsSection, string>[]
                {
                    new KeyValuePair<SettingsSection, string>(SettingsSection.Folders, "carpetas"),
                    new KeyValuePair<SettingsSection, string>(SettingsSection.Advanced, "avanzada"),
                    new KeyValuePair<SettingsSection, string>(SettingsSection.Maintenance, "mantenimiento")
                };
                foreach (KeyValuePair<SettingsSection, string> section in sections)
                {
                    page.ShowSection(section.Key);
                    Pump(400);
                    Save(form, outDir, "ajustes-" + section.Value + "-" + suffix); saved++;
                }

                saved += ShootDns(page, form, outDir, suffix);

                // Interruptor de la vigilancia ampliada (Protección avanzada, más abajo).
                FieldInfo scrollField = typeof(SettingsPage).GetField("_scroll", BindingFlags.Instance | BindingFlags.NonPublic);
                ScrollableControl scroll = scrollField == null ? null : scrollField.GetValue(page) as ScrollableControl;
                if (scroll == null || page.ExtendedPathsToggle == null)
                    throw new InvalidOperationException("No se encontro el interruptor de vigilancia ampliada en Ajustes.");
                scroll.ScrollControlIntoView(page.ExtendedPathsToggle);
                Pump(400);
                Save(form, outDir, "ajustes-vigilancia-" + suffix); saved++;

                page.ShowSection(SettingsSection.General);
                Pump(200);
                // Con un cambio sin guardar aparece la barra Guardar cambios / Descartar.
                FieldInfo portField = typeof(SettingsPage).GetField("_numPort", BindingFlags.Instance | BindingFlags.NonPublic);
                NumericUpDown port = portField == null ? null : portField.GetValue(page) as NumericUpDown;
                if (port == null) throw new InvalidOperationException("No se encontro el puerto de clamd en Ajustes.");
                port.Value = port.Value < port.Maximum ? port.Value + 1 : port.Value - 1;
                Pump(400);
                if (!page.IsDirty) throw new InvalidOperationException("Ajustes no quedo con cambios pendientes.");
                Save(form, outDir, "ajustes-cambios-" + suffix); saved++;
                page.Discard();

                saved += ShootFirewall(form, outDir, suffix);
                saved += ShootQuarantine(form, outDir, suffix);
                saved += ShootIoc(form, outDir, suffix);
                saved += ShootAudit(form, outDir, suffix);
                saved += ShootHistory(form, outDir, suffix);
                saved += ShootTools(form, outDir, suffix);
                saved += ShootAbout(form, outDir, suffix);
            }
            finally
            {
                form.Dispose();
                Pump(200);
            }
            return saved;
        }

        /// <summary>
        /// Panel con firmas viejas: un daily.cvd falso (de hace 5 y de hace 9 dias)
        /// en la carpeta de datos temporal; aviso amarillo y rojo en la tarjeta
        /// Firmas y en la franja superior con «Actualizar ahora».
        /// </summary>
        private static int ShootSignatureAge(MainForm form, string outDir, string suffix)
        {
            int saved = 0;
            string dbDir = AppPaths.DatabaseDir;
            Directory.CreateDirectory(dbDir);
            string cvd = Path.Combine(dbDir, "daily.cvd");
            FieldInfo ready = typeof(MainForm).GetField("_signaturesReady", BindingFlags.Instance | BindingFlags.NonPublic);
            if (ready == null) throw new InvalidOperationException("No se encontro _signaturesReady en MainForm.");
            try
            {
                // Como si ClamAV estuviera instalado y con firmas (no depende del equipo).
                ready.SetValue(form, true);
                foreach (KeyValuePair<int, string> shot in new KeyValuePair<int, string>[]
                {
                    new KeyValuePair<int, string>(5, "amarillo"),
                    new KeyValuePair<int, string>(9, "rojo")
                })
                {
                    WriteFakeDaily(cvd, DateTime.UtcNow.AddDays(-shot.Key).AddHours(-1));
                    form.RefreshSignatureAge();
                    Pump(500);
                    Save(form, outDir, "panel-firmas-" + shot.Value + "-" + suffix); saved++;
                }
            }
            finally
            {
                // Sin daily: la tarjeta vuelve a su texto y la franja se oculta.
                try { File.Delete(cvd); } catch { }
                form.RefreshSignatureAge();
                ready.SetValue(form, false);
                Pump(300);
            }
            return saved;
        }

        private static void WriteFakeDaily(string path, DateTime buildUtc)
        {
            long stime = (long)(buildUtc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
            string header = "ClamAV-VDB:01 Dec 2026 10-00 +0000:27000:2000000:90:0123456789abcdef0123456789abcdef:X:shots:" +
                stime.ToString(System.Globalization.CultureInfo.InvariantCulture);
            byte[] bytes = new byte[2048];
            for (int i = 0; i < 512; i++) bytes[i] = 32;
            byte[] hb = System.Text.Encoding.ASCII.GetBytes(header);
            Array.Copy(hb, bytes, hb.Length);
            File.WriteAllBytes(path, bytes);
        }

        /// <summary>
        /// Pagina Cortafuegos con la consulta real (solo lectura; sin permisos de
        /// administrador tambien funciona), sus tarjetas, el aviso de operacion en
        /// curso y el estado cuando no se puede consultar.
        /// </summary>
        private static int ShootFirewall(MainForm form, string outDir, string suffix)
        {
            int saved = 0;
            form.NavigateTo("firewall", false);
            FirewallPage page = form.Pages.Current as FirewallPage;
            if (page == null) throw new InvalidOperationException("No se abrio la pagina Cortafuegos.");
            Stopwatch watch = Stopwatch.StartNew();
            Pump(300);
            while (page.IsLoading && watch.ElapsedMilliseconds < 90000) Pump(200);
            Pump(400);
            Save(form, outDir, "cortafuegos-arriba-" + suffix); saved++;
            page.ShowCard("programas");
            Pump(300);
            Save(form, outDir, "cortafuegos-programas-" + suffix); saved++;
            page.ShowCard("puertos");
            Pump(300);
            Save(form, outDir, "cortafuegos-puertos-" + suffix); saved++;
            page.ShowCard("reglas");
            Pump(300);
            Save(form, outDir, "cortafuegos-reglas-" + suffix); saved++;

            page.ShowCard("resumen");
            page.SetAppBusy(true);
            Pump(300);
            Save(form, outDir, "cortafuegos-ocupado-" + suffix); saved++;
            page.SetAppBusy(false);

            FirewallSnapshot failed = new FirewallSnapshot();
            failed.Status = "Error: Acceso denegado.";
            failed.Error = "Acceso denegado.";
            page.ApplySnapshot(failed);
            page.ShowCard("resumen");
            Pump(300);
            Save(form, outDir, "cortafuegos-sin-datos-" + suffix); saved++;

            // Con reglas de ejemplo (sin permisos de administrador no se pueden leer las reales).
            FirewallSnapshot sample = new FirewallSnapshot();
            sample.Elevated = true;
            sample.Status = "Domain: activo=True, entrada=Block, salida=Allow" + Environment.NewLine +
                "Private: activo=True, entrada=Block, salida=Allow" + Environment.NewLine +
                "Public: activo=True, entrada=Block, salida=Allow";
            sample.Rules.Add(SampleRule("CG-servidor-web", "Inbound", "Allow", @"C:\Program Files\Servidor\server.exe", "", ""));
            sample.Rules.Add(SampleRule("CG-juego", "Inbound", "Allow", @"C:\Games\juego.exe", "", ""));
            sample.Rules.Add(SampleRule("CG-Port-8080-TCP", "Inbound", "Allow", "", "TCP", "8080"));
            sample.Rules.Add(SampleRule("CG-Port-3389-TCP", "Inbound", "Block", "", "TCP", "3389"));
            sample.Rules.Add(SampleRule("Core Networking - DNS (UDP-Out)", "Outbound", "Allow", "", "UDP", ""));
            page.ApplySnapshot(sample);
            page.ShowCard("programas");
            Pump(300);
            Save(form, outDir, "cortafuegos-ejemplo-" + suffix); saved++;
            return saved;
        }

        /// <summary>
        /// Pagina Cuarentena vacia y con archivos de ejemplo, que se ponen en la
        /// cuarentena de la carpeta de datos temporal y se borran al terminar.
        /// </summary>
        private static int ShootQuarantine(MainForm form, string outDir, string suffix)
        {
            int saved = 0;
            foreach (QuarantineEntry old in QuarantineStore.List())
            {
                string ignored;
                QuarantineStore.DeleteEntry(old, out ignored);
            }
            form.NavigateTo("quarantine", false);
            QuarantinePage page = form.Pages.Current as QuarantinePage;
            if (page == null) throw new InvalidOperationException("No se abrio la pagina Cuarentena.");
            Pump(400);
            Save(form, outDir, "cuarentena-vacia-" + suffix); saved++;

            // Fuera de la carpeta de datos (sus archivos no se pueden poner en cuarentena).
            string samples = Path.Combine(Path.GetTempPath(), "ClamGuardShots-muestras-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(samples);
            string[][] files = new string[][]
            {
                new string[] { "factura_2026.pdf.exe", "Win.Trojan.Agent-1234567" },
                new string[] { "setup_crack.exe", "Win.Malware.Generic-998877" },
                new string[] { "macro_pedido.docm", "Doc.Downloader.Emotet-6543" },
                new string[] { "eicar.com", "Win.Test.EICAR_HDB-1" }
            };
            for (int i = 0; i < files.Length; i++)
            {
                string path = Path.Combine(samples, files[i][0]);
                File.WriteAllText(path, new string('x', 1500 * (i + 1) * (i + 1)) + files[i][1]);
                QuarantineResult result = QuarantineStore.QuarantineFile(path, files[i][1]);
                if (!result.Success) throw new InvalidOperationException("No se pudo poner en cuarentena la muestra: " + result.Error);
            }
            page.RefreshEntries();
            if (page.List.Items.Count > 1)
            {
                page.List.Items[1].Selected = true;
                page.List.Items[1].Focused = true;
            }
            Pump(400);
            Save(form, outDir, "cuarentena-ejemplo-" + suffix); saved++;

            page.SetAppBusy(true);
            Pump(200);
            Save(form, outDir, "cuarentena-ocupado-" + suffix); saved++;
            page.SetAppBusy(false);

            foreach (QuarantineEntry entry in QuarantineStore.List())
            {
                string ignored;
                QuarantineStore.DeleteEntry(entry, out ignored);
            }
            try { Directory.Delete(samples, true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return saved;
        }

        /// <summary>
        /// Pagina IOC sin indicadores, con indicadores de ejemplo y resultados
        /// simulados (no se busca de verdad en el equipo) y con otra operacion en
        /// curso. Los indicadores se escriben en la carpeta de datos temporal.
        /// </summary>
        private static int ShootIoc(MainForm form, string outDir, string suffix)
        {
            int saved = 0;
            string sample = Path.Combine(IocStore.IocDir, "muestra__capturas.stix2");
            if (File.Exists(sample)) File.Delete(sample);
            IocStore.InvalidateCache();
            form.NavigateTo("ioc", false);
            IocPage page = form.Pages.Current as IocPage;
            if (page == null) throw new InvalidOperationException("No se abrio la pagina IOC.");
            page.OnPageShown();
            Pump(400);
            Save(form, outDir, "ioc-vacia-" + suffix); saved++;

            IocStore.EnsureLayout();
            File.WriteAllText(sample, "{\"type\":\"bundle\",\"objects\":[" +
                "{\"type\":\"indicator\",\"pattern\":\"[file:name = 'bh.exe']\"}," +
                "{\"type\":\"indicator\",\"pattern\":\"[domain-name:value = 'free-sms-update.example']\"}," +
                "{\"type\":\"indicator\",\"pattern\":\"[process:name = 'pegasus_agent']\"}," +
                "{\"type\":\"indicator\",\"pattern\":\"[file:hashes.'SHA-256' = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08']\"}]}");
            IocStore.InvalidateCache();
            page.OnPageShown();
            Pump(300);
            Save(form, outDir, "ioc-indicadores-" + suffix); saved++;

            List<IocMatch> matches = new List<IocMatch>();
            matches.Add(SampleMatch("file:hashes.sha256", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                @"C:\Users\Ana\Downloads\actualizacion_sms.exe", "2023-03-29_pegasus/pegasus.stix2"));
            matches.Add(SampleMatch("domain-name:value", "free-sms-update.example", "Caché DNS", "2023-03-29_pegasus/pegasus.stix2"));
            matches.Add(SampleMatch("process:name", "pegasus_agent", "Proceso: pegasus_agent (PID 4412)", "2021-07-18_nso/pegasus.stix2"));
            page.ShowResults(matches, false);
            if (page.ResultsList.Items.Count > 0)
            {
                page.ResultsList.Items[0].Selected = true;
                page.ResultsList.Items[0].Focused = true;
            }
            Pump(400);
            Save(form, outDir, "ioc-resultados-" + suffix); saved++;

            page.ShowResults(new List<IocMatch>(), false);
            Pump(200);
            Save(form, outDir, "ioc-limpio-" + suffix); saved++;

            page.SetAppBusy(true);
            Pump(200);
            Save(form, outDir, "ioc-ocupado-" + suffix); saved++;
            page.SetAppBusy(false);

            try { File.Delete(sample); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            IocStore.InvalidateCache();
            return saved;
        }

        /// <summary>
        /// Pagina Auditoria sin permisos de administrador (como se ejecuta el arnes),
        /// con permisos simulados (desactivada y sin eventos; activa con eventos de
        /// ejemplo) y con otra operacion en curso. No se consulta ni cambia la
        /// auditoria de Windows: los permisos, la directiva y los eventos son simulados.
        /// </summary>
        private static int ShootAudit(MainForm form, string outDir, string suffix)
        {
            int saved = 0;
            form.NavigateTo("audit", false);
            AuditPage page = form.Pages.Current as AuditPage;
            if (page == null) throw new InvalidOperationException("No se abrio la pagina Auditoria.");
            page.IsElevated = delegate { return false; };
            page.OnPageShown();
            Pump(400);
            Save(form, outDir, "auditoria-sinpermisos-" + suffix); saved++;

            page.IsElevated = delegate { return true; };
            page.PolicyQuery = delegate { return false; };
            page.OnPageShown();
            Pump(300);
            Save(form, outDir, "auditoria-vacia-" + suffix); saved++;

            page.PolicyQuery = delegate { return true; };
            page.PathBox.Text = @"C:\Users\Ana\Documentos\Contratos";
            page.ExecuteSwitch.Checked = false;
            page.OnPageShown();
            DateTime now = DateTime.Now;
            List<AuditEvent> events = new List<AuditEvent>();
            events.Add(SampleEvent(now.AddMinutes(-1), @"EQUIPO\ana", @"C:\Users\Ana\Documentos\Contratos\alquiler_2026.pdf", 0x1, @"C:\Program Files\Adobe\Acrobat DC\Acrobat\Acrobat.exe"));
            events.Add(SampleEvent(now.AddMinutes(-3), @"EQUIPO\ana", @"C:\Users\Ana\Documentos\Contratos\notas.docx", 0x2, @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"));
            events.Add(SampleEvent(now.AddMinutes(-7), @"EQUIPO\invitado", @"C:\Users\Ana\Documentos\Contratos\nominas.xlsx", 0x10000, @"C:\Windows\explorer.exe"));
            events.Add(SampleEvent(now.AddMinutes(-12), @"NT AUTHORITY\SYSTEM", @"C:\Users\Ana\Documentos\Contratos", 0x1, @"C:\Windows\System32\SearchIndexer.exe"));
            events.Add(SampleEvent(now.AddMinutes(-15), @"EQUIPO\ana", @"C:\Users\Ana\Documentos\Contratos\copia.bat", 0x20, @"C:\Windows\System32\cmd.exe"));
            page.AddEvents(events);
            if (page.EventsList.Items.Count > 1)
            {
                page.EventsList.Items[1].Selected = true;
                page.EventsList.Items[1].Focused = true;
            }
            Pump(400);
            Save(form, outDir, "auditoria-eventos-" + suffix); saved++;

            page.SetAppBusy(true);
            Pump(200);
            Save(form, outDir, "auditoria-ocupado-" + suffix); saved++;
            page.SetAppBusy(false);
            return saved;
        }

        /// <summary>
        /// Pagina Historial vacia y con detecciones de ejemplo, que se escriben en
        /// el historial de la carpeta de datos temporal.
        /// </summary>
        private static int ShootHistory(MainForm form, string outDir, string suffix)
        {
            int saved = 0;
            if (File.Exists(AppPaths.ThreatHistoryFile)) File.Delete(AppPaths.ThreatHistoryFile);
            form.NavigateTo("history", false);
            HistoryPage page = form.Pages.Current as HistoryPage;
            if (page == null) throw new InvalidOperationException("No se abrio la pagina Historial.");
            page.RefreshRecords();
            Pump(400);
            Save(form, outDir, "historial-vacio-" + suffix); saved++;

            ThreatHistory.Add(@"C:\Users\Ana\Downloads\factura_2026.pdf.exe", "Win.Trojan.Agent-1234567", "cuarentena",
                "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08");
            ThreatHistory.Add(@"C:\Users\Ana\Downloads\setup_crack.exe", "Win.Malware.Generic-998877", "eliminado", "");
            ThreatHistory.Add(@"E:\macro_pedido.docm", "Doc.Downloader.Emotet-6543", "cuarentena",
                "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae");
            ThreatHistory.Add(@"C:\Users\Ana\Documents\notas.txt.locked", "Ransomware.Canary", "cortado (sin cuarentena)", "");
            ThreatHistory.Add(@"C:\Users\Ana\Desktop\eicar.com", "Win.Test.EICAR_HDB-1", "ignorada (excluida)", "");
            page.RefreshRecords();
            if (page.List.Items.Count > 2)
            {
                page.List.Items[2].Selected = true;
                page.List.Items[2].Focused = true;
            }
            Pump(400);
            Save(form, outDir, "historial-ejemplo-" + suffix); saved++;

            // Tarjeta «Inicio de Windows» con novedades de ejemplo (limpia, amenaza quitada,
            // amenaza de Microsoft sin accion, comando sospechoso y una de hace dias).
            string events = StartupEventStore.FilePath;
            if (File.Exists(events)) File.Delete(events);
            AddStartupEvent(StartupVerdict.Clean, "OneDrive", @"C:\Users\Ana\AppData\Local\Microsoft\OneDrive\OneDrive.exe", 52, false, null, null);
            AddStartupEvent(StartupVerdict.Threat, "Actualizador", @"C:\Users\Ana\AppData\Roaming\upd\svc_update.exe", 20, true, "Win.Trojan.Agent-1234567", null);
            AddStartupEvent(StartupVerdict.Threat, "Windows Defender", @"C:\Program Files\Windows Defender\MsMpEng.exe", 6, false, "Win.Test.FalsoPositivo", StartupMonitor.NoteProtected);
            AddStartupEvent(StartupVerdict.Suspicious, "Tarea de mantenimiento", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", 2, false, null, null);
            AddStartupEvent(StartupVerdict.Clean, "Spotify", @"C:\Users\Ana\AppData\Roaming\Spotify\Spotify.exe", 1, false, null, null);
            page.ShowStartupEvents();
            if (page.StartupList.Items.Count > 2)
            {
                page.StartupList.Items[2].Selected = true;
                page.StartupList.Items[2].Focused = true;
            }
            Pump(400);
            Save(form, outDir, "historial-inicio-" + suffix); saved++;

            if (File.Exists(events)) File.Delete(events);
            if (File.Exists(AppPaths.ThreatHistoryFile)) File.Delete(AppPaths.ThreatHistoryFile);
            return saved;
        }

        private static void AddStartupEvent(StartupVerdict verdict, string name, string target, double hoursAgo, bool removed,
            string signature, string note)
        {
            StartupEvent e = new StartupEvent();
            e.Utc = DateTime.UtcNow.AddHours(-hoursAgo);
            e.Location = StartupLocation.RunKey;
            e.Name = name;
            e.Command = "\"" + target + "\"";
            e.Target = target;
            e.Source = @"HKEY_USERS\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run";
            e.Scope = "S-1-5-21-1-2-3-1001";
            e.Verdict = verdict;
            e.Removed = removed;
            e.Signature = signature;
            e.Note = note;
            StartupEventStore.Append(e);
        }

        /// <summary>Pagina Acerca de.</summary>
        private static int ShootAbout(MainForm form, string outDir, string suffix)
        {
            form.NavigateTo("about", false);
            if (!(form.Pages.Current is AboutPage)) throw new InvalidOperationException("No se abrio la pagina Acerca de.");
            Pump(400);
            Save(form, outDir, "acerca-" + suffix);
            return 1;
        }

        private static AuditEvent SampleEvent(DateTime time, string user, string obj, uint mask, string process)
        {
            AuditEvent e = new AuditEvent();
            e.Time = time;
            e.TimeText = time.ToString("dd/MM/yyyy HH:mm:ss");
            e.User = user;
            e.Object = obj;
            e.Mask = mask;
            e.Process = process;
            return e;
        }

        /// <summary>
        /// Pagina Herramientas sin analizar, con un analisis de ejemplo (no se
        /// analiza ni se limpia el equipo de verdad), con el resultado de una
        /// limpieza y con otra operacion en curso.
        /// </summary>
        private static int ShootTools(MainForm form, string outDir, string suffix)
        {
            int saved = 0;
            try { File.Delete(AppPaths.ToolResultsFile); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            // Ejecutor simulado: las capturas nunca lanzan sfc ni DISM de verdad.
            ShotToolRunner runner = new ShotToolRunner();
            form.Pages.Register("tools", delegate
            {
                return new ToolsPage(runner, delegate { return new CleanupEngine(CleanupRoots.ForThisComputer()); });
            });
            form.NavigateTo("tools", false);
            ToolsPage page = form.Pages.Current as ToolsPage;
            if (page == null) throw new InvalidOperationException("No se abrio la pagina Herramientas.");
            page.OnPageShown();
            Pump(400);
            Save(form, outDir, "herramientas-inicial-" + suffix); saved++;

            ToolResultStore.SaveCleanup(DateTime.UtcNow.AddDays(-3), 1288490189L);
            page.OnPageShown();
            List<CleanupCategory> categories = new List<CleanupCategory>();
            categories.Add(SampleCategory(CleanupKind.WindowsTemp, 412316860L, 1834));
            categories.Add(SampleCategory(CleanupKind.UserTemp, 905969664L, 5210));
            categories.Add(SampleCategory(CleanupKind.RecycleBin, 2254857830L, 0));
            categories.Add(SampleCategory(CleanupKind.UpdateCache, 1717986918L, 312));
            categories.Add(SampleCategory(CleanupKind.Thumbnails, 52428800L, 4));
            categories.Add(SampleCategory(CleanupKind.ErrorReports, 8912896L, 27));
            page.ShowCategories(categories);
            Pump(400);
            Save(form, outDir, "herramientas-analizado-" + suffix); saved++;

            CleanupSummary summary = new CleanupSummary();
            summary.BytesFreed = 3072000000L;
            summary.FilesDeleted = 7350;
            summary.FilesSkipped = 12;
            page.ShowCleanupResult(summary);
            Pump(300);
            Save(form, outDir, "herramientas-resultado-" + suffix); saved++;

            page.SetAppBusy(true);
            Pump(300);
            Save(form, outDir, "herramientas-ocupado-" + suffix); saved++;
            page.SetAppBusy(false);

            // Reparacion de Windows: SFC al 42 % (DISM con su ultimo resultado guardado).
            ToolResultStore.Save(ToolResultStore.Dism, DateTime.UtcNow.AddDays(-12), ToolParsers.DismOk);
            page.OnPageShown();
            ScrollableControl scroll = page.RepairCard.Parent as ScrollableControl;
            runner.Lines = new string[] { "Beginning system scan.", "Verification 42% complete." };
            runner.Block = true;
            page.Sfc.Button.PerformClick();
            WaitFor(delegate { return page.Sfc.Percent == 42; });
            if (scroll != null) scroll.ScrollControlIntoView(page.RepairCard);
            Pump(400);
            Save(form, outDir, "herramientas-reparacion-curso-" + suffix); saved++;
            page.CancelAction();
            WaitFor(delegate { return !page.ToolRunning; });

            // Con resultado: SFC no pudo reparar (sugiere DISM) y DISM termino bien.
            runner.Block = false;
            runner.Lines = new string[] { "Verification 100% complete." };
            runner.Output = "Verification 100% complete.\r\nWindows Resource Protection found corrupt files but was unable to fix some of them.";
            page.Sfc.Button.PerformClick();
            WaitFor(delegate { return !page.ToolRunning; });
            runner.Lines = new string[] { "[==========================100.0%==========================]" };
            runner.Output = "The restore operation completed successfully.";
            page.Dism.Button.PerformClick();
            WaitFor(delegate { return !page.ToolRunning; });
            if (scroll != null) scroll.ScrollControlIntoView(page.RepairCard);
            Pump(400);
            Save(form, outDir, "herramientas-reparacion-resultado-" + suffix); saved++;

            // Disco y Red: unidades de ejemplo (no se mira el equipo de verdad).
            page.MediaTypeSource = null;
            List<ToolDrive> drives = new List<ToolDrive>();
            drives.Add(SampleDrive("C:", "Windows", "NTFS", 511101108224L, "SSD"));
            drives.Add(SampleDrive("D:", "Datos", "NTFS", 1000202039296L, "HDD"));
            drives.Add(SampleDrive("E:", "", "exFAT", 64021856256L, ""));
            page.DriveSource = delegate { return drives; };
            page.Ask = delegate { return DialogResult.Yes; };
            ScrollableControl toolsScroll = page.DiskCard.Parent as ScrollableControl;

            // chkdsk pide reparar sin conexion; Winsock restablecido (pide reiniciar).
            runner.Lines = new string[] { "Progress: 100 of 100 done; Stage: 100%; Total: 100%" };
            runner.Output = "Windows has scanned the file system and found problems.\r\nRun CHKDSK with the /spotfix option to fix the problems.";
            runner.ExitCode = 3;
            page.Chkdsk.Button.PerformClick();
            WaitFor(delegate { return !page.ToolRunning; });
            runner.Lines = new string[0];
            runner.Output = "Sucessfully reset the Winsock Catalog.";
            runner.ExitCode = 0;
            page.Winsock.Button.PerformClick();
            WaitFor(delegate { return !page.ToolRunning; });
            if (toolsScroll != null) toolsScroll.ScrollControlIntoView(page.NetworkCard);
            if (toolsScroll != null) toolsScroll.ScrollControlIntoView(page.DiskCard);
            Pump(400);
            Save(form, outDir, "herramientas-disco-red-resultado-" + suffix); saved++;

            // Optimizando D: al 37 %.
            page.SelectDrive("D:");
            runner.Lines = new string[] { "Invoking defragmentation on Datos (D:)...", "Pre-Optimization: 37% complete..." };
            runner.Block = true;
            page.Defrag.Button.PerformClick();
            WaitFor(delegate { return page.Defrag.Percent == 37; });
            if (toolsScroll != null) toolsScroll.ScrollControlIntoView(page.DiskCard);
            Pump(400);
            Save(form, outDir, "herramientas-disco-red-curso-" + suffix); saved++;
            page.CancelAction();
            WaitFor(delegate { return !page.ToolRunning; });
            runner.Block = false;

            // Unidad que no es NTFS y final de la pagina.
            page.SelectDrive("E:");
            if (toolsScroll != null) toolsScroll.AutoScrollPosition = new Point(0, toolsScroll.DisplayRectangle.Height);
            Pump(400);
            Save(form, outDir, "herramientas-disco-red-final-" + suffix); saved++;

            try { File.Delete(AppPaths.ToolResultsFile); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            return saved;
        }

        private static void WaitFor(Func<bool> condition)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (!condition() && watch.ElapsedMilliseconds < 10000)
            {
                Application.DoEvents();
                System.Threading.Thread.Sleep(15);
            }
            if (!condition()) throw new InvalidOperationException("La herramienta simulada no termino a tiempo.");
        }

        /// <summary>Ejecutor falso de las capturas: emite lineas y, si Block, espera a que se cancele.</summary>
        private sealed class ShotToolRunner : IToolRunner
        {
            public string[] Lines = new string[0];
            public string Output = string.Empty;
            public int ExitCode;
            public bool Block;

            public ProcessResult Run(string exe, string arguments, System.Text.Encoding outputEncoding, int timeoutMs,
                System.Threading.CancellationToken token, Action<string> onLine)
            {
                foreach (string line in Lines) { if (onLine != null) onLine(line); }
                if (Block) token.WaitHandle.WaitOne(60000);
                ProcessResult result = new ProcessResult();
                result.Output = Output;
                result.ExitCode = ExitCode;
                result.Canceled = token.IsCancellationRequested;
                return result;
            }
        }

        private static ToolDrive SampleDrive(string letter, string label, string format, long size, string media)
        {
            ToolDrive drive = new ToolDrive();
            drive.Letter = letter;
            drive.Label = label;
            drive.Format = format;
            drive.SizeBytes = size;
            drive.MediaType = media;
            return drive;
        }

                private static CleanupCategory SampleCategory(CleanupKind kind, long bytes, int files)
        {
            CleanupCategory cat = new CleanupCategory();
            cat.Kind = kind;
            cat.Title = CleanupEngine.TitleFor(kind);
            cat.Bytes = bytes;
            cat.Files = files;
            return cat;
        }

        private static IocMatch SampleMatch(string type, string indicator, string location, string source)
        {
            IocMatch match = new IocMatch();
            match.Type = type;
            match.Indicator = indicator;
            match.Location = location;
            match.Source = source;
            return match;
        }

        private static FirewallRule SampleRule(string name, string direction, string action, string program, string protocol, string port)
        {
            FirewallRule rule = new FirewallRule();
            rule.DisplayName = name;
            rule.Enabled = true;
            rule.Direction = direction;
            rule.Action = action;
            rule.Program = program;
            rule.Protocol = protocol;
            rule.LocalPort = port;
            return rule;
        }

        /// <summary>
        /// Quita el trabajo de arranque (evento Shown: despliegue, servicio
        /// residente, actualizacion diaria, canal con el Explorador), el icono de
        /// la bandeja y su temporizador.
        /// </summary>
        private static void MakeInert(MainForm form)
        {
            PropertyInfo eventsProperty = typeof(System.ComponentModel.Component).GetProperty("Events",
                BindingFlags.Instance | BindingFlags.NonPublic);
            FieldInfo shownKey = typeof(Form).GetField("EVENT_SHOWN", BindingFlags.Static | BindingFlags.NonPublic);
            if (eventsProperty == null || shownKey == null)
                throw new InvalidOperationException("No se pudo desactivar el arranque de MainForm (Shown).");
            System.ComponentModel.EventHandlerList events =
                (System.ComponentModel.EventHandlerList)eventsProperty.GetValue(form, null);
            object key = shownKey.GetValue(null);
            events[key] = null;
            if (events[key] != null) throw new InvalidOperationException("Shown sigue teniendo manejadores.");

            FieldInfo timerField = typeof(MainForm).GetField("_trayTimer", BindingFlags.Instance | BindingFlags.NonPublic);
            Timer timer = timerField == null ? null : timerField.GetValue(form) as Timer;
            if (timer != null) timer.Stop();
            FieldInfo trayField = typeof(MainForm).GetField("_tray", BindingFlags.Instance | BindingFlags.NonPublic);
            NotifyIcon tray = trayField == null ? null : trayField.GetValue(form) as NotifyIcon;
            if (tray != null) tray.Visible = false;
        }

        private static void Pump(int milliseconds)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < milliseconds)
            {
                Application.DoEvents();
                System.Threading.Thread.Sleep(15);
            }
        }

        private static void Save(Form form, string outDir, string name)
        {
            using (Bitmap bitmap = new Bitmap(form.Width, form.Height))
            {
                form.DrawToBitmap(bitmap, new Rectangle(0, 0, form.Width, form.Height));
                string path = Path.Combine(outDir, name + ".png");
                bitmap.Save(path, ImageFormat.Png);
                Console.WriteLine(Path.GetFullPath(path));
            }
        }
    }
}
