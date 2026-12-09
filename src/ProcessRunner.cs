using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;

namespace ClamGuard
{
    public sealed class ProcessResult
    {
        public int ExitCode;
        public string Output = string.Empty;
        public string Error = string.Empty;
        public bool TimedOut;
        public bool Canceled;
        public TimeSpan Duration;
    }

    public static class Cmd
    {
        /// <summary>
        /// Cita un argumento según las reglas de CommandLineToArgvW (Windows).
        /// </summary>
        public static string Quote(string value)
        {
            if (value == null) value = string.Empty;
            StringBuilder sb = new StringBuilder();
            sb.Append('"');
            int backslashes = 0;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (c == '\\')
                {
                    backslashes++;
                }
                else if (c == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                }
                else
                {
                    if (backslashes > 0) sb.Append('\\', backslashes);
                    backslashes = 0;
                    sb.Append(c);
                }
            }
            if (backslashes > 0) sb.Append('\\', backslashes * 2);
            sb.Append('"');
            return sb.ToString();
        }
    }

    public static class Proc
    {
        private const int MaxTailLines = 200;
        private const int MaxLineBytes = 8192;

        public static ProcessResult Run(
            string exe,
            string arguments,
            string workingDirectory,
            int timeoutMs,
            CancellationToken token)
        {
            return RunStreaming(exe, arguments, workingDirectory, timeoutMs, token, null, null);
        }

        /// <summary>
        /// Prioridad por debajo de la normal para los procesos del motor, para que
        /// los análisis cedan la CPU al trabajo del usuario. Si el proceso ya
        /// terminó o no se permite cambiarla, se ignora.
        /// </summary>
        public static void LowerPriority(Process process)
        {
            try { process.PriorityClass = ProcessPriorityClass.BelowNormal; }
            catch { }
        }

        /// <summary>
        /// Ejecuta un proceso sin ventana y captura la salida línea a línea.
        /// Se consideran fin de línea tanto LF como CR (freshclam usa CR para el progreso).
        /// Sin outputEncoding la salida se lee como UTF-8; con ella, se decodifica
        /// con esa codificación (sfc.exe escribe UTF-16LE al redirigirse).
        /// </summary>
        public static ProcessResult RunStreaming(
            string exe,
            string arguments,
            string workingDirectory,
            int timeoutMs,
            CancellationToken token,
            Action<string, bool> onLine,
            IDictionary<string, string> environment,
            bool lowPriority = false,
            Encoding outputEncoding = null,
            bool killChildren = false)
        {
            ProcessResult result = new ProcessResult();
            Stopwatch watch = Stopwatch.StartNew();
            List<string> output = new List<string>();
            List<string> errors = new List<string>();
            object sync = new object();

            Process process = new Process();
            Thread outThread = null;
            Thread errThread = null;
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = SystemTools.Resolve(exe);
                psi.Arguments = arguments;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                // Sin carpeta de trabajo explícita se usa System32 y no la del
                // usuario, para no cargar nada colocado junto a ClamGuard.exe.
                psi.WorkingDirectory = !string.IsNullOrEmpty(workingDirectory) ? workingDirectory : SystemTools.System32;
                if (environment != null)
                {
                    foreach (KeyValuePair<string, string> pair in environment)
                        psi.EnvironmentVariables[pair.Key] = pair.Value;
                }

                process.StartInfo = psi;
                if (!process.Start())
                    throw new InvalidOperationException("No se pudo iniciar " + exe);
                if (lowPriority) LowerPriority(process);

                outThread = new Thread(delegate()
                {
                    ReadLines(process.StandardOutput.BaseStream, outputEncoding, false, onLine, output, sync);
                });
                outThread.IsBackground = true;
                outThread.Start();

                errThread = new Thread(delegate()
                {
                    ReadLines(process.StandardError.BaseStream, outputEncoding, true, onLine, errors, sync);
                });
                errThread.IsBackground = true;
                errThread.Start();

                while (!process.WaitForExit(200))
                {
                    if (token.IsCancellationRequested)
                    {
                        result.Canceled = true;
                        if (killChildren) KillChildren(process);
                        Kill(process);
                        break;
                    }
                    if (timeoutMs > 0 && watch.ElapsedMilliseconds > timeoutMs)
                    {
                        result.TimedOut = true;
                        if (killChildren) KillChildren(process);
                        Kill(process);
                        break;
                    }
                }

                try { process.WaitForExit(); } catch { }
                try { result.ExitCode = process.ExitCode; } catch { result.ExitCode = -1; }
            }
            catch (Exception ex)
            {
                result.ExitCode = -1;
                lock (sync)
                {
                    if (errors.Count >= MaxTailLines) errors.RemoveAt(0);
                    errors.Add(ex.Message);
                }
                if (onLine != null)
                {
                    try { onLine(ex.Message, true); } catch { }
                }
            }
            finally
            {
                if (outThread != null) { try { outThread.Join(4000); } catch { } }
                if (errThread != null) { try { errThread.Join(4000); } catch { } }
                try { process.Dispose(); } catch { }
            }

            result.Duration = watch.Elapsed;
            lock (sync)
            {
                result.Output = string.Join(Environment.NewLine, output.ToArray());
                result.Error = string.Join(Environment.NewLine, errors.ToArray());
            }
            return result;
        }

        private static void ReadLines(Stream stream, Encoding encoding, bool isError, Action<string, bool> onLine,
            List<string> tail, object sync)
        {
            if (encoding != null)
            {
                ReadDecodedLines(stream, encoding, isError, onLine, tail, sync);
                return;
            }
            try
            {
                byte[] buffer = new byte[4096];
                MemoryStream pending = new MemoryStream();
                while (true)
                {
                    int read = stream.Read(buffer, 0, buffer.Length);
                    if (read <= 0) break;
                    for (int i = 0; i < read; i++)
                    {
                        byte value = buffer[i];
                        if (value == (byte)'\n' || value == (byte)'\r')
                        {
                            if (pending.Length > 0)
                            {
                                Emit(pending, isError, onLine, tail, sync);
                                pending.SetLength(0);
                            }
                        }
                        else
                        {
                            pending.WriteByte(value);
                            if (pending.Length >= MaxLineBytes)
                            {
                                Emit(pending, isError, onLine, tail, sync);
                                pending.SetLength(0);
                            }
                        }
                    }
                }
                if (pending.Length > 0) Emit(pending, isError, onLine, tail, sync);
            }
            catch
            {
            }
        }

        /// <summary>
        /// Igual que ReadLines, pero decodificando antes de cortar las líneas: en
        /// UTF-16 los bytes 0x0A y 0x0D forman parte de otros caracteres.
        /// </summary>
        private static void ReadDecodedLines(Stream stream, Encoding encoding, bool isError,
            Action<string, bool> onLine, List<string> tail, object sync)
        {
            try
            {
                using (StreamReader reader = new StreamReader(stream, encoding, false, 4096))
                {
                    char[] buffer = new char[4096];
                    StringBuilder pending = new StringBuilder();
                    while (true)
                    {
                        int read = reader.Read(buffer, 0, buffer.Length);
                        if (read <= 0) break;
                        for (int i = 0; i < read; i++)
                        {
                            char c = buffer[i];
                            if (c == '\n' || c == '\r')
                            {
                                if (pending.Length > 0)
                                {
                                    EmitText(pending.ToString(), isError, onLine, tail, sync);
                                    pending.Length = 0;
                                }
                            }
                            else if (c != '\uFEFF' && c != '\0')
                            {
                                pending.Append(c);
                                if (pending.Length >= MaxLineBytes)
                                {
                                    EmitText(pending.ToString(), isError, onLine, tail, sync);
                                    pending.Length = 0;
                                }
                            }
                        }
                    }
                    if (pending.Length > 0) EmitText(pending.ToString(), isError, onLine, tail, sync);
                }
            }
            catch
            {
            }
        }

        private static void Emit(MemoryStream pending, bool isError, Action<string, bool> onLine,
            List<string> tail, object sync)
        {
            EmitText(Encoding.UTF8.GetString(pending.GetBuffer(), 0, (int)pending.Length), isError, onLine, tail, sync);
        }

        private static void EmitText(string text, bool isError, Action<string, bool> onLine,
            List<string> tail, object sync)
        {
            text = text.TrimEnd();
            if (text.Length > 2000) text = text.Substring(0, 2000) + "...";
            lock (sync)
            {
                if (tail.Count >= MaxTailLines) tail.RemoveAt(0);
                tail.Add(text);
            }
            if (onLine != null)
            {
                try { onLine(text, isError); } catch { }
            }
        }

        /// <summary>
        /// Termina los procesos hijos directos (DISM.exe lanza DismHost.exe), antes
        /// que el padre: si no, quedarían trabajando sin nadie que los espere. Solo
        /// los que empezaron después que el padre, por si se reutilizó un PID.
        /// </summary>
        public static void KillChildren(Process process)
        {
            if (process == null) return;
            int pid;
            DateTime started;
            try
            {
                if (process.HasExited) return;
                pid = process.Id;
                started = process.StartTime;
            }
            catch
            {
                return;
            }
            List<int> children = new List<int>();
            try
            {
                using (System.Management.ManagementObjectSearcher searcher = new System.Management.ManagementObjectSearcher(
                    "SELECT ProcessId FROM Win32_Process WHERE ParentProcessId = " + pid))
                using (System.Management.ManagementObjectCollection found = searcher.Get())
                {
                    foreach (System.Management.ManagementBaseObject item in found)
                    {
                        using (item)
                        {
                            try { children.Add(Convert.ToInt32(item["ProcessId"])); }
                            catch { }
                        }
                    }
                }
            }
            catch
            {
                return;
            }
            foreach (int id in children)
            {
                try
                {
                    using (Process child = Process.GetProcessById(id))
                    {
                        if (child.StartTime < started) continue;
                        child.Kill();
                    }
                }
                catch
                {
                }
            }
        }

        public static void Kill(Process process)
        {
            try
            {
                if (process != null && !process.HasExited) process.Kill();
            }
            catch
            {
            }
            try
            {
                if (process != null) process.WaitForExit(5000);
            }
            catch
            {
            }
        }

        public static int RunHidden(string exe, string arguments, int timeoutMs, out string output, out string error)
        {
            ProcessResult result = Run(exe, arguments, null, timeoutMs, CancellationToken.None);
            output = result.Output;
            error = result.Error;
            return result.ExitCode;
        }
    }

    /// <summary>
    /// Resuelve las herramientas del sistema (cmd.exe, powershell.exe,
    /// msiexec.exe…) a su ruta completa en System32. Si se lanzaran solo por
    /// nombre, Windows buscaría primero en la carpeta de ClamGuard.exe (por
    /// ejemplo, Descargas) y un programa con ese nombre se ejecutaría como
    /// administrador.
    /// </summary>
    public static class SystemTools
    {
        public static string System32
        {
            get { return Environment.GetFolderPath(Environment.SpecialFolder.System); }
        }

        public static string Resolve(string exe)
        {
            if (string.IsNullOrEmpty(exe)) return exe;
            if (exe.IndexOf('\\') >= 0 || exe.IndexOf('/') >= 0 || Path.IsPathRooted(exe)) return exe;
            string name = exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? exe : exe + ".exe";
            if (string.Equals(name, "powershell.exe", StringComparison.OrdinalIgnoreCase))
                return Path.Combine(System32, @"WindowsPowerShell\v1.0\powershell.exe");
            if (string.Equals(name, "explorer.exe", StringComparison.OrdinalIgnoreCase))
                return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
            string candidate = Path.Combine(System32, name);
            if (File.Exists(candidate)) return candidate;
            throw new FileNotFoundException("No se encontró la herramienta del sistema " + name + " en " + System32 + ".");
        }
    }

    /// <summary>
    /// Ejecuta scripts de PowerShell sin escribirlos en disco (-EncodedCommand).
    /// Un script guardado en %TEMP% podía ser sustituido por un programa sin
    /// privilegios entre su escritura y su ejecución como administrador.
    /// </summary>
    public static class PsScript
    {
        /// <summary>
        /// Cita un texto como cadena literal de PowerShell. PowerShell también
        /// trata como comillas simples ‘ ’ ‚ ‛, así que se duplican todas.
        /// </summary>
        public static string Quote(string value)
        {
            StringBuilder sb = new StringBuilder("'");
            foreach (char c in value ?? string.Empty)
            {
                if (c == '\'' || c == '‘' || c == '’' || c == '‚' || c == '‛') sb.Append(c);
                sb.Append(c);
            }
            sb.Append('\'');
            return sb.ToString();
        }

        public static string EncodedArguments(string script)
        {
            // La salida se fuerza a UTF-8 para leer bien rutas con acentos.
            // Sin barras de progreso (ensucian la salida de error) y en UTF-8.
            // Los errores que detienen el script se escriben como texto en la salida
            // de error (si no, PowerShell los envía serializados en CLIXML).
            string full = "$ProgressPreference = 'SilentlyContinue'\r\n[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\r\n" +
                "try {\r\n" + script + "\r\n} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }";
            string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(full));
            // -OutputFormat Text: los errores llegan como texto legible y no en CLIXML.
            return "-NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand " + encoded;
        }

        /// <summary>
        /// Ejecuta el script y devuelve todas las líneas de salida estándar.
        /// Los datos variables deben pasarse en <paramref name="environment"/> y
        /// leerse con $env:NOMBRE, en lugar de incrustarlos en el script.
        /// </summary>
        public static ProcessResult Run(string script, IDictionary<string, string> environment, int timeoutMs,
            CancellationToken token, List<string> allLines)
        {
            object sync = new object();
            ProcessResult result = Proc.RunStreaming("powershell.exe", EncodedArguments(script), null, timeoutMs, token,
                delegate(string line, bool isError)
                {
                    if (!isError && allLines != null)
                    {
                        lock (sync) { allLines.Add(line); }
                    }
                }, environment);
            result.Error = CleanClixml(result.Error);
            return result;
        }

        /// <summary>
        /// Convierte la salida de error serializada de PowerShell (CLIXML) en
        /// texto legible; si no es CLIXML, la devuelve tal cual.
        /// </summary>
        public static string CleanClixml(string error)
        {
            if (string.IsNullOrEmpty(error) || error.IndexOf("#< CLIXML", StringComparison.Ordinal) < 0) return error;
            StringBuilder sb = new StringBuilder();
            System.Text.RegularExpressions.MatchCollection parts = System.Text.RegularExpressions.Regex.Matches(
                error, "<S S=\"Error\">(.*?)</S>", System.Text.RegularExpressions.RegexOptions.Singleline);
            foreach (System.Text.RegularExpressions.Match m in parts)
            {
                string text = m.Groups[1].Value.Replace("_x000D_", string.Empty).Replace("_x000A_", " ")
                    .Replace("&lt;", "<").Replace("&gt;", ">").Replace("&quot;", "\"").Replace("&amp;", "&");
                sb.Append(text);
            }
            string clean = System.Text.RegularExpressions.Regex.Replace(sb.ToString(), "\\s+", " ").Trim();
            // La primera frase basta: el resto es la posición en el script.
            int cut = clean.IndexOf(" En línea:", StringComparison.OrdinalIgnoreCase);
            if (cut < 0) cut = clean.IndexOf(" At line:", StringComparison.OrdinalIgnoreCase);
            if (cut > 0) clean = clean.Substring(0, cut).Trim();
            return clean.Length == 0 ? error : clean;
        }
    }
}
