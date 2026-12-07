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
    public static class GuiChannel
    {
        private static string PipeName
        {
            get
            {
                int session = 0;
                try { session = System.Diagnostics.Process.GetCurrentProcess().SessionId; } catch { }
                return "ClamGuardGui-" + session.ToString(CultureInfo.InvariantCulture);
            }
        }

        /// <summary>Orden para que la ventana abierta se muestre (no es una ruta válida).</summary>
        public const string ShowCommand = "\u0001show";

        public static bool Send(string path)
        {
            try
            {
                using (NamedPipeClientStream client = new NamedPipeClientStream(".", PipeName, PipeDirection.Out))
                {
                    client.Connect(3000);
                    // Cualquier programa podría crear un canal con este nombre antes
                    // que ClamGuard: se comprueba que el servidor es ClamGuard.
                    if (!IsGenuineServer(client)) return false;
                    // Quien abre ClamGuard tiene el primer plano: se lo cede a la
                    // ventana abierta para que pueda ponerse delante.
                    if (path == ShowCommand) AllowSetForegroundWindow(-1);
                    byte[] data = Encoding.UTF8.GetBytes(path ?? string.Empty);
                    client.Write(data, 0, data.Length);
                    client.Flush();
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool AllowSetForegroundWindow(int processId);

        [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out int processId);

        private static bool IsGenuineServer(NamedPipeClientStream client)
        {
            try
            {
                int pid;
                if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out pid)) return false;
                using (System.Diagnostics.Process p = System.Diagnostics.Process.GetProcessById(pid))
                {
                    string image = p.MainModule.FileName;
                    return Deployment.SamePath(image, AppPaths.ExePath) || Deployment.SamePath(image, Deployment.InstalledExe);
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Inicia el servidor en segundo plano. Solo Administradores y SYSTEM
        /// pueden conectarse (ClamGuard siempre se ejecuta elevado).
        /// </summary>
        public static void StartServer(Action<string> onPath, Action onShow, CancellationToken token)
        {
            Thread thread = new Thread(delegate()
            {
                while (!token.IsCancellationRequested)
                {
                    try
                    {
                        PipeSecurity security = new PipeSecurity();
                        security.AddAccessRule(new PipeAccessRule(
                            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                            PipeAccessRights.ReadWrite, AccessControlType.Allow));
                        security.AddAccessRule(new PipeAccessRule(
                            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                            PipeAccessRights.FullControl, AccessControlType.Allow));
                        using (NamedPipeServerStream server = new NamedPipeServerStream(PipeName, PipeDirection.In, 1,
                            PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, security))
                        {
                            IAsyncResult ar = server.BeginWaitForConnection(null, null);
                            WaitHandle.WaitAny(new WaitHandle[] { ar.AsyncWaitHandle, token.WaitHandle });
                            if (token.IsCancellationRequested) return;
                            server.EndWaitForConnection(ar);
                            MemoryStream ms = new MemoryStream();
                            byte[] buffer = new byte[4096];
                            int read;
                            while ((read = server.Read(buffer, 0, buffer.Length)) > 0 && ms.Length < 65536)
                                ms.Write(buffer, 0, read);
                            string text = Encoding.UTF8.GetString(ms.ToArray());
                            if (text == ShowCommand)
                            {
                                if (onShow != null) onShow();
                                continue;
                            }
                            string path = text.Trim();
                            if (path.Length > 0 && (File.Exists(path) || Directory.Exists(path)) && onPath != null)
                                onPath(path);
                        }
                    }
                    catch (Exception ex)
                    {
                        AppLog.Warn("Canal de la interfaz: " + ex.Message);
                        if (token.WaitHandle.WaitOne(2000)) return;
                    }
                }
            });
            thread.IsBackground = true;
            thread.Name = "ClamGuard GUI channel";
            thread.Start();
        }
    }
}
