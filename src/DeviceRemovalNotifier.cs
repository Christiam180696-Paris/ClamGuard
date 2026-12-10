using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32.SafeHandles;

namespace ClamGuard
{
    /// <summary>
    /// Avisos de expulsión de una unidad USB vigilada. <see cref="QueryRemove"/> se
    /// atiende de forma síncrona: al volver, la unidad ya no debe tener vigilantes
    /// abiertos, para que Windows pueda expulsarla.
    /// </summary>
    public interface IDeviceRemovalNotifier
    {
        /// <summary>Empieza a recibir avisos de la unidad (E:\). Devuelve false si no se pudo.</summary>
        bool Track(string root);
        /// <summary>Deja de recibir avisos de la unidad y cierra lo que tuviera abierto.</summary>
        void Untrack(string root);
        /// <summary>Windows pide expulsar la unidad (expulsión segura).</summary>
        event Action<string> QueryRemove;
        /// <summary>La expulsión no se completó: la unidad sigue conectada.</summary>
        event Action<string> QueryRemoveFailed;
        /// <summary>La unidad se expulsó o se retiró.</summary>
        event Action<string> RemoveComplete;
    }

    /// <summary>
    /// Implementación real: una ventana solo de mensajes (HWND_MESSAGE) con su
    /// propio hilo y bucle de mensajes recibe WM_DEVICECHANGE de un identificador
    /// abierto en la raíz de cada unidad (RegisterDeviceNotification con
    /// DBT_DEVTYP_HANDLE). Funciona también desde el servicio (sesión 0): los
    /// avisos por identificador se envían a la ventana registrada, no se difunden.
    /// Un fallo aquí se anota una vez y nunca detiene el servicio.
    /// </summary>
    public sealed class DeviceRemovalNotifier : IDeviceRemovalNotifier, IDisposable
    {
        private const int WM_DEVICECHANGE = 0x0219;
        private const int WM_APP_STOP = 0x8000 + 0x51;
        private const int DBT_DEVICEQUERYREMOVE = 0x8001;
        private const int DBT_DEVICEQUERYREMOVEFAILED = 0x8002;
        private const int DBT_DEVICEREMOVEPENDING = 0x8003;
        private const int DBT_DEVICEREMOVECOMPLETE = 0x8004;
        private const int DBT_DEVTYP_HANDLE = 6;
        private const int DEVICE_NOTIFY_WINDOW_HANDLE = 0;
        private const uint FILE_SHARE_ALL = 0x1 | 0x2 | 0x4;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;

        private readonly object _sync = new object();
        private readonly Dictionary<string, Registration> _byRoot =
            new Dictionary<string, Registration>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _warned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly ManualResetEvent _ready = new ManualResetEvent(false);
        private Thread _thread;
        private MessageWindow _window;
        private volatile bool _running;
        private bool _startWarned;

        public event Action<string> QueryRemove;
        public event Action<string> QueryRemoveFailed;
        public event Action<string> RemoveComplete;

        /// <summary>La ventana de avisos está creada y su bucle de mensajes en marcha.</summary>
        public bool IsRunning { get { return _running; } }

        public void Start()
        {
            if (_thread != null) return;
            _ready.Reset();
            _thread = new Thread(Run);
            _thread.IsBackground = true;
            _thread.Name = "ClamGuard USB removal";
            _thread.SetApartmentState(ApartmentState.STA);
            _thread.Start();
            _ready.WaitOne(TimeSpan.FromSeconds(5));
        }

        private void Run()
        {
            try
            {
                MessageWindow window = new MessageWindow(this);
                CreateParams cp = new CreateParams();
                cp.Caption = "ClamGuard USB removal";
                cp.Parent = new IntPtr(-3); // HWND_MESSAGE
                window.CreateHandle(cp);
                _window = window;
                _running = true;
                _ready.Set();
                Application.Run();
            }
            catch (Exception ex)
            {
                WarnStartOnce(ex.Message);
            }
            finally
            {
                _running = false;
                _window = null;
                _ready.Set();
            }
        }

        private void WarnStartOnce(string message)
        {
            if (_startWarned) return;
            _startWarned = true;
            AppLog.Warn("Avisos de expulsión de USB no disponibles: " + message);
        }

        public bool Track(string root)
        {
            string r = RemovableDriveWatcher.DriveRoot(root);
            MessageWindow window = _window;
            if (r == null || window == null || !_running) return false;
            lock (_sync)
            {
                Registration existing;
                if (_byRoot.TryGetValue(r, out existing) && existing.File != null) return true;
            }

            SafeFileHandle file = null;
            IntPtr notify = IntPtr.Zero;
            try
            {
                file = CreateFileW(r, 0, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
                if (file.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    file.Dispose();
                    WarnRootOnce(r, "no se pudo abrir (" + error + ")");
                    return false;
                }
                DEV_BROADCAST_HANDLE filter = new DEV_BROADCAST_HANDLE();
                filter.dbch_size = Marshal.SizeOf(typeof(DEV_BROADCAST_HANDLE));
                filter.dbch_devicetype = DBT_DEVTYP_HANDLE;
                filter.dbch_handle = file.DangerousGetHandle();
                IntPtr buffer = Marshal.AllocHGlobal(filter.dbch_size);
                try
                {
                    Marshal.StructureToPtr(filter, buffer, false);
                    notify = RegisterDeviceNotificationW(window.Handle, buffer, DEVICE_NOTIFY_WINDOW_HANDLE);
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
                if (notify == IntPtr.Zero)
                {
                    int error = Marshal.GetLastWin32Error();
                    file.Dispose();
                    WarnRootOnce(r, "no se pudo registrar (" + error + ")");
                    return false;
                }

                Registration old = null;
                Registration reg = new Registration();
                reg.Root = r;
                reg.File = file;
                reg.Notify = notify;
                lock (_sync)
                {
                    _byRoot.TryGetValue(r, out old);
                    _byRoot[r] = reg;
                    _warned.Remove(r);
                }
                Release(old);
                return true;
            }
            catch (Exception ex)
            {
                if (notify != IntPtr.Zero) UnregisterDeviceNotification(notify);
                if (file != null) file.Dispose();
                WarnRootOnce(r, ex.Message);
                return false;
            }
        }

        private void WarnRootOnce(string root, string message)
        {
            bool first;
            lock (_sync) { first = _warned.Add(root); }
            if (first) AppLog.Warn("Avisos de expulsión de " + root + ": " + message);
        }

        public void Untrack(string root)
        {
            string r = RemovableDriveWatcher.DriveRoot(root);
            if (r == null) return;
            Registration reg;
            lock (_sync)
            {
                if (!_byRoot.TryGetValue(r, out reg)) return;
                _byRoot.Remove(r);
            }
            Release(reg);
        }

        private static void Release(Registration reg)
        {
            if (reg == null) return;
            try
            {
                if (reg.Notify != IntPtr.Zero) UnregisterDeviceNotification(reg.Notify);
            }
            catch
            {
            }
            reg.Notify = IntPtr.Zero;
            CloseFile(reg);
        }

        private static void CloseFile(Registration reg)
        {
            SafeFileHandle file = reg.File;
            reg.File = null;
            try
            {
                if (file != null) file.Dispose();
            }
            catch
            {
            }
        }

        /// <summary>Se ejecuta en el hilo de la ventana.</summary>
        private void OnDeviceChange(int eventType, IntPtr notify)
        {
            Registration reg = null;
            lock (_sync)
            {
                foreach (Registration r in _byRoot.Values)
                {
                    if (r.Notify == notify) { reg = r; break; }
                }
            }
            if (reg == null) return;

            switch (eventType)
            {
                case DBT_DEVICEQUERYREMOVE:
                    // Primero se sueltan los vigilantes de la unidad y después el
                    // identificador propio; al responder, no queda nada abierto.
                    Raise(QueryRemove, reg.Root);
                    lock (_sync) { CloseFile(reg); }
                    break;
                case DBT_DEVICEQUERYREMOVEFAILED:
                    lock (_sync)
                    {
                        Registration current;
                        if (_byRoot.TryGetValue(reg.Root, out current) && current == reg) _byRoot.Remove(reg.Root);
                    }
                    Release(reg);
                    // Quien escucha vuelve a llamar a Track y se abre un identificador nuevo.
                    Raise(QueryRemoveFailed, reg.Root);
                    break;
                case DBT_DEVICEREMOVEPENDING:
                case DBT_DEVICEREMOVECOMPLETE:
                    lock (_sync)
                    {
                        Registration current;
                        if (_byRoot.TryGetValue(reg.Root, out current) && current == reg) _byRoot.Remove(reg.Root);
                    }
                    Release(reg);
                    Raise(RemoveComplete, reg.Root);
                    break;
            }
        }

        private static void Raise(Action<string> handler, string root)
        {
            if (handler == null) return;
            try
            {
                handler(root);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Avisos de expulsión de " + root + ": " + ex.Message);
            }
        }

        public void Dispose()
        {
            List<Registration> all;
            lock (_sync)
            {
                all = new List<Registration>(_byRoot.Values);
                _byRoot.Clear();
            }
            for (int i = 0; i < all.Count; i++) Release(all[i]);

            MessageWindow window = _window;
            Thread thread = _thread;
            if (window != null)
            {
                try { PostMessageW(window.Handle, WM_APP_STOP, IntPtr.Zero, IntPtr.Zero); } catch { }
            }
            if (thread != null)
            {
                try { thread.Join(TimeSpan.FromSeconds(3)); } catch { }
            }
            _thread = null;
        }

        private sealed class Registration
        {
            public string Root;
            public SafeFileHandle File;
            public IntPtr Notify;
        }

        private sealed class MessageWindow : NativeWindow
        {
            private readonly DeviceRemovalNotifier _owner;

            public MessageWindow(DeviceRemovalNotifier owner)
            {
                _owner = owner;
            }

            protected override void WndProc(ref Message m)
            {
                // Ninguna excepción sale de aquí: en el servicio, WinForms mostraría
                // un diálogo que nadie puede cerrar.
                try
                {
                    if (m.Msg == WM_DEVICECHANGE)
                    {
                        int eventType = unchecked((int)m.WParam.ToInt64());
                        if (m.LParam != IntPtr.Zero && Marshal.ReadInt32(m.LParam, 4) == DBT_DEVTYP_HANDLE)
                        {
                            DEV_BROADCAST_HANDLE data = (DEV_BROADCAST_HANDLE)Marshal.PtrToStructure(
                                m.LParam, typeof(DEV_BROADCAST_HANDLE));
                            _owner.OnDeviceChange(eventType, data.dbch_hdevnotify);
                        }
                        m.Result = new IntPtr(1); // TRUE: se permite la expulsión.
                        return;
                    }
                    if (m.Msg == WM_APP_STOP)
                    {
                        DestroyHandle();
                        Application.ExitThread();
                        return;
                    }
                }
                catch (Exception ex)
                {
                    try { AppLog.Warn("Avisos de expulsión de USB: " + ex.Message); } catch { }
                    if (m.Msg == WM_DEVICECHANGE)
                    {
                        m.Result = new IntPtr(1);
                        return;
                    }
                }
                try { base.WndProc(ref m); } catch { }
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DEV_BROADCAST_HANDLE
        {
            public int dbch_size;
            public int dbch_devicetype;
            public int dbch_reserved;
            public IntPtr dbch_handle;
            public IntPtr dbch_hdevnotify;
            public Guid dbch_eventguid;
            public int dbch_nameoffset;
            public byte dbch_data0;
            public byte dbch_data1;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr RegisterDeviceNotificationW(IntPtr recipient, IntPtr filter, int flags);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool UnregisterDeviceNotification(IntPtr handle);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool PostMessageW(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam);
    }
}
