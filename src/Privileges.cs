using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace ClamGuard
{
    /// <summary>
    /// Activa privilegios del token del proceso (los administradores y SYSTEM
    /// los tienen, pero desactivados por defecto).
    /// </summary>
    public static class Privileges
    {
        private const uint TOKEN_ADJUST_PRIVILEGES = 0x20;
        private const uint TOKEN_QUERY = 0x8;
        private const uint SE_PRIVILEGE_ENABLED = 0x2;

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID { public uint Low; public int High; }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public uint Count;
            public LUID Luid;
            public uint Attributes;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES state,
            uint length, IntPtr previous, IntPtr returnLength);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        /// <summary>
        /// Activa los privilegios indicados. Devuelve false si alguno no está
        /// disponible para el proceso.
        /// </summary>
        public static bool Enable(params string[] names)
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token)) return false;
            bool all = true;
            try
            {
                for (int i = 0; i < names.Length; i++)
                {
                    LUID luid;
                    if (!LookupPrivilegeValueW(null, names[i], out luid)) { all = false; continue; }
                    TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                    tp.Count = 1;
                    tp.Luid = luid;
                    tp.Attributes = SE_PRIVILEGE_ENABLED;
                    if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) { all = false; continue; }
                    // ERROR_NOT_ALL_ASSIGNED: el token no tiene ese privilegio.
                    if (Marshal.GetLastWin32Error() == 1300) all = false;
                }
            }
            finally
            {
                CloseHandle(token);
            }
            return all;
        }
    }
}
