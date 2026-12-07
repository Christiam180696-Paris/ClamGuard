using System;
using System.IO;
using System.Threading;

namespace ClamGuard
{
    /// <summary>
    /// Candado entre procesos (interfaz y servicio) basado en un archivo abierto
    /// en exclusiva dentro de la carpeta de datos, a la que solo pueden acceder
    /// SYSTEM y Administradores.
    ///
    /// Sustituye a los mutex «Global\...»: cualquier programa sin privilegios
    /// podía crear y retener esos mutex para bloquear la cuarentena, el estado o
    /// la actualización de firmas.
    /// </summary>
    public sealed class DataLock : IDisposable
    {
        private FileStream _stream;

        private DataLock(FileStream stream)
        {
            _stream = stream;
        }

        /// <summary>
        /// Intenta obtener el candado durante el tiempo indicado. Devuelve null
        /// si no lo consigue.
        /// </summary>
        public static DataLock Acquire(string name, TimeSpan timeout)
        {
            string path = Path.Combine(AppPaths.LocksDir, name + ".lock");
            DateTime deadline = DateTime.UtcNow + timeout;
            int delay = 20;
            while (true)
            {
                try
                {
                    Directory.CreateDirectory(AppPaths.LocksDir);
                    FileStream stream = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None,
                        1, FileOptions.None);
                    return new DataLock(stream);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
                if (DateTime.UtcNow >= deadline) return null;
                Thread.Sleep(delay);
                if (delay < 250) delay *= 2;
            }
        }

        public void Dispose()
        {
            FileStream stream = Interlocked.Exchange(ref _stream, null);
            if (stream != null)
            {
                try { stream.Dispose(); } catch { }
            }
        }
    }
}
