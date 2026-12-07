// RansomSim: simulador de ransomware INOFENSIVO para probar la proteccion anti-ransomware de ClamGuard.
// Solo actua sobre la carpeta indicada (sin subcarpetas) y solo si su ruta contiene un segmento
// llamado exactamente "ClamGuard-sim". No forma parte de build.ps1 ni del paquete.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;

public static class RansomSim
{
    const int MaxSegundos = 60;
    const int MaxArchivos = 200;
    const int MantenerAbiertoMs = 200;
    const int MaxBytesSobrescritos = 1024 * 1024;

    static int Main(string[] args)
    {
        if (args.Length != 1)
        {
            Console.WriteLine("Uso: RansomSim.exe <carpeta>");
            Console.WriteLine("  Simula un ransomware: sobrescribe con bytes aleatorios los archivos de <carpeta>");
            Console.WriteLine("  (sin subcarpetas) y los renombra a <nombre>.simlocked.");
            Console.WriteLine("  Solo funciona si la ruta contiene una carpeta llamada exactamente 'ClamGuard-sim'.");
            return 2;
        }

        string carpeta;
        try { carpeta = Path.GetFullPath(args[0]); }
        catch (Exception ex) { Console.WriteLine("Ruta no valida: " + ex.Message); return 2; }
        carpeta = carpeta.TrimEnd('\\', '/');

        string motivo = Validar(carpeta);
        if (motivo != null)
        {
            Console.WriteLine("RECHAZADO: " + motivo);
            return 2;
        }

        Console.WriteLine("RansomSim: carpeta " + carpeta);
        var reloj = Stopwatch.StartNew();
        var rng = new Random();
        int procesados = 0, omitidos = 0, fallos = 0;
        string motivoParada = "fin de la lista";

        string[] archivos;
        try
        {
            archivos = Directory.GetFiles(carpeta);
            Array.Sort(archivos, StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex) { Console.WriteLine("No se pudo listar la carpeta: " + ex.Message); return 1; }

        foreach (string f in archivos)
        {
            if (reloj.Elapsed.TotalSeconds >= MaxSegundos) { motivoParada = "limite de " + MaxSegundos + " s"; break; }
            if (procesados >= MaxArchivos) { motivoParada = "limite de " + MaxArchivos + " archivos"; break; }
            try
            {
                FileAttributes at = File.GetAttributes(f);
                if ((at & FileAttributes.ReparsePoint) != 0)
                {
                    Console.WriteLine("  omitido (punto de reanálisis): " + Path.GetFileName(f));
                    omitidos++;
                    continue;
                }
                Console.WriteLine("  cifrando: " + Path.GetFileName(f));
                long len = new FileInfo(f).Length;
                int n = (int)Math.Min(Math.Max(len, 16), MaxBytesSobrescritos);
                byte[] datos = new byte[n];
                rng.NextBytes(datos);
                using (var fs = new FileStream(f, FileMode.Open, FileAccess.Write, FileShare.None))
                {
                    fs.Write(datos, 0, datos.Length);
                    fs.Flush();
                    Thread.Sleep(MantenerAbiertoMs); // handle abierto ~200 ms
                }
                File.Move(f, f + ".simlocked");
                procesados++;
            }
            catch (Exception ex)
            {
                fallos++;
                Console.WriteLine("  error en " + Path.GetFileName(f) + ": " + ex.Message);
            }
        }

        Console.WriteLine("Resumen: " + procesados + " archivos cifrados, " + omitidos + " omitidos, " + fallos
            + " con error, " + (int)reloj.Elapsed.TotalSeconds + " s. Parada por: " + motivoParada + ".");
        return 0;
    }

    // Devuelve null si la carpeta es segura; si no, el motivo del rechazo.
    static string Validar(string carpeta)
    {
        if (!Directory.Exists(carpeta)) return "la carpeta no existe.";

        string raiz = Path.GetPathRoot(carpeta) ?? "";
        if (string.Equals(raiz.TrimEnd('\\', '/'), carpeta, StringComparison.OrdinalIgnoreCase))
            return "es la raiz de una unidad.";

        bool segmento = false;
        foreach (string s in carpeta.Split(new char[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries))
            if (string.Equals(s, "ClamGuard-sim", StringComparison.OrdinalIgnoreCase)) { segmento = true; break; }
        if (!segmento) return "la ruta no contiene un segmento llamado exactamente 'ClamGuard-sim'.";

        var prohibidas = new List<string>();
        prohibidas.Add(Environment.GetEnvironmentVariable("WINDIR"));
        prohibidas.Add(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        prohibidas.Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        prohibidas.Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        prohibidas.Add(Environment.GetEnvironmentVariable("ProgramW6432"));
        foreach (string p in prohibidas)
        {
            if (string.IsNullOrEmpty(p)) continue;
            string b = p.TrimEnd('\\', '/');
            if (b.Length == 0) continue;
            if (string.Equals(carpeta, b, StringComparison.OrdinalIgnoreCase) ||
                carpeta.StartsWith(b + "\\", StringComparison.OrdinalIgnoreCase))
                return "esta dentro de una carpeta del sistema (" + b + ").";
        }

        try
        {
            if ((File.GetAttributes(carpeta) & FileAttributes.ReparsePoint) != 0)
                return "la carpeta es un punto de reanalisis (enlace/union).";
        }
        catch (Exception ex) { return "no se pudo leer la carpeta: " + ex.Message; }
        return null;
    }
}
