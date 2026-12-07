using System.Reflection;
using System.Runtime.InteropServices;

[assembly: AssemblyTitle("ClamGuard")]
[assembly: AssemblyDescription("Interfaz y protección residente para el motor antivirus ClamAV")]
[assembly: AssemblyConfiguration("")]
[assembly: AssemblyCompany("ClamGuard")]
[assembly: AssemblyProduct("ClamGuard")]
[assembly: AssemblyCopyright("ClamGuard. Software libre sin garantías.")]
[assembly: AssemblyTrademark("")]
[assembly: AssemblyCulture("")]
[assembly: ComVisible(false)]
// Las DLL nativas (P/Invoke) solo se buscan en System32.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
// La versión sale de AppPaths.ProductVersion: así no hay que cambiarla en varios sitios.
[assembly: AssemblyVersion(ClamGuard.AppPaths.ProductVersion + ".0")]
[assembly: AssemblyFileVersion(ClamGuard.AppPaths.ProductVersion + ".0")]
