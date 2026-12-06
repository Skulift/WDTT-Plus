using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.Windows.AppLifecycle;
using Tarvis.Core;
using Tarvis.Platform;
using Tarvis.Service;
using System.Security.Principal;

namespace Tarvis.App;

internal static class Program
{
    [STAThread]
    public static void Main()
    {
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception error) FailureLog.Record(error, FailureArea.Runtime);
        };
        string[] arguments = Environment.GetCommandLineArgs().Skip(1).ToArray();
        bool portable = arguments is ["--portable", _];
        if (portable)
        {
            TarvisUserData.UsePortableRoot(arguments[1]);
            Directory.CreateDirectory(TarvisUserData.Root);
        }

        ApplicationIdentity.Initialize(portable);
        WinRT.ComWrappersSupport.InitializeComWrappers();
        using var user = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        string sid = user.User?.Value ?? throw new InvalidOperationException("Windows user is unavailable");
        var instance = AppInstance.FindOrRegisterForKey((portable ? "Tarvis.Portable.v1." : "Tarvis.App.v1.") + sid);
        if (!instance.IsCurrent)
        {
            if (Environment.GetCommandLineArgs().Skip(1).SequenceEqual(["--startup"])) return;
            WindowAttention.AllowRedirect(instance.ProcessId);
            instance.RedirectActivationToAsync(AppInstance.GetCurrent().GetActivatedEventArgs()).AsTask().GetAwaiter().GetResult();
            return;
        }
        PortableTransport? runtime = portable ? new() : null;
        if (runtime != null) PipeClient.SetPortableTransport(runtime.CallAsync);
        try
        {
            Application.Start(initialization =>
            {
                var context = new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread());
                SynchronizationContext.SetSynchronizationContext(context);
                _ = new DesktopApp(instance);
            });
        }
        finally
        {
            if (runtime != null) Task.Run(async () => await runtime.DisposeAsync()).GetAwaiter().GetResult();
        }
    }
}

internal static class ApplicationIdentity
{
    internal const string Id = "Ivan45.Tarvis";
    internal static void Initialize(bool portable) => _ = SetCurrentProcessExplicitAppUserModelID(portable ? Id + ".Portable" : Id);
    [System.Runtime.InteropServices.DllImport("shell32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int SetCurrentProcessExplicitAppUserModelID(string id);
}

public sealed partial class DesktopApp : Application
{
    private MainWindow? window;
    private readonly AppInstance instance;
    public DesktopApp(AppInstance instance)
    {
        this.instance = instance;
        UnhandledException += (_, args) => FailureLog.Record(args.Exception, FailureArea.Interface);
        InitializeComponent();
        instance.Activated += (_, args) => window?.DispatcherQueue.TryEnqueue(() => window.AcceptActivation(args));
    }
    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        bool startup = Environment.GetCommandLineArgs().Skip(1).SequenceEqual(["--startup"]);
        window = new MainWindow(startup);
        if (startup) window.StartInBackground();
        else
        {
            window.Activate();
            window.AcceptActivation(instance.GetActivatedEventArgs());
        }
    }
}
