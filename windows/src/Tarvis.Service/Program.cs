using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Microsoft.Win32;
using Tarvis.Protocol;
using Tarvis.Core;
using Tarvis.Platform;

namespace Tarvis.Service;

internal static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--sharing-ics") return InternetSharing.RunHelper();
        if (args.Length == 1 && args[0] == "--sharing-ics-sta")
        {
            // The console entry thread is MTA. Set the apartment before the
            // worker starts; CoInitializeEx cannot change an existing MTA.
            int result = 1;
            var worker = new Thread(() => result = InternetSharing.RunHelper(singleThreaded: true));
            worker.SetApartmentState(ApartmentState.STA); worker.Start(); worker.Join();
            return result;
        }
        if (args.Length == 2 && args[0] == "--sharing-ics-context") return IcsContextTrace.Run(args[1]);
        if (args.Length == 1 && args[0] is "--installer-policy" or "--installer-policy-rollback")
            return InstallerServicePolicy.Configure(args[0].EndsWith("rollback", StringComparison.Ordinal));
        if (args.Length == 1 && args[0] == "--sharing-cleanup")
        {
            // MSI runs this after StopServices, before removing any executable.
            // An active service may not race journal/ICS restoration.
            if (!PipeClient.IsServiceStopped()) return 1;
            try
            {
                var sharing = new VpnSharingLease(); sharing.RecoverAsync().GetAwaiter().GetResult();
                if (sharing.Snapshot is { } state) sharing.ReleaseAsync(state.LeaseId).GetAwaiter().GetResult();
                SharingGuard.CleanupEmptyAsync().GetAwaiter().GetResult();
                return 0;
            }
            catch { return 1; } // Retain the journal and filters; MSI must not delete recovery tools.
            finally { InternetSharing.DisposeHelper(); }
        }
        if (args.Length != 0) return 2;
        ServiceBase.Run(new TarvisService());
        return 0;
    }
}

internal sealed class TarvisService : ServiceBase
{
    private readonly CancellationTokenSource stopping = new();
    private readonly TransportRuntime runtime = new();
    private readonly UserRuntimePool<TransportRuntime> users = new(() => new(), value => value.UsesMachineNetwork);
    private bool allowInteractiveUsers;
    private Task? worker;
    private NetworkNotificationPump? networkNotifications;
    private SecurityIdentifier? authorized;
    private int stopStarted;
    public TarvisService()
    {
        ServiceName = "Tarvis.Service"; CanStop = true; CanShutdown = true;
        CanHandlePowerEvent = true; CanHandleSessionChangeEvent = true; AutoLog = false;
    }
    protected override void OnStart(string[] args)
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Tarvis");
        string sid = key?.GetValue("AuthorizedUserSid") as string ?? throw new InvalidOperationException("Service user is not configured");
        authorized = new(sid);
        if (!authorized.IsAccountSid()) throw new InvalidOperationException("Service user must be an account SID");
        allowInteractiveUsers = key?.GetValue("AllowInteractiveUsers") is int allow && allow == 1;
        string recoveryUser = key?.GetValue("RuntimeUserSid") as string ?? sid;
        try { if (!new SecurityIdentifier(recoveryUser).IsAccountSid()) recoveryUser = sid; }
        catch (ArgumentException) { recoveryUser = sid; }
        users.Add(recoveryUser, runtime);
        runtime.CleanupProxyRules();
        runtime.RecoverSharing();
        networkNotifications = new(async (sleeping, token) =>
        { foreach (var value in users.All()) await value.NetworkChangedAsync(sleeping, token); });
        NetworkChange.NetworkAddressChanged += OnNetworkChange;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailability;
        worker = RunAsync(stopping.Token);
    }
    protected override void OnStop()
    {
        if (Interlocked.Exchange(ref stopStarted, 1) != 0) return;
        NetworkChange.NetworkAddressChanged -= OnNetworkChange;
        NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailability;
        stopping.Cancel();
        networkNotifications?.DisposeAsync().AsTask().GetAwaiter().GetResult();
        worker?.GetAwaiter().GetResult();
        foreach (var value in users.All()) value.DisposeAsync().AsTask().GetAwaiter().GetResult();
        InternetSharing.DisposeHelper();
    }
    protected override void OnShutdown() => OnStop();
    protected override void OnSessionChange(SessionChangeDescription change)
    {
        if (change.Reason != SessionChangeReason.SessionLogoff) return;
        foreach (string user in users.EndSession(change.SessionId)) _ = StopLoggedOffUserAsync(user);
    }
    private async Task StopLoggedOffUserAsync(string user)
    {
        try
        {
            using var account = users.Enter(user, "disconnect");
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(30));
            await account.Runtime.DisconnectIfAsync(() => !users.HasSessions(user), deadline.Token);
        }
        catch (Exception error) when (error is IOException or InvalidOperationException or OperationCanceledException or UnauthorizedAccessException) { }
    }
    protected override bool OnPowerEvent(PowerBroadcastStatus status)
    {
        if (status == PowerBroadcastStatus.Suspend) networkNotifications?.Notify(true);
        else if (status is PowerBroadcastStatus.ResumeAutomatic or PowerBroadcastStatus.ResumeSuspend) networkNotifications?.Notify(false);
        return true;
    }
    private void OnNetworkChange(object? sender, EventArgs e) => networkNotifications?.Notify();
    private void OnNetworkAvailability(object? sender, NetworkAvailabilityEventArgs e) => networkNotifications?.Notify();
    private NamedPipeServerStream CreatePipe(bool first)
    {
        var acl = new PipeSecurity();
        acl.SetAccessRuleProtection(true, false);
        acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        acl.AddAccessRule(new(authorized!, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        if (allowInteractiveUsers)
            acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(PipeProtocol.PipeName, PipeDirection.InOut, 4, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None), PipeProtocol.MaxFrameBytes, PipeProtocol.MaxFrameBytes, acl);
    }
    private async Task RunAsync(CancellationToken token)
    {
        var listeners = new List<NamedPipeServerStream>();
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        try
        {
            // Первый экземпляр резервирует имя. Затем четыре постоянных слушателя
            // позволяют отключению/опросу прервать длительную диагностику.
            for (int i = 0; i < 4; i++) listeners.Add(CreatePipe(first: i == 0));
            await Task.WhenAll(listeners.Select(async pipe =>
            {
                try { await ListenAsync(pipe, lifetime.Token); }
                catch { lifetime.Cancel(); throw; }
            }));
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch { ExitCode = 1; _ = Task.Run(Stop); }
        finally { foreach (var pipe in listeners) pipe.Dispose(); }
    }
    private async Task ListenAsync(NamedPipeServerStream pipe, CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            await pipe.WaitForConnectionAsync(token);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(15));
            try
            {
                RpcRequest request = await PipeProtocol.ReadAsync<RpcRequest>(pipe, deadline.Token);
                string user = ClientUser(pipe);
                if (!GetNamedPipeClientSessionId(pipe.SafePipeHandle, out uint session) || session > int.MaxValue) throw new UnauthorizedAccessException();
                users.RegisterSession(user, (int)session);
                var runtime = users.ForUser(user);
                RpcResponse result = await RuntimeRequests.DispatchAsync(runtime, request, deadline.Token, token,
                    () => UserSnapshot(user, runtime), () => users.Enter(user, request.Operation), () =>
                    {
                        using var policy = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Tarvis", writable: true)
                            ?? throw new IOException("Missing service policy");
                        policy.SetValue("RuntimeUserSid", user, RegistryValueKind.String);
                    });
                await PipeProtocol.WriteResponseAsync(pipe, result, deadline.Token);
            }
            catch (Exception error) when (error is IOException or ArgumentException or System.Text.Json.JsonException or UnauthorizedAccessException) { }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
            // Read EOF переводит канал в Broken; IsConnected уже false,
            // но Disconnect всё равно обязателен перед новым ожиданием клиента.
            finally { pipe.Disconnect(); }
        }
    }
    private ServiceSnapshot UserSnapshot(string user, TransportRuntime value)
    {
        var snapshot = value.Snapshot();
        return !value.UsesMachineNetwork && users.OtherUserBusy(user) ? snapshot with { State = "other_user_active" } : snapshot;
    }
    private string ClientUser(NamedPipeServerStream pipe)
    {
        WindowsIdentity? identity = null;
        try
        {
            // Capture the client's query-only token, then inspect it as the
            // service. Identification impersonation cannot load dependencies
            // needed by lazy token inspection on some Windows versions.
            pipe.RunAsClient(() => identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query));
            if (identity?.User == null || identity.Groups == null) throw new UnauthorizedAccessException();
            bool network = identity.Groups.Contains(new SecurityIdentifier(WellKnownSidType.NetworkSid, null));
            bool interactive = identity.Groups.Contains(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null));
            if (network || !(authorized != null && identity.User.Equals(authorized) || identity.User.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                allowInteractiveUsers && interactive && identity.User.IsAccountSid())) throw new UnauthorizedAccessException();
            return identity.User.Value;
        }
        finally { identity?.Dispose(); }
    }
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint session);
}
