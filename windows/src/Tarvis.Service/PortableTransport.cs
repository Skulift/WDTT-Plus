using Tarvis.Core;
using Tarvis.Protocol;

namespace Tarvis.Service;

// The GUI owns one runtime for the lifetime of the portable process. There is
// no pipe, service registration or cross-user access in this mode.
public sealed class PortableTransport : IAsyncDisposable
{
    private readonly TransportRuntime runtime = new();
    private readonly NetworkNotificationPump notifications;

    public PortableTransport() => notifications = new(runtime.NetworkChangedAsync);

    public async Task<RpcResponse> CallAsync(RpcRequest request, CancellationToken token)
    {
        if (request.Start is { } start &&
            (VpnSharingPolicy.Enabled(start) || (start.Mode != "vpn" && ProxyNetworking.IncludesLan(start.Options.ProxyAccess))))
            return new(PipeProtocol.Version, request.Id, false, "invalid_request", runtime.Snapshot());

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(15));
        return await RuntimeRequests.DispatchAsync(runtime, request, deadline.Token, token, runtime.Snapshot);
    }

    public async ValueTask DisposeAsync()
    {
        try { await notifications.DisposeAsync(); }
        finally { await runtime.DisposeAsync(); }
    }
}
