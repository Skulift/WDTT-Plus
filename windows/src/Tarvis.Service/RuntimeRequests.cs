using Tarvis.Platform;
using Tarvis.Protocol;
using Tarvis.Core;

namespace Tarvis.Service;

internal static class RuntimeRequests
{
    internal static async Task<RpcResponse> DispatchAsync(TransportRuntime runtime, RpcRequest request, CancellationToken deadlineToken,
        CancellationToken token, Func<ServiceSnapshot> snapshot, Func<IDisposable>? enter = null, Action? rememberOwner = null)
    {
        RpcResponse result;
        if (request.Id == Guid.Empty) result = new(PipeProtocol.Version, request.Id, false, "invalid_request_id");
        else if (request.Version != PipeProtocol.Version) result = new(PipeProtocol.Version, request.Id, false, "ipc_version_mismatch");
        else
        {
            try
            {
                using var account = enter?.Invoke();
                if (request.Operation is "connect" or "connect_if_idle" or "connect_if_current" or "resume_trusted" or "check_hashes")
                {
                    rememberOwner?.Invoke();
                }
                ProxyCheck? check = null;
                ProxyAccessDetails? proxy = null;
                CaptchaPrompt? prompt = null;
                VkTurnPrompt? vkTurn = null;
                IReadOnlyList<NetworkCandidate>? networks = null;
                if (request.Captcha != null && request.Operation != "captcha_result") throw new ArgumentException();
                if (request.VkTurn != null && request.Operation != "vk_turn_result") throw new ArgumentException();
                if (request.Resume != null && request.Operation != "resume_trusted") throw new ArgumentException();
                if (request.Sharing != null && request.Operation is not ("sharing_release" or "sharing_forget" or "sharing_retry")) throw new ArgumentException();
                if (request.ExpectedRuntime != null && request.Operation is not ("connect_if_idle" or "connect_if_current" or "disconnect_current" or "proxy_details" or "proxy_firewall_retry" or "sharing_release" or "sharing_forget" or "sharing_retry" or "hotspot_power_prepare" or "hotspot_power_release")) throw new ArgumentException();
                switch (request.Operation)
                {
                    case "connect" when request.Start != null: await runtime.ConnectAsync(request.Start, deadlineToken); break;
                    case "connect_if_idle" when request.Start != null && request.ExpectedRuntime != null:
                        await runtime.ConnectIfIdleAsync(request.Start, request.ExpectedRuntime, deadlineToken); break;
                    case "connect_if_current" when request.Start != null && request.ExpectedRuntime != null:
                        await runtime.ConnectIfCurrentAsync(request.Start, request.ExpectedRuntime, deadlineToken); break;
                    case "resume_trusted" when request.Start != null && request.Resume != null: await runtime.ResumeTrustedAsync(request.Start, request.Resume, deadlineToken); break;
                    case "check_hashes" when request.Start != null: await runtime.CheckHashesAsync(request.Start, deadlineToken); break;
                    case "captcha" when request.Start == null && request.Captcha == null: prompt = runtime.Captcha(); break;
                    case "captcha_result" when request.Start == null && request.Captcha != null: await runtime.CompleteCaptchaAsync(request.Captcha, deadlineToken); break;
                    case "vk_turn" when request.Start == null && request.VkTurn == null: vkTurn = runtime.VkTurn(); break;
                    case "vk_turn_result" when request.Start == null && request.VkTurn != null: await runtime.CompleteVkTurnAsync(request.VkTurn, deadlineToken); break;
                    case "disconnect_current" when request.Start == null && request.ExpectedRuntime != null: await runtime.DisconnectCurrentAsync(request.ExpectedRuntime, deadlineToken); break;
                    case "disconnect" when request.Start == null: await runtime.DisconnectAsync(deadlineToken); break;
                    case "sharing_release" or "sharing_forget" when request.Start == null && request.Sharing != null && request.ExpectedRuntime != null:
                        await runtime.ReleaseSharingAsync(request.Sharing.LeaseId, request.ExpectedRuntime, request.Operation == "sharing_forget", deadlineToken); break;
                    case "sharing_retry" when request.Start == null && request.Sharing != null && request.ExpectedRuntime != null:
                        await runtime.RetrySharingAsync(request.Sharing.LeaseId, request.ExpectedRuntime, deadlineToken); break;
                    case "hotspot_power_prepare" or "hotspot_power_release" when request.Start == null && request.Sharing == null && request.ExpectedRuntime != null:
                        await runtime.HotspotPowerAsync(request.ExpectedRuntime, request.Operation == "hotspot_power_prepare", deadlineToken); break;
                    case "probe" when request.Start == null: check = await runtime.CheckProxyAsync(deadlineToken); break;
                    case "proxy_details" when request.Start == null && request.ExpectedRuntime != null:
                        proxy = await runtime.ProxyDetailsAsync(request.ExpectedRuntime, deadlineToken); break;
                    case "proxy_firewall_retry" when request.Start == null && request.ExpectedRuntime != null:
                        await runtime.RetryProxyFirewallAsync(request.ExpectedRuntime, deadlineToken); break;
                    case "status" when request.Start == null: break;
                    case "networks" when request.Start == null: networks = await runtime.NetworksAsync(deadlineToken); break;
                    default: throw new ArgumentException();
                }
                var state = snapshot();
                result = new(PipeProtocol.Version, request.Id, true, state.State, networks == null ? state : null, check, prompt, proxy, networks, vkTurn);
            }
            catch (OtherWindowsUserActiveException) { result = new(PipeProtocol.Version, request.Id, false, "other_windows_user", snapshot()); }
            catch (RuntimeChangedException) { result = new(PipeProtocol.Version, request.Id, false, "runtime_changed", runtime.Snapshot()); }
            catch (RemoteManagementException) { result = new(PipeProtocol.Version, request.Id, false, "remote_management_active", runtime.Snapshot()); }
            catch (OtherVpnActiveException) { result = new(PipeProtocol.Version, request.Id, false, "other_vpn_active", runtime.Snapshot()); }
            catch (ProxyNetworkUnavailableException) { result = new(PipeProtocol.Version, request.Id, false, "proxy_network_unavailable", runtime.Snapshot()); }
            catch (VpnSharingException error) { result = new(PipeProtocol.Version, request.Id, false, error.Code, runtime.Snapshot()); }
            catch (ProxyFirewallException error) { result = new(PipeProtocol.Version, request.Id, false, error.Code, runtime.Snapshot()); }
            catch (RuntimeBusyException) { result = new(PipeProtocol.Version, request.Id, false, request.Operation == "check_hashes" ? "hash_check_busy" : "runtime_busy", runtime.Snapshot()); }
            catch (HashCheckCooldownException) { result = new(PipeProtocol.Version, request.Id, false, "hash_check_cooldown", runtime.Snapshot()); }
            catch (ArgumentException) { result = new(PipeProtocol.Version, request.Id, false, "invalid_request", runtime.Snapshot()); }
            catch (OperationCanceledException) when (!token.IsCancellationRequested) { result = new(PipeProtocol.Version, request.Id, false, "cancelled", runtime.Snapshot()); }
            catch (Exception error) when (error is IOException or InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or System.TimeoutException)
            { result = new(PipeProtocol.Version, request.Id, false, "operation_failed", runtime.Snapshot()); }
        }
        return result;
    }
}
