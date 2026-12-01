namespace GeniaFirewall.Intelligence;

/// <summary>Counts observed rows for one process identity within the current filtered
/// snapshot. No traffic volumes, route decisions, or authenticated identity claims.</summary>
public sealed record ProcessInsightSummary(
    int Pid, string ProcessName, string ExecutablePath,
    int Total, int ExternalTcp, int Loopback, int LanTcp, int Listeners,
    int UdpSockets, int Unknown, int PairedRows, string PeerNames);

public static class ProcessInsightOverview
{
    public static IReadOnlyList<ProcessInsightSummary> Build(
        IReadOnlyList<NetworkObservation> visibleRows,
        IReadOnlyDictionary<NetworkObservation, NetworkObservation> peers)
    {
        ArgumentNullException.ThrowIfNull(visibleRows);
        ArgumentNullException.ThrowIfNull(peers);
        return visibleRows
            .GroupBy(row => (row.Pid, row.ProcessName, row.ExecutablePath))
            .Select(group =>
            {
                var rows = group.ToArray();
                var paired = rows.Where(peers.ContainsKey).Select(row => peers[row]).ToArray();
                var names = paired.Select(peer => $"{peer.ProcessName} (PID {peer.Pid})")
                    .Distinct(StringComparer.Ordinal)
                    .OrderBy(name => name, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(name => name, StringComparer.Ordinal).ToArray();
                var peerDisplay = names.Length == 0 ? "—" : string.Join(", ", names.Take(5)) +
                    (names.Length > 5 ? $" (+{names.Length - 5})" : "");
                return new ProcessInsightSummary(group.Key.Pid, group.Key.ProcessName,
                    group.Key.ExecutablePath, rows.Length,
                    rows.Count(row => row.Scope == ObservationScope.ExternalCandidate),
                    rows.Count(row => row.Scope == ObservationScope.Loopback),
                    rows.Count(row => row.Scope == ObservationScope.PrivateOrLan),
                    rows.Count(row => row.Scope == ObservationScope.Listener),
                    rows.Count(row => row.Scope == ObservationScope.LocalUdpSocket),
                    rows.Count(row => row.Scope == ObservationScope.Unknown),
                    paired.Length, peerDisplay);
            })
            .OrderByDescending(group => group.Total)
            .ThenBy(group => group.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(group => group.Pid)
            .ThenBy(group => group.ExecutablePath, StringComparer.Ordinal)
            .ToArray();
    }
}
