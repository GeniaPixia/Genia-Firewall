using GeniaFirewall.Intelligence;

var cases = new (string Address, ObservationScope Expected)[]
{
    ("1.1.1.1", ObservationScope.ExternalCandidate),
    ("8.8.8.8", ObservationScope.ExternalCandidate),
    ("10.0.1.1", ObservationScope.PrivateOrLan),
    ("192.168.1.23", ObservationScope.PrivateOrLan),
    ("172.31.255.254", ObservationScope.PrivateOrLan),
    ("100.64.12.1", ObservationScope.PrivateOrLan),
    ("169.254.1.2", ObservationScope.PrivateOrLan),
    ("127.0.0.1", ObservationScope.Loopback),
    ("192.0.2.20", ObservationScope.Unknown),
    ("198.51.100.42", ObservationScope.Unknown),
    ("203.0.113.7", ObservationScope.Unknown),
    ("198.18.0.1", ObservationScope.Unknown),
    ("224.0.0.1", ObservationScope.Unknown),
    ("::1", ObservationScope.Loopback),
    ("fe80::1", ObservationScope.PrivateOrLan),
    ("fd00::1234", ObservationScope.PrivateOrLan),
    ("2001:db8::1", ObservationScope.Unknown),
    ("2606:4700:4700::1111", ObservationScope.ExternalCandidate),
    ("::ffff:10.0.0.1", ObservationScope.PrivateOrLan),
    ("not-an-address", ObservationScope.Unknown)
};
foreach (var (address, expected) in cases)
{
    var actual = EndpointScope.ClassifyTcpRemote(address);
    if (actual != expected)
        throw new InvalidOperationException(
            $"SCOPE_TEST_FAIL {address}: expected={expected}; actual={actual}");
}
if (EndpointScope.ClassifyTcpRemote(null) != ObservationScope.Unknown)
    throw new InvalidOperationException("Null address was not rejected.");
Console.WriteLine($"GENIAFIREWALL_INTELLIGENCE_SCOPE_TESTS=PASS_{cases.Length + 1}");
Console.WriteLine("NO_FIREWALL_WRITES_OR_EXTERNAL_CONNECTIONS=TRUE");

if (OperatingSystem.IsWindows())
{
    // This is an actual, on-demand owner-table query on the Windows CI runner.
    // It never sends packets or alters system firewall policy.
    var snapshot = new NetworkInsightCollector().Collect();
    if (snapshot.Connections.Count > 2000 || snapshot.Connections.Any(r =>
        r.Pid <= 0 || string.IsNullOrWhiteSpace(r.Protocol) ||
        r.Scope == ObservationScope.LocalUdpSocket && r.RemoteEndpoint != "—"))
        throw new InvalidOperationException("Invalid or unbounded owner-table snapshot.");
    Console.WriteLine($"NATIVE_SNAPSHOT_READONLY=PASS rows={snapshot.Connections.Count} complete={snapshot.Complete} issues={snapshot.Issues.Count}");
}

var synthetic = new[]
{
    new NetworkObservation(100, "chrome.exe", @"C:\Browser\chrome.exe", "TCP",
        "127.0.0.1:4242", "127.0.0.1:2080", "ESTABLISHED", ObservationScope.Loopback),
    new NetworkObservation(200, "sing-box.exe", @"C:\GeniaProxy\sing-box.exe", "TCP",
        "127.0.0.1:2080", "—", "LISTEN", ObservationScope.Listener),
    new NetworkObservation(300, "example.exe", "", "UDP6",
        "[::]:1900", "—", "SOCKET", ObservationScope.LocalUdpSocket),
    new NetworkObservation(400, "other.exe", "", "TCP",
        "192.168.1.11:2000", "8.8.8.8:443", "ESTABLISHED", ObservationScope.ExternalCandidate),
    new NetworkObservation(500, "lan.exe", "", "TCP",
        "192.168.1.11:2000", "192.168.1.2:445", "ESTABLISHED", ObservationScope.PrivateOrLan)
};
var filterCases = new (InsightViewFilter Filter, string? Query, int Expected)[]
{
    (InsightViewFilter.All, null, 5),
    (InsightViewFilter.ExternalTcp, "", 1),
    (InsightViewFilter.Loopback, null, 1),
    (InsightViewFilter.LanTcp, null, 1),
    (InsightViewFilter.Listeners, null, 1),
    (InsightViewFilter.UdpSockets, null, 1),
    (InsightViewFilter.Unknown, null, 0),
    (InsightViewFilter.All, "chrome", 1),
    (InsightViewFilter.All, "2080", 2),
    (InsightViewFilter.All, "300", 1),
    (InsightViewFilter.All, " 8.8.8.8 ", 1),
    (InsightViewFilter.Loopback, "sing-box", 0),
};
foreach (var (filter, query, wanted) in filterCases)
{
    var actual = synthetic.Count(row => NetworkInsightFiltering.Matches(row, filter, query));
    if (actual != wanted)
        throw new InvalidOperationException($"INSIGHT_FILTER_FAIL {filter}/{query}: {actual} != {wanted}");
}
Console.WriteLine($"GENIAFIREWALL_INSIGHT_FILTER_TESTS=PASS_{filterCases.Length}");

// A name-only lookup must never manufacture an executable suffix.
var identityCases = new (int Pid, string? Name, string Expected)[]
{
    (4, "System", "System"),
    (123, "chrome", "chrome"),
    (456, "existing.exe", "existing.exe"),
    (789, "", "PID 789"),
    (790, null, "PID 790"),
    (791, "  svchost  ", "svchost")
};
foreach (var (pid, name, expected) in identityCases)
{
    var actual = ProcessIdentityLabel.NameOnlyOrPid(pid, name);
    if (actual != expected)
        throw new InvalidOperationException($"NAME_ONLY_IDENTITY_FAIL {pid}: {actual} != {expected}");
}
Console.WriteLine($"GENIAFIREWALL_NAME_ONLY_IDENTITY_TESTS=PASS_{identityCases.Length}");

// Same-snapshot loopback peer correlation: Chrome <-> local proxy.
var chrome = new NetworkObservation(101, "chrome.exe", "", "TCP",
    "127.0.0.1:40123", "127.0.0.1:2080", "ESTABLISHED", ObservationScope.Loopback);
var proxy = new NetworkObservation(202, "sing-box.exe", "", "TCP",
    "127.0.0.1:2080", "127.0.0.1:40123", "ESTABLISHED", ObservationScope.Loopback);
var mismatched = new NetworkObservation(303, "unrelated.exe", "", "TCP",
    "127.0.0.1:2080", "127.0.0.1:50123", "ESTABLISHED", ObservationScope.Loopback);
var listener = new NetworkObservation(202, "sing-box.exe", "", "TCP",
    "127.0.0.1:2080", "—", "LISTEN", ObservationScope.Listener);
var udpSocket = new NetworkObservation(404, "dns.exe", "", "UDP",
    "127.0.0.1:40123", "127.0.0.1:2080", "SOCKET", ObservationScope.LocalUdpSocket);
var pairs = LoopbackPeerCorrelation.FindPeers([chrome, proxy, mismatched, listener, udpSocket]);
if (pairs.Count != 2 || pairs[chrome] != proxy || pairs[proxy] != chrome)
    throw new InvalidOperationException("LOOPBACK_CORRELATION_FAIL: reverse pair missing");
if (pairs.ContainsKey(mismatched) || pairs.ContainsKey(listener) || pairs.ContainsKey(udpSocket))
    throw new InvalidOperationException("LOOPBACK_CORRELATION_FAIL: false match");

// Ambiguous reverse endpoint rows must not be assigned arbitrarily.
var duplicateProxy = proxy with { Pid = 203, ProcessName = "other-proxy.exe" };
var ambiguous = LoopbackPeerCorrelation.FindPeers([chrome, proxy, duplicateProxy]);
if (ambiguous.Count != 0)
    throw new InvalidOperationException("LOOPBACK_CORRELATION_FAIL: ambiguous endpoints");

// No pairing of two rows owned by the same process, even if endpoints reverse.
var selfPeer = proxy with { Pid = chrome.Pid, ProcessName = chrome.ProcessName };
if (LoopbackPeerCorrelation.FindPeers([chrome, selfPeer]).Count != 0)
    throw new InvalidOperationException("LOOPBACK_CORRELATION_FAIL: self process");

// A lookup by peer name may show the Chrome row, but only after scope filtering.
if (!NetworkInsightFiltering.Matches(chrome, InsightViewFilter.Loopback, "sing-box", proxy.ProcessName)
    || NetworkInsightFiltering.Matches(chrome, InsightViewFilter.UdpSockets, "sing-box", proxy.ProcessName))
    throw new InvalidOperationException("LOOPBACK_CORRELATION_FAIL: peer name filter");

Console.WriteLine("GENIAFIREWALL_LOOPBACK_CORRELATION_TESTS=PASS");


// Process overview is derived only from the already-filtered snapshot.
// Same names with distinct PIDs must remain distinct.
var anotherChrome = chrome with { Pid = 1101, LocalEndpoint = "127.0.0.1:40124" };
var chromeExternal = chrome with { LocalEndpoint = "192.168.1.11:4444",
    RemoteEndpoint = "8.8.8.8:443", Scope = ObservationScope.ExternalCandidate };
var unknownRow = chrome with { LocalEndpoint = "127.0.0.1:3333",
    RemoteEndpoint = "192.0.2.1:80", Scope = ObservationScope.Unknown };
var overviewRows = new[] { chrome, proxy, listener, udpSocket, anotherChrome,
    chromeExternal, unknownRow, synthetic[4] };
var overviewPeers = LoopbackPeerCorrelation.FindPeers(overviewRows);
var overview = ProcessInsightOverview.Build(overviewRows, overviewPeers);
var browserOverview = overview.Single(row => row.Pid == chrome.Pid);
if (overview.Count != 5 || overview.Sum(row => row.Total) != overviewRows.Length ||
    browserOverview.Total != 3 || browserOverview.ExternalTcp != 1 ||
    browserOverview.Loopback != 1 || browserOverview.Unknown != 1 ||
    browserOverview.PairedRows != 1 || !browserOverview.PeerNames.Contains("sing-box.exe") ||
    overview.Single(row => row.Pid == proxy.Pid).Listeners != 1 ||
    overview.Single(row => row.Pid == udpSocket.Pid).UdpSockets != 1 ||
    overview.Single(row => row.Pid == synthetic[4].Pid).LanTcp != 1)
    throw new InvalidOperationException("PROCESS_OVERVIEW_FAIL: identity/scope totals");
if (overview.Any(row => row.Total != row.ExternalTcp + row.Loopback + row.LanTcp +
        row.Listeners + row.UdpSockets + row.Unknown))
    throw new InvalidOperationException("PROCESS_OVERVIEW_FAIL: count conservation");
var filteredOverview = ProcessInsightOverview.Build([chrome], overviewPeers);
if (filteredOverview.Count != 1 || filteredOverview[0].PairedRows != 1 ||
    filteredOverview[0].Total != 1 ||
    ProcessInsightOverview.Build([], overviewPeers).Count != 0)
    throw new InvalidOperationException("PROCESS_OVERVIEW_FAIL: filtered or empty snapshot");
if (!NetworkInsightFiltering.Matches(chrome, InsightViewFilter.All, "pid:101") ||
    NetworkInsightFiltering.Matches(anotherChrome, InsightViewFilter.All, "pid:101") ||
    NetworkInsightFiltering.Matches(chrome, InsightViewFilter.UdpSockets, "pid:101") ||
    NetworkInsightFiltering.Matches(chrome, InsightViewFilter.All, "pid:abc") ||
    NetworkInsightFiltering.Matches(chrome, InsightViewFilter.All, "pid:"))
    throw new InvalidOperationException("PROCESS_OVERVIEW_FAIL: exact PID details");
Console.WriteLine("GENIAFIREWALL_PROCESS_OVERVIEW_TESTS=PASS");
