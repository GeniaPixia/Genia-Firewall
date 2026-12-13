using System;
using System.IO;
using System.Linq;
using System.Security;
using System.Security.Principal;
using System.Text;
using System.Xml.Linq;

namespace GeniaFirewall.Services;

// Shared by the production scheduler integration and PowerShell regression tests.
// Both documents must first be serialized by the same Windows Task Scheduler API.
public static class AutostartTaskDefinition
{
    private const string TaskNamespace = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    public static bool Matches(string actualXml, string expectedXml)
    {
        try
        {
            return XNode.DeepEquals(Normalize(actualXml), Normalize(expectedXml));
        }
        catch
        {
            // An unrecognized or unreadable definition is never accepted as current.
            return false;
        }
    }

    private static XElement Normalize(string xml)
    {
        XNamespace ns = TaskNamespace;
        var task = XElement.Parse(xml);
        if (task.Name != ns + "Task")
            throw new InvalidDataException("Unexpected Task Scheduler XML root.");

        // Registration timestamps and the scheduler-assigned task URI are not
        // execution settings. Keep all other fields (including extra actions,
        // triggers, principal, settings, and registration security metadata).
        foreach (var registration in task.Elements(ns + "RegistrationInfo"))
        {
            registration.Elements(ns + "Date").Remove();
            registration.Elements(ns + "URI").Remove();
        }

        // Scheduler registration can represent the same account as a SID or
        // an account name. Resolve the name, never accept an unresolved identity.
        foreach (var user in task.Descendants(ns + "UserId"))
        {
            var value = user.Value;
            var sid = value.StartsWith("S-", StringComparison.OrdinalIgnoreCase)
                ? new SecurityIdentifier(value)
                : (SecurityIdentifier)new NTAccount(value).Translate(typeof(SecurityIdentifier));
            user.Value = sid.Value;
        }

        // Namespace prefixes and attribute ordering are serialization details.
        // Keep element ordering and all values: fail closed on unknown changes.
        foreach (var element in task.DescendantsAndSelf())
        {
            var attributes = element.Attributes().Where(a => !a.IsNamespaceDeclaration)
                .OrderBy(a => a.Name.ToString(), StringComparer.Ordinal)
                .Select(a => new XAttribute(a)).ToArray();
            element.ReplaceAttributes(attributes);
        }

        return task;
    }

    public static string BuildTaskXml(string userSid, string command, string arguments, string executable)
    {
        static string Escape(string value) => SecurityElement.Escape(value) ?? string.Empty;

        var now = DateTime.Now.ToString("yyyy-MM-dd'T'HH:mm:ss");
        var workingDirectory = Path.GetDirectoryName(executable) ?? AppContext.BaseDirectory;
        var xml = new StringBuilder(2048);

        xml.AppendLine("<?xml version=\"1.0\" encoding=\"UTF-16\"?>");
        xml.AppendLine($"<Task version=\"1.4\" xmlns=\"{TaskNamespace}\">");
        xml.AppendLine("  <RegistrationInfo>");
        xml.AppendLine($"    <Date>{Escape(now)}</Date>");
        xml.AppendLine("    <Author>GeniaFirewall</Author>");
        xml.AppendLine("    <Description>Starts GeniaFirewall Portable in the tray after logon. Protected GUI launcher verifies SHA-256 before launch.</Description>");
        xml.AppendLine("  </RegistrationInfo>");
        xml.AppendLine("  <Triggers>");
        xml.AppendLine("    <LogonTrigger>");
        xml.AppendLine("      <Enabled>true</Enabled>");
        xml.AppendLine($"      <UserId>{Escape(userSid)}</UserId>");
        xml.AppendLine("      <Delay>PT10S</Delay>");
        xml.AppendLine("    </LogonTrigger>");
        xml.AppendLine("  </Triggers>");
        xml.AppendLine("  <Principals>");
        xml.AppendLine("    <Principal id=\"Author\">");
        xml.AppendLine($"      <UserId>{Escape(userSid)}</UserId>");
        xml.AppendLine("      <LogonType>InteractiveToken</LogonType>");
        xml.AppendLine("      <RunLevel>HighestAvailable</RunLevel>");
        xml.AppendLine("    </Principal>");
        xml.AppendLine("  </Principals>");
        xml.AppendLine("  <Settings>");
        xml.AppendLine("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>");
        xml.AppendLine("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>");
        xml.AppendLine("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>");
        xml.AppendLine("    <AllowHardTerminate>true</AllowHardTerminate>");
        xml.AppendLine("    <StartWhenAvailable>true</StartWhenAvailable>");
        xml.AppendLine("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>");
        xml.AppendLine("    <IdleSettings>");
        xml.AppendLine("      <StopOnIdleEnd>false</StopOnIdleEnd>");
        xml.AppendLine("      <RestartOnIdle>false</RestartOnIdle>");
        xml.AppendLine("    </IdleSettings>");
        xml.AppendLine("    <AllowStartOnDemand>true</AllowStartOnDemand>");
        xml.AppendLine("    <Enabled>true</Enabled>");
        xml.AppendLine("    <Hidden>false</Hidden>");
        xml.AppendLine("    <RunOnlyIfIdle>false</RunOnlyIfIdle>");
        xml.AppendLine("    <WakeToRun>false</WakeToRun>");
        xml.AppendLine("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>");
        xml.AppendLine("    <Priority>7</Priority>");
        xml.AppendLine("  </Settings>");
        xml.AppendLine("  <Actions Context=\"Author\">");
        xml.AppendLine("    <Exec>");
        xml.AppendLine($"      <Command>{Escape(command)}</Command>");
        xml.AppendLine($"      <Arguments>{Escape(arguments)}</Arguments>");
        xml.AppendLine($"      <WorkingDirectory>{Escape(workingDirectory)}</WorkingDirectory>");
        xml.AppendLine("    </Exec>");
        xml.AppendLine("  </Actions>");
        xml.AppendLine("</Task>");

        return xml.ToString();
    }

}
