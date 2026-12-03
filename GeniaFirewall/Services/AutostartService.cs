using System.Diagnostics;
using System.IO;
using System.Xml.Linq;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using System.Runtime.InteropServices;

using GeniaFirewall.Models;

namespace GeniaFirewall.Services;

public sealed class AutostartService
{
    private const string LegacyRunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string LegacyValueName = "GeniaFirewall";
    private const string TaskName = "GeniaFirewall Portable Autostart";
    private readonly ServiceLifecycleManager _launcherLifecycle = new();

    public bool IsEnabled()
    {
        if (TryGetScheduledTaskInfo(out var taskInfo) && taskInfo.Enabled)
            return true;

        // Treat the old 0.3 Run entry as enabled so MainWindow can migrate it automatically.
        return HasLegacyRunEntry();
    }

    public bool IsConfiguredForCurrentExecutable()
    {
        try
        {
            return _launcherLifecycle.IsVerifiedAutostartLauncherPresent() &&
                   IsTaskDefinitionCurrent();
        }
        catch
        {
            return false;
        }
    }

    private bool IsTaskDefinitionCurrent()
    {
        var expectedXml = BuildExpectedTaskXml();
        return TryGetScheduledTaskInfo(out var taskInfo, expectedXml, strict: true) &&
               taskInfo.Enabled && taskInfo.DefinitionMatches;
    }

    public void SetEnabled(bool enabled)
    {
        if (enabled)
        {
            // A healthy launcher and an unchanged task require no scheduler
            // or launcher writes. Repair the launcher only when necessary.
            if (!_launcherLifecycle.IsVerifiedAutostartLauncherPresent())
                _launcherLifecycle.EnsureAutostartLauncherInstalled();

            if (!_launcherLifecycle.IsVerifiedAutostartLauncherPresent())
                throw new InvalidDataException("Autostart launcher verification failed.");

            // Do not mistake COM/read errors for a missing or mismatched task.
            if (!IsTaskDefinitionCurrent())
            {
                CreateOrReplaceScheduledTask();
                if (!IsConfiguredForCurrentExecutable())
                    throw new InvalidOperationException("Autostart task definition verification failed after registration.");
            }

            RemoveLegacyRunEntry();
        }
        else
        {
            DeleteScheduledTask();
            RemoveLegacyRunEntry();
            _launcherLifecycle.RemoveAutostartLauncher();
        }
    }

    public string GetConfiguredCommand()
    {
        if (TryGetScheduledTaskInfo(out var taskInfo))
            return $"Task Scheduler: {taskInfo.Command} {taskInfo.Arguments}".Trim();

        using var key = Registry.CurrentUser.OpenSubKey(LegacyRunKeyPath, writable: false);
        return key?.GetValue(LegacyValueName) as string ?? string.Empty;
    }

    public string GetStatusDescription()
    {
        if (TryGetScheduledTaskInfo(out var taskInfo))
        {
            if (!taskInfo.Enabled)
                return LocalizationService.EffectiveLanguage == UiLanguage.Russian ? "Задача автозагрузки найдена, но отключена в Планировщике заданий." : "The autostart task exists but is disabled in Task Scheduler.";

            var russian = LocalizationService.EffectiveLanguage == UiLanguage.Russian;
            return IsConfiguredForCurrentExecutable()
                ? (russian ? "Работает · конфигурация задачи, защищённый Launcher и SHA-256 совпадают." : "Working · task definition, protected launcher and SHA-256 match.")
                : (russian ? "Требует восстановления · конфигурация задачи, Launcher или SHA-256 не совпадают. Нажмите «Сохранить»." : "Repair required · task definition, launcher or SHA-256 does not match. Click Save.");
        }

        if (HasLegacyRunEntry())
            return LocalizationService.EffectiveLanguage == UiLanguage.Russian ? "Найдена устаревшая запись HKCU Run. Включите автозагрузку и нажмите «Сохранить» для миграции." : "A legacy HKCU Run entry was found. Enable autostart and click Save to migrate it.";

        return LocalizationService.EffectiveLanguage == UiLanguage.Russian ? "Отключена · задача автозагрузки не настроена." : "Disabled · autostart task is not configured.";
    }

    private string BuildExpectedTaskXml()
    {
        var executable = GetCurrentExecutablePath();
        var userSid = WindowsIdentity.GetCurrent().User?.Value;
        if (string.IsNullOrWhiteSpace(userSid))
            throw new InvalidOperationException("Не удалось определить SID текущего пользователя Windows.");

        var action = BuildExpectedTaskAction();
        return AutostartTaskDefinition.BuildTaskXml(userSid, action.Command, action.Arguments, executable);
    }

    private void CreateOrReplaceScheduledTask()
    {
        var taskXml = BuildExpectedTaskXml();
        var tempFile = Path.Combine(Path.GetTempPath(), $"GeniaFirewall-autostart-{Guid.NewGuid():N}.xml");

        try
        {
            // Task Scheduler accepts UTF-16 XML reliably on localized Windows builds.
            File.WriteAllText(tempFile, taskXml, Encoding.Unicode);

            var result = RunSchtasks("/Create", "/TN", TaskName, "/XML", tempFile, "/F");
            if (result.ExitCode != 0)
            {
                throw new InvalidOperationException(
                    "Не удалось создать задачу автозагрузки GeniaFirewall. " +
                    FormatToolError(result));
            }
        }
        finally
        {
            try
            {
                if (File.Exists(tempFile))
                    File.Delete(tempFile);
            }
            catch
            {
            }
        }
    }

    private static void DeleteScheduledTask()
    {
        var result = RunSchtasks("/Delete", "/TN", TaskName, "/F");
        // A missing task is harmless here. Re-query through the Task Scheduler COM API before failing.
        if (result.ExitCode != 0 && TryGetScheduledTaskInfo(out _))
        {
            throw new InvalidOperationException(
                "Не удалось удалить задачу автозагрузки GeniaFirewall. " +
                FormatToolError(result));
        }
    }

    private static bool TryGetScheduledTaskInfo(out ScheduledTaskInfo taskInfo, string? expectedXml = null, bool strict = false)
    {
        taskInfo = default;
        object? serviceObject = null;
        object? folderObject = null;
        object? taskObject = null;
        object? actualDefinitionObject = null;
        object? expectedDefinitionObject = null;

        try
        {
            var serviceType = Type.GetTypeFromProgID("Schedule.Service", throwOnError: false)
                ?? throw new InvalidOperationException("Task Scheduler COM API is unavailable.");
            serviceObject = Activator.CreateInstance(serviceType)
                ?? throw new InvalidOperationException("Task Scheduler COM initialization failed.");

            dynamic service = serviceObject;
            service.Connect();
            folderObject = service.GetFolder("\\");
            dynamic folder = folderObject;

            // Normalize the intended definition before deciding whether a task
            // needs registration. NewTask creates only an in-memory definition.
            string? normalizedExpected = null;
            if (expectedXml is not null)
            {
                expectedDefinitionObject = service.NewTask(0);
                dynamic expectedDefinition = expectedDefinitionObject;
                expectedDefinition.XmlText = expectedXml;
                normalizedExpected = (string)expectedDefinition.XmlText;
                if (!AutostartTaskDefinition.Matches(normalizedExpected, normalizedExpected))
                    throw new InvalidDataException("Expected autostart definition could not be verified.");
            }

            try
            {
                taskObject = folder.GetTask(TaskName);
            }
            catch (COMException ex) when (ex.HResult == unchecked((int)0x80070002))
            {
                // ERROR_FILE_NOT_FOUND: the task does not exist.
                return false;
            }

            dynamic task = taskObject;
            var enabled = (bool)task.Enabled;
            var actualXml = (string)task.Xml;
            var root = XElement.Parse(actualXml);
            XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
            var firstAction = root.Element(ns + "Actions")?.Elements().FirstOrDefault();
            var command = (string?)firstAction?.Element(ns + "Command") ?? string.Empty;
            var arguments = (string?)firstAction?.Element(ns + "Arguments") ?? string.Empty;

            var definitionMatches = false;
            if (enabled && normalizedExpected is not null)
            {
                actualDefinitionObject = service.NewTask(0);
                dynamic actualDefinition = actualDefinitionObject;
                actualDefinition.XmlText = actualXml;
                var normalizedActual = (string)actualDefinition.XmlText;
                definitionMatches = AutostartTaskDefinition.Matches(normalizedActual, normalizedExpected);
            }

            taskInfo = new ScheduledTaskInfo(enabled, command, arguments, definitionMatches);
            return true;
        }
        catch when (!strict)
        {
            return false;
        }
        finally
        {
            ReleaseComObject(expectedDefinitionObject);
            ReleaseComObject(actualDefinitionObject);
            ReleaseComObject(taskObject);
            ReleaseComObject(folderObject);
            ReleaseComObject(serviceObject);
        }
    }

    private (string Command, string Arguments) BuildExpectedTaskAction()
    {
        var executable = GetCurrentExecutablePath();
        using var stream = new FileStream(executable, FileMode.Open, FileAccess.Read, FileShare.Read);
        var hash = Convert.ToHexString(SHA256.HashData(stream));
        // Pin the portable EXE hash in the task; run only the protected GUI verifier.
        return (_launcherLifecycle.AutostartLauncherPath,
                $"--sha256 {hash} --target \"{executable}\"");
    }

    private static string GetCurrentExecutablePath()
    {
        var executable = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(executable) || !Path.IsPathFullyQualified(executable) || !File.Exists(executable))
            throw new InvalidOperationException("Не удалось определить путь к GeniaFirewall.exe.");

        return Path.GetFullPath(executable);
    }

    private static bool HasLegacyRunEntry()
    {
        using var key = Registry.CurrentUser.OpenSubKey(LegacyRunKeyPath, writable: false);
        return !string.IsNullOrWhiteSpace(key?.GetValue(LegacyValueName) as string);
    }

    private static void RemoveLegacyRunEntry()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(LegacyRunKeyPath, writable: true);
            key?.DeleteValue(LegacyValueName, throwOnMissingValue: false);
        }
        catch
        {
            // A stale legacy Run entry is non-fatal. The scheduled task remains authoritative.
        }
    }

    private static ToolResult RunSchtasks(params string[] arguments)
    {
        var schtasks = Path.Combine(Environment.SystemDirectory, "schtasks.exe");
        var startInfo = new ProcessStartInfo
        {
            FileName = schtasks,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        foreach (var argument in arguments)
            startInfo.ArgumentList.Add(argument);

        using var process = Process.Start(startInfo)
                            ?? throw new InvalidOperationException("Не удалось запустить schtasks.exe.");
        var standardOutput = process.StandardOutput.ReadToEnd();
        var standardError = process.StandardError.ReadToEnd();
        process.WaitForExit();
        return new ToolResult(process.ExitCode, standardOutput, standardError);
    }

    private static string FormatToolError(ToolResult result)
    {
        var text = string.Join(" ", new[] { result.StandardError, result.StandardOutput }
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(value => value.Trim()));
        return string.IsNullOrWhiteSpace(text) ? $"schtasks.exe завершился с кодом {result.ExitCode}." : text;
    }

    private static void ReleaseComObject(object? value)
    {
        try
        {
            if (value is not null && Marshal.IsComObject(value))
                Marshal.FinalReleaseComObject(value);
        }
        catch
        {
        }
    }

    private readonly record struct ScheduledTaskInfo(bool Enabled, string Command, string Arguments, bool DefinitionMatches);
    private readonly record struct ToolResult(int ExitCode, string StandardOutput, string StandardError);
}
