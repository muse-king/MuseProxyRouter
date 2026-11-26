namespace MuseProxyRouterV2.Core.Capture;

internal enum CodexImage { None, Desktop, Backend }
internal enum CodexOrigin { Unrelated, Verified, Unavailable }

// Existing full-path rules opt in only through these two observed layouts.
// Keep the install root and executable role, and ignore only the version slot.
internal static class CodexRuleIdentity
{
    private const StringComparison IgnoreCase = StringComparison.OrdinalIgnoreCase;
    private static readonly string PackageRoot = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolderOption.DoNotVerify), "WindowsApps");
    private static readonly string BackendRoot = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify), "OpenAI", "Codex", "bin");

    internal static CodexImage Image(string path)
    {
        if (!Path.IsPathFullyQualified(path)) return CodexImage.None;
        var file = Path.GetFileName(path);
        if (file.Equals("ChatGPT.exe", IgnoreCase))
            return DesktopPackageName(path) is null ? CodexImage.None : CodexImage.Desktop;
        if (!file.Equals("codex.exe", IgnoreCase)) return CodexImage.None;

        var slot = Path.GetDirectoryName(Path.GetFullPath(path))!;
        var slotName = Path.GetFileName(slot);
        return string.Equals(Path.GetDirectoryName(slot), BackendRoot, IgnoreCase)
            && slotName.Length == 16 && slotName.All(char.IsAsciiHexDigit)
            ? CodexImage.Backend : CodexImage.None;
    }

    internal static string? DesktopPackageName(string path)
    {
        if (!Path.IsPathFullyQualified(path) || !Path.GetFileName(path).Equals("ChatGPT.exe", IgnoreCase))
            return null;
        var app = Path.GetDirectoryName(Path.GetFullPath(path))!;
        var package = Path.GetDirectoryName(app);
        if (package is null || !Path.GetFileName(app).Equals("app", IgnoreCase)
            || !string.Equals(Path.GetDirectoryName(package), PackageRoot, IgnoreCase))
            return null;

        var name = Path.GetFileName(package);
        var fields = name.Split('_');
        if (fields.Length != 5
            || !(fields[0].Equals("OpenAI.Codex", IgnoreCase) || fields[0].Equals("OpenAI.ChatGPT-Desktop", IgnoreCase))
            || fields[3].Length != 0 || !fields[4].Equals("2p2nqsd0c76g0", IgnoreCase)
            || !Version.TryParse(fields[1], out var version) || version.Revision < 0
            || fields[2].ToLowerInvariant() is not ("x64" or "arm64" or "x86"))
            return null;
        return name;
    }

    internal static bool ParentPredatesChild(long parentCreation, long childCreation) =>
        parentCreation > 0 && parentCreation < childCreation;
}
