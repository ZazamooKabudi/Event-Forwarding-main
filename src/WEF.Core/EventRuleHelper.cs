using WEF.Core.Models;

namespace WEF.Core;

public static class EventRuleHelper
{
    // Returns false if IncludeFilter is set and ProcessName filename does not match any pattern.
    // When no filter is set every event passes. Pattern syntax: exact, prefix*, or *suffix.
    public static bool MatchesIncludeFilter(WindowsEvent evt, EventRule rule)
    {
        if (string.IsNullOrWhiteSpace(rule.IncludeFilter)) return true;

        var fileName = System.IO.Path.GetFileName(evt.ProcessName ?? string.Empty);
        var patterns = rule.IncludeFilter.Split(',',
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        foreach (var pattern in patterns)
        {
            if (pattern.StartsWith('*'))
            {
                if (fileName.EndsWith(pattern[1..], StringComparison.OrdinalIgnoreCase)) return true;
            }
            else if (pattern.EndsWith('*'))
            {
                if (fileName.StartsWith(pattern[..^1], StringComparison.OrdinalIgnoreCase)) return true;
            }
            else if (fileName.Equals(pattern, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    // Returns false if ExcludeFilter matches SubjectUserName — suppresses alert for known-noisy accounts.
    public static bool ShouldAlert(WindowsEvent evt, EventRule rule)
    {
        if (!rule.GeneratesAlert) return false;
        if (string.IsNullOrWhiteSpace(rule.ExcludeFilter)) return true;

        var subject = evt.SubjectUserName ?? string.Empty;
        var patterns = rule.ExcludeFilter.Split(',',
            StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        foreach (var pattern in patterns)
        {
            if (pattern.StartsWith('*'))
            {
                if (subject.EndsWith(pattern[1..], StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            else if (pattern.EndsWith('*'))
            {
                if (subject.StartsWith(pattern[..^1], StringComparison.OrdinalIgnoreCase))
                    return false;
            }
            else if (subject.Equals(pattern, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        return true;
    }
}
