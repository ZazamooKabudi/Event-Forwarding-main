namespace WEF.Server.Services;

public class ThemeService
{
    private string _theme = "dark";
    private string _accentColor = "#00d4ff";

    public event Action? OnChange;

    public string Theme => _theme;
    public string ThemeClass => $"theme-{_theme}";
    public string AccentColor => _accentColor;
    public bool IsDark => _theme == "dark";

    public void SetTheme(string theme)
    {
        _theme = theme == "light" ? "light" : "dark";
        NotifyStateChanged();
    }

    public void ToggleTheme()
    {
        _theme = _theme == "dark" ? "light" : "dark";
        NotifyStateChanged();
    }

    public void SetAccentColor(string color)
    {
        _accentColor = color;
        NotifyStateChanged();
    }

    private void NotifyStateChanged() => OnChange?.Invoke();
}
