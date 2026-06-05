// WEF Security Analytics Platform - Client-side JavaScript

'use strict';

// Theme management
const WEFTheme = {
    // Each preset: [base, hover, bright, r,g,b for rgba()]
    presets: {
        amber:  ['#D4890A', '#E8A020', '#F0B030', '212,137,10'],
        cyan:   ['#0097A7', '#00B0C0', '#00C8D8', '0,151,167'],
        green:  ['#2A8C5A', '#3AAD70', '#4AC880', '42,140,90'],
        red:    ['#C42020', '#D84040', '#E86060', '196,32,32'],
        blue:   ['#3A70C4', '#4A88E0', '#5A9CF0', '58,112,196'],
        purple: ['#8040C0', '#9858D8', '#AC70E8', '128,64,192'],
    },

    apply(theme, accent) {
        document.documentElement.setAttribute('data-theme', theme);
        const preset = this.presets[accent];
        if (preset) {
            const [base, hover, bright, rgb] = preset;
            const r = document.documentElement;
            r.style.setProperty('--accent',          base);
            r.style.setProperty('--accent-hover',    hover);
            r.style.setProperty('--accent-bright',   bright);
            r.style.setProperty('--accent-dim',      `rgba(${rgb},0.1)`);
            r.style.setProperty('--border-primary',  `rgba(${rgb},0.18)`);
            r.style.setProperty('--border-secondary',`rgba(${rgb},0.08)`);
            r.style.setProperty('--border-focus',    `rgba(${rgb},0.7)`);
            r.style.setProperty('--border-glow',     `rgba(${rgb},0.25)`);
            r.style.setProperty('--nav-active-border', base);
            r.style.setProperty('--text-link',       base);
        } else if (accent && accent.startsWith('#')) {
            document.documentElement.style.setProperty('--accent', accent);
        }
        localStorage.setItem('wef-theme', theme);
        localStorage.setItem('wef-accent', accent || 'amber');
    },

    loadSaved() {
        const theme  = localStorage.getItem('wef-theme')  || 'dark';
        const accent = localStorage.getItem('wef-accent') || 'amber';
        this.apply(theme, accent);
    },

    toggle() {
        const current = document.documentElement.getAttribute('data-theme');
        const accent  = localStorage.getItem('wef-accent') || 'amber';
        this.apply(current === 'dark' ? 'light' : 'dark', accent);
    }
};

// Apply theme immediately to prevent flash
WEFTheme.loadSaved();

// Toast notifications
const WEFToast = {
    container: null,

    init() {
        this.container = document.createElement('div');
        this.container.className = 'toast-container';
        document.body.appendChild(this.container);
    },

    show(message, type = 'info', duration = 4000) {
        if (!this.container) this.init();
        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        toast.innerHTML = `
            <span class="toast-icon">${this._icon(type)}</span>
            <span class="toast-message">${this._escape(message)}</span>
            <button onclick="this.parentElement.remove()" style="margin-left:auto;background:none;border:none;cursor:pointer;color:inherit">✕</button>
        `;
        this.container.appendChild(toast);
        if (duration > 0) setTimeout(() => toast.remove(), duration);
        return toast;
    },

    success(msg) { return this.show(msg, 'success'); },
    error(msg) { return this.show(msg, 'error', 6000); },
    warning(msg) { return this.show(msg, 'warning'); },
    info(msg) { return this.show(msg, 'info'); },

    _icon(type) {
        return { success: '✓', error: '✕', warning: '⚠', info: 'ℹ' }[type] || 'ℹ';
    },

    _escape(str) {
        const d = document.createElement('div');
        d.textContent = str;
        return d.innerHTML;
    }
};

// Number formatting for dashboard counters
window.WEFFormat = {
    number(n) {
        if (n >= 1000000) return (n / 1000000).toFixed(1) + 'M';
        if (n >= 1000) return (n / 1000).toFixed(1) + 'K';
        return n.toString();
    },

    bytes(bytes) {
        const units = ['B', 'KB', 'MB', 'GB'];
        let i = 0;
        while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
        return bytes.toFixed(1) + ' ' + units[i];
    },

    relativeTime(dateStr) {
        const date = new Date(dateStr);
        const now = new Date();
        const diff = now - date;
        if (diff < 60000) return 'just now';
        if (diff < 3600000) return Math.floor(diff / 60000) + 'm ago';
        if (diff < 86400000) return Math.floor(diff / 3600000) + 'h ago';
        return Math.floor(diff / 86400000) + 'd ago';
    }
};

// Animated counter for stat values
window.WEFCounter = {
    animate(element, from, to, duration = 800) {
        const start = performance.now();
        const update = (time) => {
            const progress = Math.min((time - start) / duration, 1);
            const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
            const value = Math.round(from + (to - from) * eased);
            element.textContent = WEFFormat.number(value);
            if (progress < 1) requestAnimationFrame(update);
        };
        requestAnimationFrame(update);
    }
};

// Simple bar chart renderer (no external dependencies)
window.WEFChart = {
    renderBar(canvas, labels, values, options = {}) {
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        const width = canvas.width;
        const height = canvas.height;
        const padding = options.padding || 40;
        const maxVal = Math.max(...values, 1);
        const barWidth = (width - padding * 2) / labels.length;
        const colors = options.colors || ['#00d4ff'];

        ctx.clearRect(0, 0, width, height);

        // Background grid
        ctx.strokeStyle = 'rgba(255,255,255,0.05)';
        ctx.lineWidth = 1;
        for (let i = 0; i <= 4; i++) {
            const y = padding + (height - padding * 2) * (i / 4);
            ctx.beginPath();
            ctx.moveTo(padding, y);
            ctx.lineTo(width - padding, y);
            ctx.stroke();
        }

        // Bars
        values.forEach((val, i) => {
            const barH = ((val / maxVal) * (height - padding * 2));
            const x = padding + i * barWidth + barWidth * 0.1;
            const y = height - padding - barH;
            const w = barWidth * 0.8;
            const color = Array.isArray(colors) ? colors[i % colors.length] : colors;

            // Gradient fill
            const gradient = ctx.createLinearGradient(x, y, x, height - padding);
            gradient.addColorStop(0, color);
            gradient.addColorStop(1, color + '33');
            ctx.fillStyle = gradient;
            ctx.beginPath();
            ctx.roundRect(x, y, w, barH, [2, 2, 0, 0]);
            ctx.fill();
        });

        // Labels (bottom)
        ctx.fillStyle = 'rgba(255,255,255,0.4)';
        ctx.font = '10px monospace';
        ctx.textAlign = 'center';
        labels.forEach((label, i) => {
            const x = padding + i * barWidth + barWidth / 2;
            ctx.fillText(label.substring(0, 5), x, height - 10);
        });
    }
};

// Clipboard
window.WEFClipboard = {
    async copy(text) {
        try {
            await navigator.clipboard.writeText(text);
            WEFToast.success('Copied to clipboard');
            return true;
        } catch {
            WEFToast.error('Failed to copy');
            return false;
        }
    }
};

// Auto-refresh manager
window.WEFRefresh = {
    timers: new Map(),

    start(id, callback, intervalMs) {
        this.stop(id);
        const timer = setInterval(callback, intervalMs);
        this.timers.set(id, timer);
    },

    stop(id) {
        const timer = this.timers.get(id);
        if (timer) { clearInterval(timer); this.timers.delete(id); }
    },

    stopAll() {
        this.timers.forEach(t => clearInterval(t));
        this.timers.clear();
    }
};

// Export table to CSV
window.WEFExport = {
    toCsv(headers, rows, filename = 'export.csv') {
        const escape = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
        const lines = [
            headers.map(escape).join(','),
            ...rows.map(r => r.map(escape).join(','))
        ];
        const blob = new Blob([lines.join('\n')], { type: 'text/csv' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.click();
        URL.revokeObjectURL(url);
    },

    toJson(data, filename = 'export.json') {
        const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.click();
        URL.revokeObjectURL(url);
    }
};

// Keyboard shortcuts
document.addEventListener('keydown', (e) => {
    if (e.ctrlKey && e.key === '/') {
        document.querySelector('.search-input')?.focus();
    }
});

// Initialize on DOM ready
document.addEventListener('DOMContentLoaded', () => {
    WEFToast.init();
});

// Expose to Blazor
window.WEFToast = WEFToast;
window.WEFTheme = WEFTheme;
